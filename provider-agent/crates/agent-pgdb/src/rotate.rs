//! Password rotation for a managed PostgreSQL role (ADR-051 SecretUpdate, then
//! ALTER ROLE). Three steps, each idempotent, each recorded before the next:
//!
//! 1. write the new password file (atomic rename);
//! 2. ALTER ROLE to the new password: new connections must use it at once;
//! 3. end the sessions still open under the role, so none keeps the old secret.
//!
//! A crash at any point resumes from the recorded step. Re-running a step is safe
//! because each one sets or ends state to the same target.

use crate::PgError;
use async_trait::async_trait;
use std::path::{Path, PathBuf};

#[async_trait]
pub trait RoleAdmin: Send + Sync {
    /// Sets the role's password. The argument is a SCRAM-SHA-256 verifier computed by this crate
    /// (`scram_verifier`), never the clear password: the clear password is written only to the
    /// password file, so it cannot reach the server's statement log.
    /// The verifier is quoted by the implementation as a SQL string literal; it contains only
    /// base64, `$`, `:` and `-`, and implementations must still refuse anything else.
    async fn alter_password(&self, user: &str, verifier: &str) -> Result<(), PgError>;
    async fn end_sessions(&self, user: &str) -> Result<(), PgError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing done yet (also the state after a completed rotation, which removes the file).
    Start,
    /// The new password file is in place.
    SecretWritten,
    /// The role has the new password.
    RoleChanged,
}

impl Step {
    fn as_str(self) -> &'static str {
        match self {
            Step::Start => "start",
            Step::SecretWritten => "secret-written",
            Step::RoleChanged => "role-changed",
        }
    }
    fn parse(s: &str) -> Option<Step> {
        match s.trim() {
            "start" => Some(Step::Start),
            "secret-written" => Some(Step::SecretWritten),
            "role-changed" => Some(Step::RoleChanged),
            _ => None,
        }
    }
}

/// Where the new password file goes and where the step is recorded.
pub struct RotationPaths {
    pub password_file: PathBuf,
    pub state_file: PathBuf,
}

fn read_step(path: &Path) -> Result<Step, PgError> {
    match std::fs::read_to_string(path) {
        Ok(s) => Step::parse(&s).ok_or_else(|| PgError::Refused("corrupt rotation state".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Step::Start),
        Err(e) => Err(PgError::Refused(format!("rotation state unreadable: {e}"))),
    }
}

fn write_step(path: &Path, step: Step) -> Result<(), PgError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, step.as_str()).map_err(|e| PgError::Refused(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| PgError::Refused(e.to_string()))
}

/// PostgreSQL's default SCRAM iteration count.
pub const SCRAM_ITERATIONS: u32 = 4096;

/// Mode of the password file the container reads: read-only, like every other secret file.
pub(crate) const PASSWORD_FILE_MODE: u32 = 0o444;

/// Writes the password file atomically. The temporary file is created 0600 (never wider), then
/// set to the final mode before the rename, so no reader ever sees a wider file.
pub(crate) fn write_password_atomic(path: &Path, password: &str) -> Result<(), PgError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| PgError::Refused(e.to_string()))?;
    file.write_all(password.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| PgError::Refused(e.to_string()))?;
    drop(file);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(PASSWORD_FILE_MODE))
        .map_err(|e| PgError::Refused(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| PgError::Refused(e.to_string()))
}

/// SCRAM-SHA-256 keys of a password (RFC 5802, RFC 7677): the stored key and the server key.
pub(crate) fn scram_keys(password: &str, salt: &[u8], iterations: u32) -> ([u8; 32], [u8; 32]) {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    type HmacSha256 = Hmac<Sha256>;
    let hmac = |key: &[u8], msg: &[u8]| -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(key).expect("hmac takes any key length");
        mac.update(msg);
        mac.finalize().into_bytes().into()
    };
    // Hi() is PBKDF2-HMAC-SHA256 with one 32-byte output block.
    let mut block_input = salt.to_vec();
    block_input.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(password.as_bytes(), &block_input);
    let mut salted = u;
    for _ in 1..iterations {
        u = hmac(password.as_bytes(), &u);
        for (out, byte) in salted.iter_mut().zip(u.iter()) {
            *out ^= byte;
        }
    }
    let client_key = hmac(&salted, b"Client Key");
    let stored_key: [u8; 32] = Sha256::digest(client_key).into();
    let server_key = hmac(&salted, b"Server Key");
    (stored_key, server_key)
}

/// The SCRAM-SHA-256 verifier PostgreSQL stores for a password:
/// `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, base64 for the binary parts.
/// Only ASCII graphic passwords are accepted, so SASLprep is the identity and the verifier
/// matches what the server would compute.
pub fn scram_verifier(password: &str, salt: &[u8], iterations: u32) -> Result<String, PgError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if password.is_empty() || !password.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PgError::Refused(
            "password must be non-empty ASCII without spaces".into(),
        ));
    }
    let (stored, server) = scram_keys(password, salt, iterations);
    Ok(format!(
        "SCRAM-SHA-256${iterations}:{}${}:{}",
        STANDARD.encode(salt),
        STANDARD.encode(stored),
        STANDARD.encode(server)
    ))
}

/// Runs (or resumes) a rotation to `new_password` for `user`.
pub async fn rotate(
    admin: &dyn RoleAdmin,
    paths: &RotationPaths,
    user: &str,
    new_password: &str,
) -> Result<(), PgError> {
    if new_password.is_empty() {
        return Err(PgError::Refused("an empty password is refused".into()));
    }
    let mut step = read_step(&paths.state_file)?;
    if step == Step::Start {
        write_password_atomic(&paths.password_file, new_password)?;
        write_step(&paths.state_file, Step::SecretWritten)?;
        step = Step::SecretWritten;
    }
    if step == Step::SecretWritten {
        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
        let verifier = scram_verifier(new_password, &salt, SCRAM_ITERATIONS)?;
        admin.alter_password(user, &verifier).await?;
        write_step(&paths.state_file, Step::RoleChanged)?;
        step = Step::RoleChanged;
    }
    if step == Step::RoleChanged {
        admin.end_sessions(user).await?;
    }
    let _ = std::fs::remove_file(&paths.state_file);
    Ok(())
}
