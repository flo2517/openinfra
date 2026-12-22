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

/// The recorded state: the step, and a commitment to the password it belongs to. The commitment
/// is a SHA-256 over a domain label, a random per-rotation salt and the password. The salt is
/// drawn when a rotation starts and kept with the commitment, so equal passwords give unrelated
/// records and a guess cannot be checked without the salt and one hash per guess.
fn commitment(salt: &[u8; 16], password: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"pgdb-rotation-v2\0");
    h.update(salt);
    h.update(password.as_bytes());
    h.finalize().into()
}

fn fresh_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
    salt
}

fn unhex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn hex16(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Overwrites a file with zeros before it is removed, so the record does not outlive the rotation
/// in the clear on the disk.
fn wipe_and_remove(path: &Path) {
    use std::io::Write;
    if let Ok(meta) = std::fs::metadata(path) {
        if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
            let zeros = vec![0u8; meta.len() as usize];
            let _ = file.write_all(&zeros).and_then(|_| file.sync_all());
        }
    }
    let _ = std::fs::remove_file(path);
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `Some((step, salt, commitment))` for a recorded state, `None` when there is none or it predates
/// the salt (then the rotation restarts from its first step).
fn read_state(path: &Path) -> Result<Option<(Step, [u8; 16], String)>, PgError> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let mut parts = text.split_whitespace();
            match (parts.next(), parts.next(), parts.next()) {
                (Some(step), Some(salt), Some(commit)) => {
                    let step = Step::parse(step)
                        .ok_or_else(|| PgError::Refused("corrupt rotation state".into()))?;
                    let salt = unhex16(salt)
                        .ok_or_else(|| PgError::Refused("corrupt rotation state".into()))?;
                    Ok(Some((step, salt, commit.to_string())))
                }
                _ => Ok(None),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(PgError::Refused(format!("rotation state unreadable: {e}"))),
    }
}

fn write_state(path: &Path, step: Step, salt: &[u8; 16], commit: &str) -> Result<(), PgError> {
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
    file.write_all(format!("{} {} {commit}\n", step.as_str(), hex16(salt)).as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| PgError::Refused(e.to_string()))?;
    drop(file);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| PgError::Refused(e.to_string()))?;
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
    crate::validate_ident("username", user)?;
    if new_password.is_empty() {
        return Err(PgError::Refused("an empty password is refused".into()));
    }
    // The state sits beside the password file, on the same store, never somewhere else.
    if paths.state_file.parent() != paths.password_file.parent() {
        return Err(PgError::Refused(
            "the rotation state must sit beside the password file".into(),
        ));
    }
    // A recorded step that belongs to another password is not resumed: the rotation restarts
    // from its first step with a new salt, so the file and the role are set to the same password.
    let (mut step, salt) = match read_state(&paths.state_file)? {
        Some((recorded, salt, recorded_commit))
            if hex32(&commitment(&salt, new_password)) == recorded_commit =>
        {
            (recorded, salt)
        }
        _ => (Step::Start, fresh_salt()),
    };
    let commit = hex32(&commitment(&salt, new_password));
    if step == Step::Start {
        write_password_atomic(&paths.password_file, new_password)?;
        write_state(&paths.state_file, Step::SecretWritten, &salt, &commit)?;
        step = Step::SecretWritten;
    }
    if step == Step::SecretWritten {
        let verifier = scram_verifier(new_password, &fresh_salt(), SCRAM_ITERATIONS)?;
        admin.alter_password(user, &verifier).await?;
        write_state(&paths.state_file, Step::RoleChanged, &salt, &commit)?;
        step = Step::RoleChanged;
    }
    if step == Step::RoleChanged {
        admin.end_sessions(user).await?;
    }
    wipe_and_remove(&paths.state_file);
    Ok(())
}
