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
    async fn alter_password(&self, user: &str, password: &str) -> Result<(), PgError>;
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

fn write_password_atomic(path: &Path, password: &str) -> Result<(), PgError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, password).map_err(|e| PgError::Refused(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| PgError::Refused(e.to_string()))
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
        admin.alter_password(user, new_password).await?;
        write_step(&paths.state_file, Step::RoleChanged)?;
        step = Step::RoleChanged;
    }
    if step == Step::RoleChanged {
        admin.end_sessions(user).await?;
    }
    let _ = std::fs::remove_file(&paths.state_file);
    Ok(())
}
