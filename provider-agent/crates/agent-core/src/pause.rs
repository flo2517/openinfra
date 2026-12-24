//! The operator's pause: this provider offers nothing until it is resumed.
//!
//! The running Agent holds the lock of its state, so `agent-cli pause` leaves a
//! file beside it, as [`crate::chain_change`] does. The file outlives a restart,
//! and only `agent-cli resume` removes it. Workloads already placed never read it.

use crate::chain_change::{beside, remove, write};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn marker(state_path: &Path) -> PathBuf {
    beside(state_path, "-paused")
}

pub fn pause(state_path: &Path) -> io::Result<()> {
    write(&marker(state_path), b"paused by agent-cli pause\n")
}

pub fn resume(state_path: &Path) -> io::Result<()> {
    remove(&marker(state_path))
}

/// Whether the operator paused this Agent. An error is no answer: the caller then
/// asks for no work ([`takes_work`]), and withdraws nothing either.
pub fn is_paused(state_path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(marker(state_path)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether the Agent may ask for work: only when it is known not to be paused.
pub fn takes_work(state_path: &Path) -> bool {
    matches!(is_paused(state_path), Ok(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_lasts_until_it_is_resumed() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".openinfra-state");
        assert!(takes_work(&state));
        pause(&state).unwrap();
        pause(&state).unwrap();
        assert!(is_paused(&state).unwrap() && !takes_work(&state));
        resume(&state).unwrap();
        resume(&state).unwrap();
        assert!(!is_paused(&state).unwrap() && takes_work(&state));
    }

    #[test]
    fn a_marker_that_cannot_be_looked_up_is_no_pause_and_asks_for_no_work() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        // Its parent is a file, so the lookup fails with something else than "not found".
        let state = file.join("state");
        assert!(is_paused(&state).is_err() && !takes_work(&state));
    }
}
