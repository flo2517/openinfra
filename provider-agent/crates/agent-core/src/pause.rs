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

/// A marker that cannot be looked up counts as a pause: an Agent that is not
/// sure does not ask for work.
pub fn is_paused(state_path: &Path) -> bool {
    match fs::symlink_metadata(marker(state_path)) {
        Ok(_) => true,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_lasts_until_it_is_resumed() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".openinfra-state");
        assert!(!is_paused(&state));
        pause(&state).unwrap();
        pause(&state).unwrap();
        assert!(is_paused(&state));
        resume(&state).unwrap();
        resume(&state).unwrap();
        assert!(!is_paused(&state));
    }

    #[test]
    fn a_marker_that_cannot_be_looked_up_counts_as_a_pause() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        // Its parent is a file, so the lookup fails with something else than "not found".
        assert!(is_paused(&file.join("state")));
    }
}
