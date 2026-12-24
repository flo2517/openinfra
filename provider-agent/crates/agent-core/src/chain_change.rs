//! The operator's word on a change of chain.
//!
//! An Agent that finds workloads of another chain cannot tell a testnet that
//! started over from a wrong chain spec. It stops nothing and takes no new work
//! until the operator names the new chain. The running Agent holds the lock of
//! its state, so `agent-cli confirm-chain` and the Agent talk through two files
//! beside it: what the Agent waits for, and the operator's answer.

use crate::local_state::ChainChange;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfirmError {
    #[error("the Agent waits for no confirmation (no {0}): is it running, and with this config?")]
    NothingToConfirm(PathBuf),
    #[error("the Agent is on the chain {running}, not {named}: nothing was confirmed")]
    WrongGenesis { running: String, named: String },
    #[error("{0}: {1}")]
    Io(PathBuf, io::Error),
    #[error("{0} is not readable: {1}")]
    Malformed(PathBuf, serde_json::Error),
}

/// What the Agent waits for, as the command reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChange {
    pub genesis: String,
    /// (workload id, lease id) of what a confirmation stops.
    pub workloads: Vec<(String, String)>,
}

impl From<&ChainChange> for PendingChange {
    fn from(change: &ChainChange) -> Self {
        Self {
            genesis: hex::encode(change.genesis),
            workloads: change.workloads.clone(),
        }
    }
}

pub(crate) fn beside(state_path: &Path, suffix: &str) -> PathBuf {
    let mut path = state_path.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

fn pending_path(state_path: &Path) -> PathBuf {
    beside(state_path, "-chain-change.json")
}

fn answer_path(state_path: &Path) -> PathBuf {
    beside(state_path, "-chain-confirmed")
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = beside(path, ".tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    // The new name itself is on disk only once its directory is.
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::File::open(directory)?.sync_all()
}

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The Agent's side: says what it waits for.
pub fn announce(state_path: &Path, change: &ChainChange) -> io::Result<()> {
    let encoded = serde_json::to_vec_pretty(&PendingChange::from(change))?;
    write(&pending_path(state_path), &encoded)
}

/// The Agent's side: it waits for nothing, and an older answer counts no more.
pub fn withdraw(state_path: &Path) -> io::Result<()> {
    remove(&pending_path(state_path))?;
    remove(&answer_path(state_path))
}

/// The Agent's side: the genesis the operator named, read once.
pub fn take_answer(state_path: &Path) -> io::Result<Option<[u8; 32]>> {
    let path = answer_path(state_path);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    remove(&path)?;
    let mut genesis = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut genesis)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(Some(genesis))
}

/// The operator's side. Refused unless `genesis` is the chain the Agent is on.
pub fn confirm(state_path: &Path, genesis: [u8; 32]) -> Result<PendingChange, ConfirmError> {
    let path = pending_path(state_path);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ConfirmError::NothingToConfirm(path))
        }
        Err(error) => return Err(ConfirmError::Io(path, error)),
    };
    let pending: PendingChange =
        serde_json::from_slice(&bytes).map_err(|error| ConfirmError::Malformed(path, error))?;
    let named = hex::encode(genesis);
    if pending.genesis != named {
        return Err(ConfirmError::WrongGenesis {
            running: pending.genesis,
            named,
        });
    }
    let answer = answer_path(state_path);
    write(&answer, named.as_bytes()).map_err(|error| ConfirmError::Io(answer, error))?;
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_chain_the_agent_is_on_can_be_confirmed_and_once() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".openinfra-state");
        let change = ChainChange {
            genesis: [0xbb; 32],
            workloads: vec![("old".to_string(), "42".to_string())],
        };
        assert!(matches!(
            confirm(&state, [0xbb; 32]),
            Err(ConfirmError::NothingToConfirm(_))
        ));
        announce(&state, &change).unwrap();
        assert!(matches!(
            confirm(&state, [0xaa; 32]),
            Err(ConfirmError::WrongGenesis { .. })
        ));
        assert_eq!(take_answer(&state).unwrap(), None, "nothing was written");

        assert_eq!(
            confirm(&state, [0xbb; 32]).unwrap().workloads,
            change.workloads
        );
        assert_eq!(take_answer(&state).unwrap(), Some([0xbb; 32]));
        assert_eq!(take_answer(&state).unwrap(), None, "read once");

        confirm(&state, [0xbb; 32]).unwrap();
        withdraw(&state).unwrap();
        assert_eq!(take_answer(&state).unwrap(), None);
    }
}
