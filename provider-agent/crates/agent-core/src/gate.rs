//! The start gate for a volume that a snapshot pass is reading, and the volumes a
//! container being started mounts. No Docker code here: the Docker runtime and the
//! pass itself live in agent-snapshot.
//!
//! Workloads mount named volumes only (the executor's mounts are all `VOLUME`), so
//! the gate compares volume names exactly. The one host bind the Agent makes, the
//! ADR-051 secrets directory, is never a volume a pass reads, so it is not compared.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// A start refused because the container is held, or mounts a volume a pass reads.
#[derive(Debug, thiserror::Error)]
#[error("container {0} is paused for a snapshot pass, or mounts a volume that one reads, and cannot be started or resumed until the pass ends")]
pub struct GateRefused(pub String);

/// The volumes a container being started mounts, by Docker volume name. The caller
/// must say which it is: `NoVolumes` is a claim that the container mounts none, so
/// an empty list is never passed by accident.
#[derive(Clone, Copy)]
pub enum StartMounts<'a> {
    Volumes(&'a [&'a str]),
    NoVolumes,
}

impl StartMounts<'_> {
    pub fn names(&self) -> &[&str] {
        match self {
            StartMounts::Volumes(v) => v,
            StartMounts::NoVolumes => &[],
        }
    }
}

/// What the passes hold: the containers they paused and the volumes they read. The
/// Agent's start path must ask the gate before starting or resuming a container. A
/// start is refused when the container is held, or when it mounts a volume being
/// read, so a new container on that volume waits as well.
#[derive(Clone, Default)]
pub struct Gate {
    held: Arc<Mutex<Held>>,
    /// Held for the whole of a snapshot pass in this process, and by the recovery
    /// that resumes an interrupted pass's containers. The two never run together, so
    /// recovery cannot resume a pass's containers while the pass reads them (PZ9).
    pass: Arc<Mutex<()>>,
}

#[derive(Default)]
struct Held {
    containers: BTreeSet<String>,
    volumes: BTreeSet<String>,
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the process-wide pass lock, or None when a pass or a recovery already
    /// holds it. Held until the guard drops.
    pub fn begin_pass(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        match self.pass.try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Ok when the container is not held and none of its volumes is being read.
    pub fn check_start(&self, container: &str, volumes: &[&str]) -> Result<(), GateRefused> {
        let held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        let blocked = held.containers.contains(container)
            || volumes.iter().any(|v| held.volumes.contains(*v));
        if blocked {
            return Err(GateRefused(container.to_owned()));
        }
        Ok(())
    }

    /// Holds the containers and the volume for one pass. Called by the snapshot pass
    /// only; the start path calls `check_start`.
    pub fn hold(&self, ids: &[String], volume: &str) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        held.containers.extend(ids.iter().cloned());
        held.volumes.insert(volume.to_owned());
    }

    /// Releases what `hold` took. Called by the snapshot pass only.
    pub fn release_all(&self, ids: &[String], volume: &str) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        for id in ids {
            held.containers.remove(id);
        }
        held.volumes.remove(volume);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_container_mounting_a_read_volume_by_name_is_refused() {
        let gate = Gate::new();
        gate.hold(&["db".to_string()], "pg-data");
        assert!(gate.check_start("new", &["pg-data"]).is_err());
        assert!(gate.check_start("new", &["other"]).is_ok());
        assert!(gate.check_start("db", &[]).is_err());
        gate.release_all(&["db".to_string()], "pg-data");
        assert!(gate.check_start("new", &["pg-data"]).is_ok());
    }
}
