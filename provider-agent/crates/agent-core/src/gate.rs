//! The start gate for a volume that a snapshot pass is reading, and the mounts a
//! container being started declares. No Docker code here: the Docker runtime and the
//! pass itself live in agent-snapshot.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// A start refused because the container is held, or mounts a volume a pass reads.
#[derive(Debug, thiserror::Error)]
#[error("container {0} is paused for a snapshot pass, or mounts a volume that one reads, and cannot be started or resumed until the pass ends")]
pub struct GateRefused(pub String);

/// What the passes hold: the containers they paused and the volumes they read. The
/// Agent's start path must ask the gate before starting or resuming a container. A
/// start is refused when the container is held, or when one of its mounts overlaps
/// a volume being read, so a new container on that volume waits as well.
#[derive(Clone, Default)]
pub struct Gate {
    held: Arc<Mutex<Held>>,
}

#[derive(Default)]
struct Held {
    containers: BTreeSet<String>,
    volumes: Vec<PathBuf>,
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ok when the container is not held and none of its mounts overlaps a volume
    /// being read.
    pub fn check_start(&self, container: &str, mounts: &[&Path]) -> Result<(), GateRefused> {
        let held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        let blocked = held.containers.contains(container)
            || mounts
                .iter()
                .any(|m| held.volumes.iter().any(|v| overlaps(v, m)));
        if blocked {
            return Err(GateRefused(container.to_owned()));
        }
        Ok(())
    }

    /// Holds the containers and the volume for one pass. Called by the snapshot pass
    /// only; the start path calls `check_start`.
    pub fn hold(&self, ids: &[String], volume: &Path) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        held.containers.extend(ids.iter().cloned());
        held.volumes.push(volume.to_path_buf());
    }

    /// Releases what `hold` took. Called by the snapshot pass only.
    pub fn release_all(&self, ids: &[String], volume: &Path) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        for id in ids {
            held.containers.remove(id);
        }
        if let Some(pos) = held.volumes.iter().position(|v| v == volume) {
            held.volumes.remove(pos);
        }
    }
}

/// The volumes a container being started mounts. The caller must say which it is:
/// `NoVolumes` is a claim that the container mounts none, so an empty list is never
/// passed by accident.
#[derive(Clone, Copy)]
pub enum StartMounts<'a> {
    Volumes(&'a [&'a Path]),
    NoVolumes,
}

impl StartMounts<'_> {
    pub fn paths(&self) -> &[&Path] {
        match self {
            StartMounts::Volumes(v) => v,
            StartMounts::NoVolumes => &[],
        }
    }
}

/// True when one path is the other or lies beneath it.
fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
