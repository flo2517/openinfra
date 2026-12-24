//! The start gate for a volume that a snapshot pass is reading, and the volumes a
//! container being started mounts. No Docker code here: the Docker runtime and the
//! pass itself live in agent-snapshot.
//!
//! Workloads mount named volumes only (the executor's mounts are all `VOLUME`), so
//! the gate compares volume names exactly. The one host bind the Agent makes, the
//! ADR-051 secrets directory, is never a volume a pass reads, so it is not compared.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

/// A start refused because the container is held, or mounts a volume a pass reads.
#[derive(Debug, thiserror::Error)]
#[error("container {0} is paused for a snapshot pass, or mounts a volume that one reads, and cannot be started or resumed until the pass ends")]
pub struct GateRefused(pub String);

/// A volume a pass wants is still in use by a start that has not answered yet.
#[derive(Debug, thiserror::Error)]
#[error("a container start on volume {0} has not answered yet; the pass is refused and pauses nothing until it has")]
pub struct StartInFlight(pub String);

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
    /// Starts past their check and not yet answered by Docker, per volume (PZ12).
    starting: BTreeMap<String, usize>,
}

/// Counts a start as in flight on its volumes until it is dropped. The start path
/// holds it from the gate check until Docker has answered (PZ12).
pub struct StartGuard {
    held: Arc<Mutex<Held>>,
    volumes: Vec<String>,
}

impl Drop for StartGuard {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        for name in &self.volumes {
            let remaining = match held.starting.get_mut(name) {
                Some(n) => {
                    *n -= 1;
                    *n
                }
                None => continue,
            };
            if remaining == 0 {
                held.starting.remove(name);
            }
        }
    }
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

    /// Checks the container and its volumes, and when they pass, counts the start as in
    /// flight on each volume until the guard drops. A pass cannot take one of those
    /// volumes while the guard is alive (PZ12).
    pub fn begin_start(
        &self,
        container: &str,
        volumes: &[&str],
    ) -> Result<StartGuard, GateRefused> {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        let blocked = held.containers.contains(container)
            || volumes.iter().any(|v| held.volumes.contains(*v));
        if blocked {
            return Err(GateRefused(container.to_owned()));
        }
        let names: Vec<String> = volumes.iter().map(|v| (*v).to_owned()).collect();
        for name in &names {
            *held.starting.entry(name.clone()).or_insert(0) += 1;
        }
        Ok(StartGuard {
            held: Arc::clone(&self.held),
            volumes: names,
        })
    }

    /// Holds one volume for a pass, before the pass lists its writers. Refused while a
    /// start is in flight on it, because that start may create a writer the list does
    /// not show yet (PZ12).
    pub fn hold_volume(&self, volume: &str) -> Result<(), StartInFlight> {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        if held.starting.get(volume).is_some_and(|n| *n > 0) {
            return Err(StartInFlight(volume.to_owned()));
        }
        held.volumes.insert(volume.to_owned());
        Ok(())
    }

    /// Holds the containers and the volume for one pass. Called by the snapshot pass
    /// only; the start path calls `begin_start`.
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

    #[test]
    fn a_start_in_flight_refuses_the_volume_hold_until_it_answers() {
        let gate = Gate::new();
        let guard = gate.begin_start("c1", &["vol"]).unwrap();
        assert!(
            gate.hold_volume("vol").is_err(),
            "a pass cannot take a volume a start is on"
        );
        drop(guard);
        assert!(gate.hold_volume("vol").is_ok());
        assert!(
            gate.begin_start("c2", &["vol"]).is_err(),
            "a start after the hold is refused"
        );
        gate.release_all(&[], "vol");
        assert!(gate.begin_start("c2", &["vol"]).is_ok());
    }

    #[test]
    fn two_starts_on_one_volume_keep_it_busy_until_both_answer() {
        let gate = Gate::new();
        let first = gate.begin_start("c1", &["vol"]).unwrap();
        let second = gate.begin_start("c2", &["vol"]).unwrap();
        drop(first);
        assert!(
            gate.hold_volume("vol").is_err(),
            "the second start is still in flight"
        );
        drop(second);
        assert!(gate.hold_volume("vol").is_ok());
    }
}
