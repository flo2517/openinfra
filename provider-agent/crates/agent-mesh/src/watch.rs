//! Which interfaces the Agent is still looking after. An Agent that stopped
//! cannot revoke a peer, so the helper removes an interface whose peer set was
//! not given for a while (ADR-065 §6).

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::private_file;

/// The Agent sets every meshed lease's peers at each pass, about every 10 s.
pub(crate) const SILENT_AFTER: Duration = Duration::from_secs(120);

struct Watched {
    container_id: String,
    since: Instant,
}

#[derive(Default)]
pub(crate) struct Watch {
    leases: BTreeMap<u64, Watched>,
    /// Lease and container ids, kept so that a restarted helper still knows.
    file: Option<PathBuf>,
}

impl Watch {
    /// What `file` lists starts its delay at `now`. A list that cannot be
    /// parsed is started again: a helper that did not start would remove
    /// nothing for anyone.
    pub(crate) fn load(file: PathBuf, now: Instant) -> io::Result<Self> {
        let listed: BTreeMap<u64, String> = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                tracing::error!(
                    %error,
                    file = %file.display(),
                    "the mesh lease list is damaged: starting with an empty one"
                );
                BTreeMap::new()
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
        let leases = listed
            .into_iter()
            .map(|(lease_id, container_id)| {
                let watched = Watched {
                    container_id,
                    since: now,
                };
                (lease_id, watched)
            })
            .collect();
        Ok(Self {
            leases,
            file: Some(file),
        })
    }

    /// The container that has the lease's interface, when it is another one.
    pub(crate) fn earlier(&self, lease_id: u64, container_id: &str) -> Option<String> {
        self.leases
            .get(&lease_id)
            .filter(|w| w.container_id != container_id)
            .map(|w| w.container_id.clone())
    }

    /// An interface exists. Attaching again does not restart the delay: only a
    /// peer set does.
    pub(crate) fn attached(&mut self, lease_id: u64, container_id: &str, now: Instant) {
        if self
            .leases
            .get(&lease_id)
            .is_some_and(|w| w.container_id == container_id)
        {
            return;
        }
        let watched = Watched {
            container_id: container_id.to_string(),
            since: now,
        };
        self.leases.insert(lease_id, watched);
        self.save();
    }

    pub(crate) fn peers_set(&mut self, lease_id: u64, now: Instant) {
        if let Some(watched) = self.leases.get_mut(&lease_id) {
            watched.since = now;
        }
    }

    pub(crate) fn detached(&mut self, lease_id: u64) {
        if self.leases.remove(&lease_id).is_some() {
            self.save();
        }
    }

    pub(crate) fn silent(&self, now: Instant) -> Vec<(u64, String)> {
        self.leases
            .iter()
            .filter(|(_, w)| now.saturating_duration_since(w.since) > SILENT_AFTER)
            .map(|(lease_id, w)| (*lease_id, w.container_id.clone()))
            .collect()
    }

    fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        let listed: BTreeMap<u64, &str> = self
            .leases
            .iter()
            .map(|(lease_id, w)| (*lease_id, w.container_id.as_str()))
            .collect();
        let saved = serde_json::to_vec(&listed)
            .map_err(io::Error::from)
            .and_then(|bytes| private_file::replace(file, &bytes));
        if let Err(error) = saved {
            tracing::warn!(%error, "cannot save the mesh lease list");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AFTER: Duration = Duration::from_secs(121);

    #[test]
    fn only_a_peer_set_keeps_an_interface() {
        let start = Instant::now();
        let mut watch = Watch::default();
        watch.attached(7, "a", start);
        watch.attached(8, "b", start);
        assert_eq!(watch.silent(start + SILENT_AFTER), []);
        watch.peers_set(7, start + AFTER);
        // Attaching again, as every pass does, is not looking after it.
        watch.attached(8, "b", start + AFTER);
        assert_eq!(watch.silent(start + AFTER), [(8, "b".to_string())]);
        watch.detached(8);
        assert_eq!(watch.silent(start + AFTER), []);
    }

    #[test]
    fn a_damaged_list_is_replaced_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mesh-leases.json");
        std::fs::write(&file, b"{\"7\": ").unwrap();
        let start = Instant::now();
        let mut watch = Watch::load(file.clone(), start).unwrap();
        assert_eq!(watch.silent(start + AFTER), []);
        watch.attached(8, "b", start);
        let again = Watch::load(file, start).unwrap();
        assert_eq!(again.silent(start + AFTER), [(8, "b".to_string())]);
    }

    #[test]
    fn a_restarted_helper_still_knows_the_interfaces() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mesh-leases.json");
        let start = Instant::now();
        let mut watch = Watch::load(file.clone(), start).unwrap();
        watch.attached(7, "a", start);
        let restarted = Watch::load(file, start + AFTER).unwrap();
        assert_eq!(restarted.silent(start + AFTER), []);
        assert_eq!(
            restarted.silent(start + AFTER + AFTER),
            [(7, "a".to_string())]
        );
    }
}
