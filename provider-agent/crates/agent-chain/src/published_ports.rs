//! The Agent's published ports P (ADR-069 Amendment 5, section 3): one per lease, chosen from a
//! configured range, kept in the state folder so a restart keeps it, and freed when the lease ends.
//! No range configured means the feature is off: the caller then builds no `PublishedPorts`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PortError {
    #[error("the published port range is not 'low-high' with 1 <= low <= high")]
    BadRange,
    #[error("the published port choices in {0} were made for another range; refusing to reuse them. Delete that file only when no lease uses this gateway, then start the Agent again")]
    RangeChanged(String),
    #[error("every published port in the range is in use")]
    Exhausted,
    #[error("the port choices could not be read or saved: {0}")]
    Io(String),
}

/// An inclusive range of published ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub low: u16,
    pub high: u16,
}

impl PortRange {
    /// Parses "low-high", for example "20000-20999".
    pub fn parse(s: &str) -> Result<Self, PortError> {
        let (lo, hi) = s.split_once('-').ok_or(PortError::BadRange)?;
        let low: u16 = lo.trim().parse().map_err(|_| PortError::BadRange)?;
        let high: u16 = hi.trim().parse().map_err(|_| PortError::BadRange)?;
        if low == 0 || low > high {
            return Err(PortError::BadRange);
        }
        Ok(Self { low, high })
    }

    fn text(&self) -> String {
        format!("{}-{}", self.low, self.high)
    }
}

/// How long a freed port stays unused, so a late packet or a stale route cannot reach the next lease
/// (AW6).
pub const FREED_HOLD_SECS: u64 = 3600;

/// The gateway of each slot of a lease that has a line.
pub type SlotLines = BTreeMap<u8, [u8; 32]>;

#[derive(Serialize, Deserialize)]
struct Saved {
    range: String,
    leases: BTreeMap<u64, u16>,
    /// The container port C of each lease with an accepted declaration (AW10): kept on disk, so a
    /// restart does not bring version 1 back for a lease that has one.
    #[serde(default)]
    containers: BTreeMap<u64, u16>,
    /// Freed ports and the time each was freed (AW6).
    #[serde(default)]
    freed: Vec<(u16, u64)>,
    /// The gateways the relay was sent a line for, per lease (AW3).
    #[serde(default)]
    slots: BTreeMap<u64, SlotLines>,
}

/// The lease-to-port choices, kept on disk next to the slot floors.
#[derive(Debug)]
pub struct PublishedPorts {
    path: PathBuf,
    range: PortRange,
    leases: BTreeMap<u64, u16>,
    containers: BTreeMap<u64, u16>,
    freed: Vec<(u16, u64)>,
    slots: BTreeMap<u64, SlotLines>,
}

impl PublishedPorts {
    /// Opens the choices at `path` for `range`. A file made for another range is refused.
    pub fn open(path: &Path, range: PortRange) -> Result<Self, PortError> {
        let saved = match std::fs::read(path) {
            Ok(bytes) => {
                let saved: Saved =
                    serde_json::from_slice(&bytes).map_err(|e| PortError::Io(e.to_string()))?;
                if saved.range != range.text() {
                    return Err(PortError::RangeChanged(path.display().to_string()));
                }
                saved
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved {
                range: range.text(),
                leases: BTreeMap::new(),
                containers: BTreeMap::new(),
                freed: Vec::new(),
                slots: BTreeMap::new(),
            },
            Err(e) => return Err(PortError::Io(e.to_string())),
        };
        Ok(Self {
            path: path.to_path_buf(),
            range,
            leases: saved.leases,
            containers: saved.containers,
            freed: saved.freed,
            slots: saved.slots,
        })
    }

    pub fn get(&self, lease: u64) -> Option<u16> {
        self.leases.get(&lease).copied()
    }

    /// The container port C recorded for a lease with an accepted declaration.
    /// The leases that hold a port, so that one which ended while the Agent was down is still
    /// visited and freed.
    pub fn leased(&self) -> Vec<u64> {
        self.leases.keys().copied().collect()
    }

    pub fn container_port(&self, lease: u64) -> Option<u16> {
        self.containers.get(&lease).copied()
    }

    /// Records C for a lease (AW10), saved before it is used.
    pub fn set_container_port(&mut self, lease: u64, port: u16) -> Result<(), PortError> {
        let old = self.containers.insert(lease, port);
        if let Err(e) = self.save() {
            match old {
                Some(v) => self.containers.insert(lease, v),
                None => self.containers.remove(&lease),
            };
            return Err(e);
        }
        Ok(())
    }

    /// The lease's port, with the clock read now (see `port_for_at`).
    pub fn port_for(&mut self, lease: u64) -> Result<u16, PortError> {
        self.port_for_at(lease, unix_now())
    }

    /// The lease's port: the one it already has, or the lowest port in the range that is neither in
    /// use nor freed within the hold (AW6). Called only once a declaration is accepted (AW9).
    pub fn port_for_at(&mut self, lease: u64, now: u64) -> Result<u16, PortError> {
        if let Some(p) = self.get(lease) {
            return Ok(p);
        }
        self.freed
            .retain(|(_, at)| now < at.saturating_add(FREED_HOLD_SECS));
        let used: std::collections::BTreeSet<u16> = self
            .leases
            .values()
            .copied()
            .chain(self.freed.iter().map(|(p, _)| *p))
            .collect();
        let port = (self.range.low..=self.range.high)
            .find(|p| !used.contains(p))
            .ok_or(PortError::Exhausted)?;
        self.leases.insert(lease, port);
        if let Err(e) = self.save() {
            self.leases.remove(&lease);
            return Err(e);
        }
        Ok(port)
    }

    /// Frees the lease's port and its C once the lease has ended. The port stays unused for the hold.
    /// A lease with no port is a no-op.
    /// Frees the lease's port with the clock read now (see `release_at`).
    pub fn release(&mut self, lease: u64) -> Result<(), PortError> {
        self.release_at(lease, unix_now())
    }

    pub fn release_at(&mut self, lease: u64, now: u64) -> Result<(), PortError> {
        let Some(port) = self.leases.remove(&lease) else {
            return Ok(());
        };
        let container = self.containers.remove(&lease);
        let slots = self.slots.remove(&lease);
        self.freed.push((port, now));
        if let Err(e) = self.save() {
            self.freed.pop();
            self.leases.insert(lease, port);
            if let Some(c) = container {
                self.containers.insert(lease, c);
            }
            if let Some(l) = slots {
                self.slots.insert(lease, l);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Which gateway each slot of the lease has a line for (AW3, AW13).
    pub fn slot_lines(&self, lease: u64) -> SlotLines {
        self.slots.get(&lease).cloned().unwrap_or_default()
    }

    /// The gateways the relay holds a line for this lease, each once.
    pub fn held_gateways(&self, lease: u64) -> Vec<[u8; 32]> {
        self.slot_lines(lease)
            .into_values()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Records the lease's lines, slot by slot, once the relay's table has them. When none is left,
    /// the saved container port goes too (AW11): C lives as long as one accepted declaration
    /// stands.
    pub fn record_lines(&mut self, lease: u64, lines: SlotLines) -> Result<(), PortError> {
        if lines == self.slot_lines(lease)
            && (!lines.is_empty() || !self.containers.contains_key(&lease))
        {
            return Ok(());
        }
        let old = match lines.is_empty() {
            true => self.slots.remove(&lease),
            false => self.slots.insert(lease, lines),
        };
        let forgotten = match self.slots.contains_key(&lease) {
            true => None,
            false => self.containers.remove(&lease),
        };
        if let Err(e) = self.save() {
            match old {
                Some(v) => self.slots.insert(lease, v),
                None => self.slots.remove(&lease),
            };
            if let Some(c) = forgotten {
                self.containers.insert(lease, c);
            }
            return Err(e);
        }
        Ok(())
    }

    /// The container ports saved for leases that still hold a line (AW10): read back at start, so
    /// the first records after a restart are already version 2.
    pub fn saved_containers(&self) -> Vec<(u64, u16)> {
        self.containers
            .iter()
            .filter(|(lease, _)| self.slots.contains_key(lease))
            .map(|(lease, port)| (*lease, *port))
            .collect()
    }

    fn save(&self) -> Result<(), PortError> {
        let saved = Saved {
            range: self.range.text(),
            leases: self.leases.clone(),
            containers: self.containers.clone(),
            freed: self.freed.clone(),
            slots: self.slots.clone(),
        };
        let bytes = serde_json::to_vec(&saved).map_err(|e| PortError::Io(e.to_string()))?;
        let tmp = self.path.with_extension("json.tmp");
        let io = |e: std::io::Error| PortError::Io(e.to_string());
        {
            let mut f = {
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    o.mode(0o600);
                }
                o.open(&tmp).map_err(io)?
            };
            f.write_all(&bytes).map_err(io)?;
            f.sync_all().map_err(io)?;
        }
        std::fs::rename(&tmp, &self.path).map_err(io)?;
        Ok(())
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ports-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_range_parses_and_a_bad_one_is_refused() {
        assert_eq!(
            PortRange::parse("20000-20999").unwrap(),
            PortRange {
                low: 20000,
                high: 20999
            }
        );
        for bad in ["", "20000", "0-10", "30-20", "a-b", "20000-70000"] {
            assert_eq!(PortRange::parse(bad), Err(PortError::BadRange), "{bad}");
        }
    }

    #[test]
    fn each_lease_gets_the_lowest_free_port_and_keeps_it() {
        let d = dir("lowest");
        let r = PortRange::parse("20000-20002").unwrap();
        let mut p = PublishedPorts::open(&d.join("ports.json"), r).unwrap();
        assert_eq!(p.port_for_at(7, 1_000).unwrap(), 20000);
        assert_eq!(p.port_for_at(8, 1_000).unwrap(), 20001);
        assert_eq!(
            p.port_for_at(7, 1_000).unwrap(),
            20000,
            "a lease keeps its port"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_restart_keeps_the_choices() {
        let d = dir("restart");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        {
            let mut p = PublishedPorts::open(&path, r).unwrap();
            p.port_for_at(7, 1_000).unwrap();
            p.port_for_at(8, 1_000).unwrap();
        }
        let mut again = PublishedPorts::open(&path, r).unwrap();
        assert_eq!(again.get(7), Some(20000));
        assert_eq!(again.get(8), Some(20001));
        assert_eq!(
            again.port_for_at(9, 1_000).unwrap(),
            20002,
            "a new lease skips the kept ports"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_freed_port_is_held_for_an_hour_then_reused() {
        let d = dir("release");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20001").unwrap();
        let mut p = PublishedPorts::open(&path, r).unwrap();
        p.port_for_at(7, 1_000).unwrap();
        p.port_for_at(8, 1_000).unwrap();
        p.release_at(7, 5_000).unwrap();
        assert_eq!(
            p.port_for_at(9, 5_010),
            Err(PortError::Exhausted),
            "the freed port is held for the hour (AW6)"
        );
        assert_eq!(p.port_for_at(9, 5_000 + FREED_HOLD_SECS).unwrap(), 20000);
        p.release_at(42, 1_000).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_full_range_is_exhausted_and_a_changed_range_is_refused() {
        let d = dir("full");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20000").unwrap();
        let mut p = PublishedPorts::open(&path, r).unwrap();
        p.port_for_at(7, 1_000).unwrap();
        assert_eq!(p.port_for_at(8, 1_000), Err(PortError::Exhausted));
        assert_eq!(
            PublishedPorts::open(&path, PortRange::parse("30000-30010").unwrap()).err(),
            Some(PortError::RangeChanged(path.display().to_string()))
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_container_port_is_kept_on_disk_across_a_restart() {
        let d = dir("container");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        {
            let mut p = PublishedPorts::open(&path, r).unwrap();
            p.port_for_at(7, 1_000).unwrap();
            p.set_container_port(7, 8080).unwrap();
        }
        let again = PublishedPorts::open(&path, r).unwrap();
        assert_eq!(
            again.container_port(7),
            Some(8080),
            "a restart keeps C (AW10)"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_from_before_these_fields_still_loads() {
        let d = dir("old-file");
        let path = d.join("ports.json");
        std::fs::write(&path, br#"{"range":"20000-20999","leases":{"7":20000}}"#).unwrap();
        let r = PortRange::parse("20000-20999").unwrap();
        let p = PublishedPorts::open(&path, r).unwrap();
        assert_eq!(p.get(7), Some(20000));
        assert_eq!(p.container_port(7), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_full_range_refuses_a_new_lease_but_never_blocks_a_withdrawal() {
        let d = dir("full-withdraw");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20001").unwrap();
        let mut p = PublishedPorts::open(&path, r).unwrap();
        p.port_for_at(7, 1_000).unwrap();
        p.port_for_at(8, 1_000).unwrap();
        assert_eq!(p.port_for_at(9, 1_000), Err(PortError::Exhausted));
        p.release_at(7, 1_000).unwrap();
        assert_eq!(
            p.get(7),
            None,
            "a withdrawal frees its port with the range full (AW9)"
        );
        assert_eq!(p.get(8), Some(20001), "the other lease keeps its port");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn aw3_the_gateways_held_per_lease_survive_a_restart() {
        let d = dir("lines");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        {
            let mut p = PublishedPorts::open(&path, r).unwrap();
            p.record_lines(
                7,
                SlotLines::from([(0, [1; 32]), (1, [2; 32]), (2, [1; 32])]),
            )
            .unwrap();
        }
        let mut again = PublishedPorts::open(&path, r).unwrap();
        assert_eq!(again.held_gateways(7), vec![[1; 32], [2; 32]]);
        assert_eq!(again.slot_lines(7).get(&1), Some(&[2; 32]));
        again.record_lines(7, SlotLines::new()).unwrap();
        assert!(again.held_gateways(7).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn aw11_the_container_port_goes_with_the_last_line_and_not_before() {
        let d = dir("aw11");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        {
            let mut p = PublishedPorts::open(&path, r).unwrap();
            p.set_container_port(7, 80).unwrap();
            p.record_lines(7, SlotLines::from([(0, [1; 32]), (1, [2; 32])]))
                .unwrap();
            p.record_lines(7, SlotLines::from([(1, [2; 32])])).unwrap();
            assert_eq!(p.container_port(7), Some(80), "another line still stands");
            p.record_lines(7, SlotLines::new()).unwrap();
            assert_eq!(
                p.container_port(7),
                None,
                "the last line is gone, so C is forgotten"
            );
        }
        let again = PublishedPorts::open(&path, r).unwrap();
        assert_eq!(
            again.container_port(7),
            None,
            "and stays forgotten after a restart"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn aw10_saved_container_ports_are_read_back_only_for_leases_with_a_line() {
        let d = dir("aw10");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        {
            let mut p = PublishedPorts::open(&path, r).unwrap();
            p.set_container_port(7, 8080).unwrap();
            p.record_lines(7, SlotLines::from([(0, [1; 32])])).unwrap();
            p.set_container_port(8, 9090).unwrap();
        }
        let again = PublishedPorts::open(&path, r).unwrap();
        assert_eq!(again.saved_containers(), vec![(7, 8080)]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_repeat_record_of_the_same_lines_changes_nothing_and_writes_nothing() {
        let d = dir("repeat-lines");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        let lines = SlotLines::from([(0, [1; 32]), (1, [2; 32])]);
        let mut p = PublishedPorts::open(&path, r).unwrap();
        p.set_container_port(7, 8080).unwrap();
        p.record_lines(7, lines.clone()).unwrap();
        p.record_lines(7, lines.clone()).unwrap();
        assert_eq!(p.slot_lines(7), lines);
        assert_eq!(p.container_port(7), Some(8080), "a repeat keeps C");
        // Once the state cannot be written, a repeat still succeeds: it needs no write.
        std::fs::remove_dir_all(&d).unwrap();
        p.record_lines(7, lines.clone()).unwrap();
        assert_eq!(p.slot_lines(7), lines);
        assert_eq!(p.container_port(7), Some(8080));
    }

    #[test]
    fn a_failed_release_keeps_the_port_the_lines_and_the_container_port() {
        let d = dir("failed-release");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        let mut p = PublishedPorts::open(&path, r).unwrap();
        p.port_for_at(7, 1_000).unwrap();
        p.set_container_port(7, 8080).unwrap();
        p.record_lines(7, SlotLines::from([(0, [1; 32])])).unwrap();
        // The next save cannot be written, so the release fails.
        std::fs::remove_dir_all(&d).unwrap();
        assert!(p.release_at(7, 1_000).is_err());
        assert_eq!(
            p.get(7),
            Some(20000),
            "the port stays held for the next pass"
        );
        assert_eq!(p.leased(), vec![7], "the lease is still visited");
        assert_eq!(p.container_port(7), Some(8080));
        assert_eq!(p.held_gateways(7), vec![[1; 32]]);
    }
}
