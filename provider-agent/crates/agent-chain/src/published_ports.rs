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

#[derive(Serialize, Deserialize)]
struct Saved {
    range: String,
    leases: BTreeMap<u64, u16>,
}

/// The lease-to-port choices, kept on disk next to the slot floors.
#[derive(Debug)]
pub struct PublishedPorts {
    path: PathBuf,
    range: PortRange,
    leases: BTreeMap<u64, u16>,
}

impl PublishedPorts {
    /// Opens the choices at `path` for `range`. A file made for another range is refused.
    pub fn open(path: &Path, range: PortRange) -> Result<Self, PortError> {
        let leases = match std::fs::read(path) {
            Ok(bytes) => {
                let saved: Saved =
                    serde_json::from_slice(&bytes).map_err(|e| PortError::Io(e.to_string()))?;
                if saved.range != range.text() {
                    return Err(PortError::RangeChanged(path.display().to_string()));
                }
                saved.leases
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(PortError::Io(e.to_string())),
        };
        Ok(Self {
            path: path.to_path_buf(),
            range,
            leases,
        })
    }

    pub fn get(&self, lease: u64) -> Option<u16> {
        self.leases.get(&lease).copied()
    }

    /// The lease's port: the one it already has, or the lowest free port in the range.
    pub fn port_for(&mut self, lease: u64) -> Result<u16, PortError> {
        if let Some(p) = self.get(lease) {
            return Ok(p);
        }
        let used: std::collections::BTreeSet<u16> = self.leases.values().copied().collect();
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

    /// Frees the lease's port once the lease has ended. A lease with no port is a no-op.
    pub fn release(&mut self, lease: u64) -> Result<(), PortError> {
        let Some(port) = self.leases.remove(&lease) else {
            return Ok(());
        };
        if let Err(e) = self.save() {
            self.leases.insert(lease, port);
            return Err(e);
        }
        Ok(())
    }

    fn save(&self) -> Result<(), PortError> {
        let saved = Saved {
            range: self.range.text(),
            leases: self.leases.clone(),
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
        assert_eq!(p.port_for(7).unwrap(), 20000);
        assert_eq!(p.port_for(8).unwrap(), 20001);
        assert_eq!(p.port_for(7).unwrap(), 20000, "a lease keeps its port");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_restart_keeps_the_choices() {
        let d = dir("restart");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20999").unwrap();
        {
            let mut p = PublishedPorts::open(&path, r).unwrap();
            p.port_for(7).unwrap();
            p.port_for(8).unwrap();
        }
        let mut again = PublishedPorts::open(&path, r).unwrap();
        assert_eq!(again.get(7), Some(20000));
        assert_eq!(again.get(8), Some(20001));
        assert_eq!(
            again.port_for(9).unwrap(),
            20002,
            "a new lease skips the kept ports"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_lease_end_frees_its_port_for_reuse() {
        let d = dir("release");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20001").unwrap();
        let mut p = PublishedPorts::open(&path, r).unwrap();
        p.port_for(7).unwrap();
        p.port_for(8).unwrap();
        p.release(7).unwrap();
        assert_eq!(
            p.port_for(9).unwrap(),
            20000,
            "the freed port is the lowest free one"
        );
        p.release(42).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_full_range_is_exhausted_and_a_changed_range_is_refused() {
        let d = dir("full");
        let path = d.join("ports.json");
        let r = PortRange::parse("20000-20000").unwrap();
        let mut p = PublishedPorts::open(&path, r).unwrap();
        p.port_for(7).unwrap();
        assert_eq!(p.port_for(8), Err(PortError::Exhausted));
        assert_eq!(
            PublishedPorts::open(&path, PortRange::parse("30000-30010").unwrap()).err(),
            Some(PortError::RangeChanged(path.display().to_string()))
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
