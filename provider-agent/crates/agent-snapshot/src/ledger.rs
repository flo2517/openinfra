//! The replay ledger of snapshot orders (ADR-057 §4.1, security review O2 and
//! the coordinator's rule). It keeps the highest sequence used per lease. A
//! sequence must be strictly above it, whatever the snapshot ID, so an older
//! order cannot come back after a newer one.
//!
//! The file ledger is written before a pass starts: `record` returns only after
//! the line is synced. A torn last line (no newline) was never synced, so no pass
//! started under it, and it is dropped on load. A malformed complete line fails
//! the open, so the Agent refuses to snapshot rather than guess.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("ledger io: {0}")]
    Io(#[from] io::Error),
    #[error("ledger line {line} is malformed")]
    Corrupt { line: usize },
    #[error("snapshots are refused until block {until_block} after a lost ledger")]
    Quarantined { until_block: u64 },
    #[error("the finalized block height is unknown; the ledger guard needs it")]
    HeightUnknown,
    #[error("sequence {got} is not above {last} for lease {lease}")]
    NotIncreasing { lease: u64, got: u64, last: u64 },
}

pub trait ReplayLedger {
    fn last_sequence(&self, lease_id: u64) -> Option<u64>;
    /// Records a sequence. Must not return `Ok` until the record is durable.
    fn record(&mut self, lease_id: u64, sequence: u64) -> Result<(), LedgerError>;
}

/// In memory, for tests. Not durable; the Agent uses [`FileLedger`].
#[derive(Default)]
pub struct MemoryLedger {
    last: HashMap<u64, u64>,
}

impl ReplayLedger for MemoryLedger {
    fn last_sequence(&self, lease_id: u64) -> Option<u64> {
        self.last.get(&lease_id).copied()
    }
    fn record(&mut self, lease_id: u64, sequence: u64) -> Result<(), LedgerError> {
        check_next(self.last_sequence(lease_id), lease_id, sequence)?;
        self.last.insert(lease_id, sequence);
        Ok(())
    }
}

fn check_next(last: Option<u64>, lease: u64, got: u64) -> Result<(), LedgerError> {
    match last {
        Some(l) if got <= l => Err(LedgerError::NotIncreasing {
            lease,
            got,
            last: l,
        }),
        _ => Ok(()),
    }
}

/// Append-only file of `"<lease> <sequence>\n"` lines, synced on every record.
pub struct FileLedger {
    file: File,
    last: HashMap<u64, u64>,
}

impl FileLedger {
    /// Opens or creates the ledger at `path`, loading the highest sequence per
    /// lease. A torn last line is truncated away.
    pub fn open(path: &Path) -> Result<Self, LedgerError> {
        let created = !path.exists();
        let mut bytes = Vec::new();
        if !created {
            File::open(path)?.read_to_end(&mut bytes)?;
        }
        // Everything up to the last newline was synced; the rest was not.
        let keep = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
        let mut last: HashMap<u64, u64> = HashMap::new();
        for (i, line) in bytes[..keep].split(|&b| b == b'\n').enumerate() {
            if line.is_empty() {
                continue; // the empty piece after the final newline
            }
            let text =
                std::str::from_utf8(line).map_err(|_| LedgerError::Corrupt { line: i + 1 })?;
            let mut parts = text.split(' ');
            let (lease, seq) = match (parts.next(), parts.next(), parts.next()) {
                (Some(l), Some(s), None) => (
                    l.parse::<u64>()
                        .map_err(|_| LedgerError::Corrupt { line: i + 1 })?,
                    s.parse::<u64>()
                        .map_err(|_| LedgerError::Corrupt { line: i + 1 })?,
                ),
                _ => return Err(LedgerError::Corrupt { line: i + 1 }),
            };
            let entry = last.entry(lease).or_insert(seq);
            *entry = (*entry).max(seq);
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        if keep < bytes.len() {
            file.set_len(keep as u64)?;
            file.sync_all()?;
        }
        if created {
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                File::open(dir)?.sync_all()?;
            }
        }
        Ok(Self { file, last })
    }
}

impl ReplayLedger for FileLedger {
    fn last_sequence(&self, lease_id: u64) -> Option<u64> {
        self.last.get(&lease_id).copied()
    }
    fn record(&mut self, lease_id: u64, sequence: u64) -> Result<(), LedgerError> {
        check_next(self.last_sequence(lease_id), lease_id, sequence)?;
        let line = format!("{lease_id} {sequence}\n");
        self.file.write_all(line.as_bytes())?;
        self.file.sync_data()?;
        self.last.insert(lease_id, sequence);
        Ok(())
    }
}

/// Path helper so callers do not build it by hand.
pub fn default_path(state_dir: &Path) -> PathBuf {
    state_dir.join("snapshot-replay.ledger")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("ledger-{name}-{nanos}"));
        std::fs::create_dir_all(&d).unwrap();
        d.join("replay.ledger")
    }

    #[test]
    fn restart_keeps_the_sequences_and_refuses_reuse() {
        let path = temp("restart");
        {
            let mut l = FileLedger::open(&path).unwrap();
            l.record(7, 5).unwrap();
            l.record(8, 3).unwrap();
        } // dropped: the process "restarts"
        let mut l = FileLedger::open(&path).unwrap();
        assert_eq!(l.last_sequence(7), Some(5));
        assert_eq!(l.last_sequence(8), Some(3));
        assert!(matches!(
            l.record(7, 5),
            Err(LedgerError::NotIncreasing { lease: 7, .. })
        ));
        assert!(matches!(
            l.record(7, 4),
            Err(LedgerError::NotIncreasing { .. })
        ));
        l.record(7, 6)
            .expect("a higher sequence is accepted after restart");
    }

    #[test]
    fn a_torn_last_line_was_never_synced_and_is_dropped() {
        let path = temp("torn");
        std::fs::write(&path, b"7 5\n8 3").unwrap(); // second line lacks its newline
        let l = FileLedger::open(&path).unwrap();
        assert_eq!(l.last_sequence(7), Some(5));
        assert_eq!(l.last_sequence(8), None);
        assert_eq!(std::fs::read(&path).unwrap(), b"7 5\n");
    }

    #[test]
    fn a_malformed_complete_line_fails_the_open() {
        let path = temp("corrupt");
        std::fs::write(&path, b"7 x\n").unwrap();
        assert!(matches!(
            FileLedger::open(&path),
            Err(LedgerError::Corrupt { line: 1 })
        ));
    }

    #[test]
    fn memory_ledger_follows_the_same_rule() {
        let mut m = MemoryLedger::default();
        m.record(1, 2).unwrap();
        assert!(m.record(1, 2).is_err());
        m.record(1, 3).unwrap();
    }
}

/// The marker that says a ledger was created here. Written with the ledger on
/// first start; a ledger missing while the marker exists means the file was lost.
pub const MARKER_FILE: &str = "snapshot-replay.marker";
/// Written on loss: the block at which the loss was noticed plus the order
/// lifetime, after which every order that could be replayed has expired.
pub const LOSS_FILE: &str = "snapshot-replay.lost";
pub const LEDGER_FILE: &str = "snapshot-replay.ledger";

/// Opens the ledger in `dir`, guarding against loss (coordinator rule). A first
/// start creates the marker and the ledger. A ledger missing while the marker
/// exists is a loss: the block of the loss is recorded and snapshots are refused
/// until `MAX_ORDER_LIFETIME_BLOCKS` have passed. Then a new, empty ledger starts.
///
/// Limit: a copy of the whole state directory taken before a sequence was
/// recorded still carries its ledger and marker, and this check cannot see it.
/// Only the order's expiry bounds that case.
pub fn open_guarded(dir: &Path, height: Option<u64>) -> Result<FileLedger, LedgerError> {
    use crate::order::MAX_ORDER_LIFETIME_BLOCKS;
    // The caller must pass a finalized height it has read. An unknown height is
    // refused, so a placeholder cannot end a refusal period early.
    let now_block = height.ok_or(LedgerError::HeightUnknown)?;
    std::fs::create_dir_all(dir)?;
    let ledger_path = dir.join(LEDGER_FILE);
    let marker = dir.join(MARKER_FILE);
    let loss = dir.join(LOSS_FILE);

    if loss.exists() {
        let text = std::fs::read_to_string(&loss)?;
        let until: u64 = text
            .trim()
            .parse()
            .map_err(|_| LedgerError::Corrupt { line: 0 })?;
        if now_block < until {
            return Err(LedgerError::Quarantined { until_block: until });
        }
        // Expired: the new ledger is created below, and only then is the loss
        // record removed. A crash in between leaves a ledger with records, which
        // the next start keeps.
    } else if !ledger_path.exists() && marker.exists() {
        let until = now_block.saturating_add(MAX_ORDER_LIFETIME_BLOCKS);
        write_durable(&loss, until.to_string().as_bytes())?;
        return Err(LedgerError::Quarantined { until_block: until });
    }

    let ledger = FileLedger::open(&ledger_path)?;
    if loss.exists() {
        std::fs::remove_file(&loss)?;
        sync_dir(dir)?;
    }
    if !marker.exists() {
        write_durable(&marker, b"openinfra snapshot replay ledger\n")?;
    }
    Ok(ledger)
}

fn write_durable(path: &Path, bytes: &[u8]) -> Result<(), LedgerError> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    sync_dir(agent_core::keyfile::folder_of(path))?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), LedgerError> {
    Ok(File::open(dir)?.sync_all()?)
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use crate::order::MAX_ORDER_LIFETIME_BLOCKS;

    fn state_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("guard-{name}-{nanos}"))
    }

    #[test]
    fn first_start_creates_the_marker_and_the_ledger() {
        let dir = state_dir("first");
        let mut l = open_guarded(&dir, Some(10)).expect("first start");
        l.record(7, 1).unwrap();
        assert!(dir.join(MARKER_FILE).exists());
        assert!(dir.join(LEDGER_FILE).exists());
        assert!(!dir.join(LOSS_FILE).exists());
    }

    #[test]
    fn a_lost_ledger_with_a_marker_quarantines_until_the_order_lifetime_passes() {
        let dir = state_dir("lost");
        {
            let mut l = open_guarded(&dir, Some(10)).unwrap();
            l.record(7, 5).unwrap();
        }
        std::fs::remove_file(dir.join(LEDGER_FILE)).unwrap(); // the loss
        let until = 100 + MAX_ORDER_LIFETIME_BLOCKS;
        match open_guarded(&dir, Some(100)) {
            Err(LedgerError::Quarantined { until_block }) => assert_eq!(until_block, until),
            other => panic!("expected quarantine, got {:?}", other.map(|_| ())),
        }
        // Still refused just before the lifetime has passed, and the record survives restarts.
        assert!(matches!(
            open_guarded(&dir, Some(until - 1)),
            Err(LedgerError::Quarantined { .. })
        ));
        // After the lifetime: a new, empty ledger.
        let mut fresh = open_guarded(&dir, Some(until)).expect("after the lifetime");
        assert_eq!(fresh.last_sequence(7), None);
        fresh.record(7, 1).unwrap();
        assert!(!dir.join(LOSS_FILE).exists());
    }

    #[test]
    fn an_unknown_height_is_refused_before_anything_is_written() {
        let dir = state_dir("noheight");
        assert!(matches!(
            open_guarded(&dir, None),
            Err(LedgerError::HeightUnknown)
        ));
        assert!(!dir.join(MARKER_FILE).exists());
        assert!(!dir.join(LEDGER_FILE).exists());
    }

    #[test]
    fn a_crash_after_the_new_ledger_keeps_its_records() {
        let dir = state_dir("crash");
        std::fs::create_dir_all(&dir).unwrap();
        // Expired loss record, and the new ledger already has a record: the
        // crash happened after the ledger was created and before the loss was removed.
        std::fs::write(dir.join(MARKER_FILE), b"m\n").unwrap();
        std::fs::write(dir.join(LOSS_FILE), b"50").unwrap();
        std::fs::write(dir.join(LEDGER_FILE), b"7 9\n").unwrap();
        let l = open_guarded(&dir, Some(60)).expect("expired loss reopens");
        assert_eq!(
            l.last_sequence(7),
            Some(9),
            "the new ledger's records must survive"
        );
        assert!(!dir.join(LOSS_FILE).exists());
    }

    #[test]
    fn a_missing_marker_is_a_first_start_not_a_loss() {
        let dir = state_dir("nomarker");
        {
            let mut l = open_guarded(&dir, Some(10)).unwrap();
            l.record(7, 2).unwrap();
        }
        std::fs::remove_file(dir.join(MARKER_FILE)).unwrap();
        let l = open_guarded(&dir, Some(20)).expect("an existing ledger opens");
        assert_eq!(l.last_sequence(7), Some(2));
        assert!(dir.join(MARKER_FILE).exists());
    }
}

/// A ledger file with a bare name has an empty parent. Its folder sync must use the current folder.
#[cfg(test)]
mod bare_name_tests {
    use super::*;

    #[test]
    fn a_durable_write_to_a_bare_file_name_is_synced() {
        struct Removed(std::path::PathBuf);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let name = format!("ledger-bare-{}.json", std::process::id());
        let _cleanup = Removed(name.clone().into());
        write_durable(Path::new(&name), b"x").expect("the write is synced for a bare name");
        assert_eq!(std::fs::read(&name).expect("read"), b"x");
    }
}
