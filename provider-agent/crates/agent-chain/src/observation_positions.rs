//! Where each container's log lines were last sealed, per stream (SG52, ADR-053 OW1b).
//!
//! A stream's writer keeps, for each container, the Docker time of the last sealed line, how many
//! sealed lines carry that time, and a hash of the last one. The positions file holds the positions
//! before and after the newest batch. Before a batch is sealed its file is written, so a crash
//! leaves the file matching the recorded state: after the batch if it was recorded, before it
//! otherwise. A missing or unreadable file, or one that matches neither, means the positions are
//! unknown, and the Agent declares a gap instead of guessing (SG52).

use std::collections::BTreeMap;
use std::path::Path;

use agent_core::observation::{DockerTime, LineStamp, Record};
use sha2::{Digest, Sha256};

use crate::observation_chain::{write_atomic, ChainError};

/// The file beside the stream's chain state.
pub const POSITIONS_FILE: &str = "positions.json";

/// One container's position in a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinePos {
    pub time: DockerTime,
    /// The sealed lines at `time`, in Docker's order.
    pub count: u64,
    /// SHA-256 over the time, the stream and the payload of the last sealed line.
    pub hash: [u8; 32],
}

/// The positions of one stream, by container.
pub type Positions = BTreeMap<String, LinePos>;

fn line_hash(time: DockerTime, stream_index: u8, payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"openinfra-observation-line-position-v1\0");
    hasher.update(time.seconds.to_be_bytes());
    hasher.update(time.nanos.to_be_bytes());
    hasher.update([stream_index]);
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(payload);
    hasher.finalize().into()
}

/// The positions after `records` (in order) on top of `before`. A record without a container stamp
/// makes every position unknown, since nothing says where it belongs.
pub fn advance(before: &Positions, records: &[Record], stamps: &[Option<LineStamp>]) -> Positions {
    let mut after = before.clone();
    for (index, record) in records.iter().enumerate() {
        let Some(stamp) = stamps.get(index).and_then(Option::as_ref) else {
            // Nothing says which container this line came from: every position is unknown.
            after.clear();
            continue;
        };
        let stream_index = match record.stream {
            agent_core::observation::Stream::Stdout => 0,
            agent_core::observation::Stream::Stderr => 1,
            agent_core::observation::Stream::Metrics => 2,
        };
        let hash = line_hash(stamp.time, stream_index, &record.payload);
        let count = match after.get(&*stamp.container) {
            Some(pos) if pos.time == stamp.time => pos.count + 1,
            _ => 1,
        };
        after.insert(
            stamp.container.to_string(),
            LinePos {
                time: stamp.time,
                count,
                hash,
            },
        );
    }
    after
}

/// The positions file: the positions before and after the newest batch, with the recorded
/// sequence each one matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionsFile {
    pub before_last: Option<u64>,
    pub before: Positions,
    pub after_last: u64,
    pub after: Positions,
}

impl PositionsFile {
    /// The positions that match the recorded state `recorded_last`, or `None` when neither matches.
    pub fn resolve(&self, recorded_last: Option<u64>) -> Option<Positions> {
        if recorded_last == Some(self.after_last) {
            Some(self.after.clone())
        } else if recorded_last == self.before_last {
            Some(self.before.clone())
        } else {
            None
        }
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "before_last": self.before_last,
            "before": positions_json(&self.before),
            "after_last": self.after_last,
            "after": positions_json(&self.after),
        })
    }

    fn from_json(value: &serde_json::Value) -> Option<Self> {
        Some(Self {
            before_last: value["before_last"].as_u64(),
            before: positions_from_json(&value["before"])?,
            after_last: value["after_last"].as_u64()?,
            after: positions_from_json(&value["after"])?,
        })
    }
}

fn positions_json(positions: &Positions) -> serde_json::Value {
    let map: serde_json::Map<String, serde_json::Value> = positions
        .iter()
        .map(|(container, pos)| {
            (
                container.clone(),
                serde_json::json!({
                    "seconds": pos.time.seconds,
                    "nanos": pos.time.nanos,
                    "count": pos.count,
                    "hash_hex": hex::encode(pos.hash),
                }),
            )
        })
        .collect();
    serde_json::Value::Object(map)
}

fn positions_from_json(value: &serde_json::Value) -> Option<Positions> {
    let object = value.as_object()?;
    let mut positions = Positions::new();
    for (container, entry) in object {
        let hash: [u8; 32] = hex::decode(entry["hash_hex"].as_str()?)
            .ok()?
            .try_into()
            .ok()?;
        positions.insert(
            container.clone(),
            LinePos {
                time: DockerTime {
                    seconds: entry["seconds"].as_i64()?,
                    nanos: u32::try_from(entry["nanos"].as_u64()?).ok()?,
                },
                count: entry["count"].as_u64()?,
                hash,
            },
        );
    }
    Some(positions)
}

/// Reads the positions file under `dir`, resolved against the recorded state. A stream that never
/// sealed a batch has no file and no positions, and that is a known empty state, not an unknown one.
pub fn load(dir: &Path, recorded_last: Option<u64>) -> Option<Positions> {
    let path = dir.join(POSITIONS_FILE);
    match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            recorded_last.is_none().then(Positions::new)
        }
        Err(_) => None,
        Ok(bytes) => {
            let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            PositionsFile::from_json(&value)?.resolve(recorded_last)
        }
    }
}

/// Writes the positions file before a batch is sealed: `before` for the recorded state now, and
/// `after` for the batch that will be sealed, ending at `after_last`.
pub fn save_before_seal(
    dir: &Path,
    recorded_last: Option<u64>,
    before: &Positions,
    after_last: u64,
    after: &Positions,
) -> Result<(), ChainError> {
    let file = PositionsFile {
        before_last: recorded_last,
        before: before.clone(),
        after_last,
        after: after.clone(),
    };
    write_atomic(
        &dir.join(POSITIONS_FILE),
        file.to_json().to_string().as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::observation::Stream;
    use std::sync::Arc;

    fn record(sequence: u64, payload: &str) -> Record {
        Record {
            stream: Stream::Stdout,
            sequence,
            received_at_ms: 0,
            payload: payload.as_bytes().to_vec(),
        }
    }

    fn stamp(container: &str, seconds: i64) -> Option<LineStamp> {
        Some(LineStamp {
            container: Arc::from(container),
            time: DockerTime { seconds, nanos: 0 },
        })
    }

    #[test]
    fn lines_at_the_same_time_count_up_and_a_new_time_starts_again() {
        let records = [record(0, "a"), record(1, "b"), record(2, "c")];
        let stamps = [stamp("c1", 10), stamp("c1", 10), stamp("c1", 11)];
        let after = advance(&Positions::new(), &records, &stamps);
        let pos = &after["c1"];
        assert_eq!(
            pos.time,
            DockerTime {
                seconds: 11,
                nanos: 0
            }
        );
        assert_eq!(pos.count, 1);
        assert_eq!(pos.hash, line_hash(pos.time, 0, b"c"));
    }

    #[test]
    fn a_line_without_a_container_makes_every_position_unknown() {
        let before = advance(&Positions::new(), &[record(0, "a")], &[stamp("c1", 10)]);
        assert!(!before.is_empty());
        let after = advance(&before, &[record(1, "b")], &[None]);
        assert!(after.is_empty());
    }

    #[test]
    fn the_file_matches_the_recorded_state_before_or_after_a_batch() {
        let dir = tempfile::tempdir().unwrap();
        let before = advance(&Positions::new(), &[record(0, "a")], &[stamp("c1", 10)]);
        let after = advance(&before, &[record(1, "b")], &[stamp("c1", 11)]);
        save_before_seal(dir.path(), Some(0), &before, 1, &after).unwrap();
        assert_eq!(
            load(dir.path(), Some(1)),
            Some(after.clone()),
            "recorded: after"
        );
        assert_eq!(
            load(dir.path(), Some(0)),
            Some(before),
            "not recorded: before"
        );
        assert_eq!(load(dir.path(), Some(7)), None, "matches neither: unknown");
    }

    #[test]
    fn a_missing_file_is_unknown_once_a_batch_is_recorded_and_empty_before_that() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(dir.path(), None), Some(Positions::new()));
        assert_eq!(load(dir.path(), Some(3)), None, "deleted: unknown");
    }

    #[test]
    fn a_truncated_file_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let before = Positions::new();
        let after = advance(&before, &[record(0, "a")], &[stamp("c1", 10)]);
        save_before_seal(dir.path(), None, &before, 0, &after).unwrap();
        let path = dir.path().join(POSITIONS_FILE);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
        assert_eq!(load(dir.path(), Some(0)), None);
    }
}
