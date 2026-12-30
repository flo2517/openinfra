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

/// The time now, in the form Docker stamps lines with.
pub fn docker_time_now() -> DockerTime {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    DockerTime {
        seconds: i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        nanos: since.subsec_nanos(),
    }
}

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
            // Nothing says which container this line came from. The positions stay as they were,
            // and the batch is recorded as unknown (see `has_unstamped`), so a restart declares a gap.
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

/// Whether a batch holds a line without its Docker time: its position is unknown (SG69).
pub fn has_unstamped(records: &[Record], stamps: &[Option<LineStamp>]) -> bool {
    (0..records.len()).any(|index| stamps.get(index).and_then(Option::as_ref).is_none())
}

/// The position of one line after `previous`, the last line of its container and stream (SG59). The
/// same rule as [`advance`]: a line at the same time counts on, any other line starts at one.
pub fn position_after(
    previous: Option<&LinePos>,
    time: DockerTime,
    stream: agent_core::observation::Stream,
    payload: &[u8],
) -> LinePos {
    let stream_index = match stream {
        agent_core::observation::Stream::Stdout => 0,
        agent_core::observation::Stream::Stderr => 1,
        agent_core::observation::Stream::Metrics => 2,
    };
    let count = match previous {
        Some(pos) if pos.time == time => pos.count + 1,
        _ => 1,
    };
    LinePos {
        time,
        count,
        hash: line_hash(time, stream_index, payload),
    }
}

/// The positions file: the positions before and after the newest batch, with the recorded
/// sequence each one matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionsFile {
    pub before_last: Option<u64>,
    pub before: Positions,
    pub after_last: u64,
    pub after: Positions,
    /// The batch holds a line without its time: the positions after it are unknown (SG69).
    pub after_unknown: bool,
}

impl PositionsFile {
    /// The positions that match the recorded state `recorded_last`, or `None` when neither matches.
    pub fn resolve(&self, recorded_last: Option<u64>) -> Option<Positions> {
        if recorded_last == Some(self.after_last) {
            (!self.after_unknown).then(|| self.after.clone())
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
            "after_unknown": self.after_unknown,
        })
    }

    fn from_json(value: &serde_json::Value) -> Option<Self> {
        Some(Self {
            before_last: value["before_last"].as_u64(),
            before: positions_from_json(&value["before"])?,
            after_last: value["after_last"].as_u64()?,
            after: positions_from_json(&value["after"])?,
            after_unknown: value["after_unknown"].as_bool().unwrap_or(false),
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
    after_unknown: bool,
) -> Result<(), ChainError> {
    let file = PositionsFile {
        before_last: recorded_last,
        before: before.clone(),
        after_last,
        after: after.clone(),
        after_unknown,
    };
    write_atomic(
        &dir.join(POSITIONS_FILE),
        file.to_json().to_string().as_bytes(),
    )
}

/// How one container's stream resumes after a restart (SG52).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restart {
    /// The stream has no sealed history, so every line is new.
    Fresh,
    /// The container's last sealed line: lines up to and including it are not offered again.
    From(LinePos),
    /// No valid position: a gap of unknown size is declared, and only lines after `now` are offered.
    Gap,
}

/// What to do with one re-read line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    /// Whether the line is offered.
    pub offer: bool,
    /// Whether an unknown-count gap must be declared before this line (a mismatch was found).
    pub gap_before: bool,
}

/// Decides, line by line, which re-read lines were already sealed (SG52). Lines are read in
/// Docker's order, which is the order they were written in.
#[derive(Debug, Clone)]
pub struct RestartFilter {
    stream_index: u8,
    mode: Mode,
}

#[derive(Debug, Clone)]
enum Mode {
    Fresh,
    Replay {
        at: LinePos,
        seen: u64,
        now: DockerTime,
    },
    Now {
        now: DockerTime,
    },
    Done,
}

impl RestartFilter {
    /// The filter for one stream of one container. `now` is the restart's time.
    pub fn new(restart: &Restart, stream_index: u8, now: DockerTime) -> Self {
        let mode = match restart {
            Restart::Fresh => Mode::Fresh,
            Restart::From(at) => Mode::Replay {
                at: at.clone(),
                seen: 0,
                now,
            },
            Restart::Gap => Mode::Now { now },
        };
        Self { stream_index, mode }
    }

    /// The Docker time to ask the logs from, with a second of overlap (SG52).
    pub fn since(restart: &Restart, now: DockerTime) -> i64 {
        match restart {
            Restart::Fresh => 0,
            Restart::From(at) => at.time.seconds.saturating_sub(1).max(0),
            Restart::Gap => now.seconds.max(0),
        }
    }

    /// Decides one line. `payload` is the line as Docker gave it, without the timestamp.
    pub fn decide(&mut self, time: DockerTime, payload: &[u8]) -> Verdict {
        let offered = Verdict {
            offer: true,
            gap_before: false,
        };
        let skipped = Verdict {
            offer: false,
            gap_before: false,
        };
        match &mut self.mode {
            Mode::Fresh | Mode::Done => offered,
            Mode::Now { now } => {
                if time <= *now {
                    skipped
                } else {
                    self.mode = Mode::Done;
                    offered
                }
            }
            Mode::Replay { at, seen, now } => {
                let now = *now;
                if time < at.time {
                    return skipped;
                }
                if time == at.time {
                    *seen += 1;
                    if *seen < at.count {
                        return skipped;
                    }
                    if *seen == at.count {
                        let hash = line_hash(time, self.stream_index, payload);
                        if hash == at.hash {
                            self.mode = Mode::Done;
                            return skipped;
                        }
                    }
                }
                // The line at the position does not match, or the logs hold fewer lines at that
                // time than were sealed: the position is wrong. Declared as a gap, and the rest
                // resumes at the restart's time, never from old lines.
                self.mode = Mode::Now { now };
                let Verdict { offer, .. } = self.decide(time, payload);
                Verdict {
                    offer,
                    gap_before: true,
                }
            }
        }
    }

    /// Ends the stream. A position that was never reached is a mismatch: returns whether a gap
    /// must be declared now.
    pub fn finish(&mut self) -> bool {
        match self.mode {
            Mode::Replay { .. } => {
                self.mode = Mode::Done;
                true
            }
            _ => false,
        }
    }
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
    fn a_line_without_a_container_keeps_the_positions_and_marks_the_batch_unknown() {
        let before = advance(&Positions::new(), &[record(0, "a")], &[stamp("c1", 10)]);
        assert!(!before.is_empty());
        let records = [record(1, "b")];
        let stamps = [None];
        let after = advance(&before, &records, &stamps);
        assert_eq!(
            after, before,
            "the known position is kept, never offered again"
        );
        assert!(has_unstamped(&records, &stamps));
    }

    #[test]
    fn a_batch_with_an_unstamped_line_is_unknown_after_it_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let before = advance(&Positions::new(), &[record(0, "a")], &[stamp("c1", 10)]);
        let after = advance(&before, &[record(1, "b")], &[None]);
        save_before_seal(dir.path(), Some(0), &before, 1, &after, true).unwrap();
        assert!(
            load(dir.path(), Some(1)).is_none(),
            "after an unstamped batch the positions are unknown, so a restart declares a gap"
        );
        assert_eq!(
            load(dir.path(), Some(0)),
            Some(before),
            "before it, they are known"
        );
    }

    #[test]
    fn the_file_matches_the_recorded_state_before_or_after_a_batch() {
        let dir = tempfile::tempdir().unwrap();
        let before = advance(&Positions::new(), &[record(0, "a")], &[stamp("c1", 10)]);
        let after = advance(&before, &[record(1, "b")], &[stamp("c1", 11)]);
        save_before_seal(dir.path(), Some(0), &before, 1, &after, false).unwrap();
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
        save_before_seal(dir.path(), None, &before, 0, &after, false).unwrap();
        let path = dir.path().join(POSITIONS_FILE);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
        assert_eq!(load(dir.path(), Some(0)), None);
    }

    fn at(seconds: i64) -> DockerTime {
        DockerTime { seconds, nanos: 0 }
    }

    fn pos_of(seconds: i64, count: u64, payload: &[u8]) -> LinePos {
        LinePos {
            time: at(seconds),
            count,
            hash: line_hash(at(seconds), 0, payload),
        }
    }

    #[test]
    fn a_replay_skips_what_was_sealed_and_offers_what_came_after() {
        let restart = Restart::From(pos_of(10, 2, b"second"));
        let mut filter = RestartFilter::new(&restart, 0, at(100));
        assert!(!filter.decide(at(9), b"old").offer);
        assert!(!filter.decide(at(10), b"first").offer);
        assert!(
            !filter.decide(at(10), b"second").offer,
            "the sealed line is not offered again"
        );
        let after = filter.decide(at(11), b"new");
        assert!(after.offer);
        assert!(!after.gap_before);
        assert!(!filter.finish());
    }

    #[test]
    fn a_position_whose_line_does_not_match_is_a_gap_and_resumes_at_now() {
        let restart = Restart::From(pos_of(10, 1, b"sealed"));
        let mut filter = RestartFilter::new(&restart, 0, at(50));
        let mismatch = filter.decide(at(10), b"changed");
        assert!(mismatch.gap_before, "the mismatch is declared");
        assert!(!mismatch.offer, "a line at or before now is old");
        let later = filter.decide(at(60), b"new");
        assert!(later.offer);
        assert!(!later.gap_before, "one gap per mismatch");
    }

    #[test]
    fn a_position_never_reached_is_declared_at_the_end() {
        let restart = Restart::From(pos_of(10, 3, b"x"));
        let mut filter = RestartFilter::new(&restart, 0, at(50));
        assert!(!filter.decide(at(9), b"old").offer);
        assert!(
            filter.finish(),
            "fewer lines than sealed: the gap is declared"
        );
    }

    #[test]
    fn a_missing_position_offers_only_what_came_after_now() {
        let mut filter = RestartFilter::new(&Restart::Gap, 0, at(50));
        assert!(!filter.decide(at(49), b"old").offer);
        assert!(!filter.decide(at(50), b"at now").offer);
        assert!(filter.decide(at(51), b"new").offer);
        assert_eq!(RestartFilter::since(&Restart::Gap, at(50)), 50);
    }

    #[test]
    fn a_fresh_stream_offers_everything() {
        let mut filter = RestartFilter::new(&Restart::Fresh, 0, at(50));
        assert!(filter.decide(at(1), b"a").offer);
        assert_eq!(RestartFilter::since(&Restart::Fresh, at(50)), 0);
    }
}
