//! ADR-080 §5: a node keeps each challenge a validator signed and its own
//! answer to it, with the leaves it sent and their proofs, to show in a
//! dispute. The record is written before anything is sent, so that a validator
//! that cuts the answer short, or asks again with another challenge, leaves it
//! in place.
//!
//! The leaves have a cap in bytes, shared between the validators. What the two
//! sides signed is small and is never removed for room: a validator is judged
//! on it, and the node can make the leaves again from a blob it still keeps.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

/// How long a record is kept: past the dispute window of its round and the
/// time governance has to rule.
const KEPT_FOR: Duration = Duration::from_secs(4 * 24 * 60 * 60);
/// The most different challenges one validator has answered in a round. A
/// validator repeats its challenge when the node connects again, so that more
/// than one is already a sign against it.
const MAX_CHALLENGES: usize = 8;
/// From this many challenges of one validator in a round on, the leaves are not
/// kept: two different ones already show what the validator did.
const CHALLENGES_WITH_LEAVES: usize = 2;
/// The fewest shares the cap is cut into: the validators of one committee.
const MIN_SHARES: usize = 5;

/// One challenge and the node's answer.
pub struct Answer<'a> {
    pub round: u64,
    pub validator: [u8; 32],
    /// The statement the validator signed, and its signature.
    pub challenge: &'a [u8],
    pub validator_signature: &'a [u8],
    /// SHA-256 over the leaves, and the node's signature of the answer.
    pub leaves: [u8; 32],
    pub node_signature: &'a [u8],
    /// Every leaf sent with its proofs, as the protocol's messages one after
    /// the other, each after its length.
    pub sent: &'a [u8],
}

/// What became of a record.
#[derive(Debug, PartialEq, Eq)]
pub enum Kept {
    /// It is written. The leaves of `removed` older records were removed from
    /// validators over their share of the cap.
    Yes { removed: usize },
    /// Its leaves alone are larger than a validator's share: what was signed
    /// is written without them.
    NoRoom,
    /// The validator already has [`MAX_CHALLENGES`] other challenges recorded
    /// for the round: the node does not answer this one.
    TooMany,
}

/// The records under one folder.
#[derive(Debug)]
pub struct Answers {
    dir: PathBuf,
    max_bytes: u64,
    /// The validators of a committee are answered at once.
    writing: Mutex<()>,
}

/// One record. Its name starts with the round and the validator.
struct Record {
    round: u64,
    /// The file of its leaves and its size, while it is kept.
    leaves: Option<(PathBuf, u64)>,
}

impl Answers {
    /// Records under `dir`, their leaves of `max_bytes` in all at most.
    pub fn new(dir: PathBuf, max_bytes: u64) -> Self {
        Self {
            dir,
            max_bytes,
            writing: Mutex::new(()),
        }
    }

    /// Writes the record of `answer` and removes the old ones. Each validator
    /// with a record has the same share of the cap, and the oldest leaves of
    /// its own records make room for those of its new one.
    pub fn keep(&self, answer: &Answer<'_>) -> io::Result<Kept> {
        let _one = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&self.dir)?;
        prune(&self.dir, SystemTime::now())?;

        let validator = hex::encode(answer.validator);
        let asker = format!("{}-{validator}-", answer.round);
        let challenge = Sha256::new()
            .chain_update(answer.challenge)
            .chain_update(answer.validator_signature)
            .finalize();
        let name = format!("{asker}{}", hex::encode(&challenge[..16]));
        let record = serde_json::json!({
            "round": answer.round,
            "validator": validator,
            "challenge": hex::encode(answer.challenge),
            "validator_signature": hex::encode(answer.validator_signature),
            "leaves": hex::encode(answer.leaves),
            "node_signature": hex::encode(answer.node_signature),
        })
        .to_string();

        let mut records = records(&self.dir)?;
        let others = records
            .get(&validator)
            .into_iter()
            .flat_map(BTreeMap::keys)
            .filter(|stem| stem.starts_with(&asker) && **stem != name)
            .count();
        if others >= MAX_CHALLENGES {
            return Ok(Kept::TooMany);
        }
        // Written again, it takes its own place.
        let kept_before = records
            .get_mut(&validator)
            .and_then(|own| own.remove(&name))
            .is_some_and(|record| record.leaves.is_some());
        let with_leaves = kept_before || others < CHALLENGES_WITH_LEAVES;
        let asking: BTreeSet<&String> = records.keys().chain([&validator]).collect();
        let share = self.max_bytes / asking.len().max(MIN_SHARES) as u64;
        let size = answer.sent.len() as u64;
        let fits = !with_leaves || size <= share;
        let incoming = if with_leaves && fits { size } else { 0 };
        let mut removed = 0;
        for (owner, own) in records {
            let room = if owner == validator {
                share - incoming
            } else {
                share
            };
            let mut leaves: Vec<(u64, PathBuf, u64)> = own
                .into_values()
                .filter_map(|record| {
                    let (path, bytes) = record.leaves?;
                    Some((record.round, path, bytes))
                })
                .collect();
            leaves.sort_unstable();
            let mut held: u64 = leaves.iter().map(|(_, _, bytes)| bytes).sum();
            for (_, path, bytes) in leaves {
                if held <= room {
                    break;
                }
                std::fs::remove_file(path)?;
                held -= bytes;
                removed += 1;
            }
        }
        // The signed record last: with it there, its leaves are too, unless
        // writing them failed. What was signed is small, and is written and
        // counted even then.
        let leaves_written = if with_leaves && fits {
            write(&self.dir.join(format!("{name}.answers")), answer.sent)
        } else {
            Ok(())
        };
        write(&self.dir.join(format!("{name}.json")), record.as_bytes())?;
        leaves_written?;
        Ok(if fits {
            Kept::Yes { removed }
        } else {
            Kept::NoRoom
        })
    }
}

/// The records in `dir`, by validator then name.
fn records(dir: &Path) -> io::Result<BTreeMap<String, BTreeMap<String, Record>>> {
    let mut out: BTreeMap<String, BTreeMap<String, Record>> = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let mut parts = stem.split('-');
        let (Some(round), Some(validator), Some(_)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(round) = round.parse() else {
            continue;
        };
        let record = out
            .entry(validator.to_string())
            .or_default()
            .entry(stem.to_string())
            .or_insert(Record {
                round,
                leaves: None,
            });
        if path
            .extension()
            .is_some_and(|extension| extension == "answers")
        {
            record.leaves = Some((path, entry.metadata()?.len()));
        }
    }
    Ok(out)
}

fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let written = std::fs::write(&temporary, data).and_then(|()| std::fs::rename(&temporary, path));
    if written.is_err() {
        // What a full disk left half written takes room for nothing.
        let _ = std::fs::remove_file(temporary);
    }
    written
}

/// Removes the records written more than [`KEPT_FOR`] before `now`.
fn prune(dir: &Path, now: SystemTime) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(written) = entry.metadata().and_then(|meta| meta.modified()) else {
            continue;
        };
        if now.duration_since(written).is_ok_and(|age| age > KEPT_FOR) {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keep(answers: &Answers, round: u64, validator: u8, challenge: &[u8], sent: &[u8]) -> Kept {
        answers
            .keep(&Answer {
                round,
                validator: [validator; 32],
                challenge,
                validator_signature: &[3; 64],
                leaves: [4; 32],
                node_signature: &[5; 64],
                sent,
            })
            .unwrap()
    }

    fn files(dir: &Path, extension: &str) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|found| found == extension))
            .collect()
    }

    #[test]
    fn each_challenge_has_its_record_up_to_a_bound_and_old_ones_go() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("answers");
        let answers = Answers::new(folder.clone(), 1 << 30);
        let kept = |challenge: &[u8]| keep(&answers, 7, 2, challenge, b"leaves and proofs");

        // The same challenge again is one record; another one is its own.
        assert_eq!(kept(b"first"), Kept::Yes { removed: 0 });
        assert_eq!(kept(b"first"), Kept::Yes { removed: 0 });
        assert_eq!(files(&folder, "json").len(), 1);
        let first = files(&folder, "json").remove(0);
        for other in 1..MAX_CHALLENGES {
            assert_eq!(kept(&[other as u8]), Kept::Yes { removed: 0 });
        }
        assert_eq!(kept(b"one too many"), Kept::TooMany);
        assert_eq!(kept(b"first"), Kept::Yes { removed: 0 });
        assert_eq!(files(&folder, "json").len(), MAX_CHALLENGES);
        assert_eq!(files(&folder, "answers").len(), CHALLENGES_WITH_LEAVES);

        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&first).unwrap()).unwrap();
        assert_eq!(record["challenge"], hex::encode(b"first"));
        assert_eq!(record["node_signature"], "05".repeat(64));
        assert_eq!(
            std::fs::read(first.with_extension("answers")).unwrap(),
            b"leaves and proofs"
        );

        prune(&folder, SystemTime::now() + KEPT_FOR / 2).unwrap();
        assert!(first.exists());
        prune(&folder, SystemTime::now() + 2 * KEPT_FOR).unwrap();
        assert!(files(&folder, "json").is_empty() && files(&folder, "answers").is_empty());
    }

    #[test]
    fn what_was_signed_is_kept_when_the_leaves_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().to_path_buf();
        let answers = Answers::new(folder.clone(), 1 << 30);
        keep(&answers, 7, 2, b"first", b"leaves and proofs");
        let record = files(&folder, "json").remove(0);
        // A folder where the leaves go: writing them fails, as on a full disk.
        let leaves = record.with_extension("answers");
        std::fs::remove_file(&record).unwrap();
        std::fs::remove_file(&leaves).unwrap();
        std::fs::create_dir(&leaves).unwrap();

        let failed = answers.keep(&Answer {
            round: 7,
            validator: [2; 32],
            challenge: b"first",
            validator_signature: &[3; 64],
            leaves: [4; 32],
            node_signature: &[5; 64],
            sent: b"leaves and proofs",
        });
        assert!(failed.is_err());
        assert!(record.is_file());
    }

    #[test]
    fn leaves_make_room_and_what_was_signed_stays() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().to_path_buf();
        // Five shares of room for the leaves of two records.
        let answers = Answers::new(folder.clone(), 5 * 10_000);
        let sent = [0; 4_000];
        // The rounds of a validator's records, and of those with their leaves.
        let held = |validator: u8| {
            let own = records(&folder)
                .unwrap()
                .remove(&hex::encode([validator; 32]))
                .unwrap_or_default();
            let mut all: Vec<u64> = own.values().map(|record| record.round).collect();
            let mut leaves: Vec<u64> = own
                .values()
                .filter(|record| record.leaves.is_some())
                .map(|record| record.round)
                .collect();
            all.sort_unstable();
            leaves.sort_unstable();
            (all, leaves)
        };
        assert_eq!(
            keep(&answers, 9, 1, b"honest", &sent),
            Kept::Yes { removed: 0 }
        );
        assert_eq!(
            keep(&answers, 10, 1, b"honest", &sent),
            Kept::Yes { removed: 0 }
        );
        for round in 9..40 {
            for challenge in 0..MAX_CHALLENGES {
                let kept = keep(&answers, round, 2, &[challenge as u8], &sent);
                assert!(matches!(kept, Kept::Yes { .. }));
            }
        }
        assert_eq!(held(1), (vec![9, 10], vec![9, 10]));
        let (all, leaves) = held(2);
        assert_eq!(all.len(), 31 * MAX_CHALLENGES);
        assert_eq!(leaves, [39, 39]);
        // Its own oldest leaves make room for its next.
        assert_eq!(
            keep(&answers, 11, 1, b"honest", &sent),
            Kept::Yes { removed: 1 }
        );
        assert_eq!(held(1), (vec![9, 10, 11], vec![10, 11]));
        // Leaves that do not fit in a share cost nobody theirs, and what was
        // signed is kept and counted all the same.
        for challenge in 0..MAX_CHALLENGES {
            let kept = keep(&answers, 12, 1, &[challenge as u8], &[0; 20_000]);
            assert!(matches!(kept, Kept::NoRoom | Kept::Yes { removed: 0 }));
        }
        assert_eq!(keep(&answers, 12, 1, b"one too many", &sent), Kept::TooMany);
        assert_eq!(held(1).1, [10, 11]);
        assert_eq!(held(1).0.len(), 3 + MAX_CHALLENGES);
        assert_eq!(held(2).1, [39, 39]);
    }
}
