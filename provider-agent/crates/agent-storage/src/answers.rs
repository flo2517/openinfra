//! ADR-080 §5: a node keeps each challenge a validator signed and its own
//! answer to it, with the leaves it sent and their proofs, to show in a
//! dispute. The record is written before anything is sent, so that a validator
//! that cuts the answer short, or asks again with another challenge, leaves it
//! in place.

use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

/// How long a record is kept: past the dispute window of its round and the
/// time governance has to rule.
const KEPT_FOR: Duration = Duration::from_secs(4 * 24 * 60 * 60);
/// The most different challenges one validator has answered in a round. A
/// validator repeats its challenge when the node connects again, so that more
/// than one is already a sign against it.
const MAX_CHALLENGES: usize = 8;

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

/// Writes the record of `answer` under `dir` and removes the old ones. False,
/// and nothing written, if the validator already has [`MAX_CHALLENGES`] other
/// challenges recorded for the round: the node then does not answer.
pub fn keep(dir: &Path, answer: &Answer<'_>) -> io::Result<bool> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    prune(dir, SystemTime::now())?;
    let asker = format!("{}-{}-", answer.round, hex::encode(answer.validator));
    let challenge = Sha256::new()
        .chain_update(answer.challenge)
        .chain_update(answer.validator_signature)
        .finalize();
    let name = format!("{asker}{}", hex::encode(&challenge[..16]));
    let path = dir.join(format!("{name}.json"));
    if !path.exists() {
        let mut others = 0;
        for entry in std::fs::read_dir(dir)? {
            let file = entry?.file_name();
            let file = file.to_string_lossy();
            others += usize::from(file.starts_with(&asker) && file.ends_with(".json"));
        }
        if others >= MAX_CHALLENGES {
            return Ok(false);
        }
    }
    let record = serde_json::json!({
        "round": answer.round,
        "validator": hex::encode(answer.validator),
        "challenge": hex::encode(answer.challenge),
        "validator_signature": hex::encode(answer.validator_signature),
        "leaves": hex::encode(answer.leaves),
        "node_signature": hex::encode(answer.node_signature),
    });
    // The record last: with it there, its leaves are too.
    write(&dir.join(format!("{name}.answers")), answer.sent)?;
    write(&path, record.to_string().as_bytes())?;
    Ok(true)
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
        // Another validator's task may have removed it already.
        let Ok(written) = entry.metadata().and_then(|meta| meta.modified()) else {
            continue;
        };
        if now.duration_since(written).is_ok_and(|age| age > KEPT_FOR) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_challenge_has_its_record_up_to_a_bound_and_old_ones_go() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("answers");
        let kept = |challenge: &[u8]| {
            keep(
                &folder,
                &Answer {
                    round: 7,
                    validator: [2; 32],
                    challenge,
                    validator_signature: &[3; 64],
                    leaves: [4; 32],
                    node_signature: &[5; 64],
                    sent: b"leaves and proofs",
                },
            )
            .unwrap()
        };
        let files = |extension: &str| {
            std::fs::read_dir(&folder)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.extension().is_some_and(|found| found == extension))
                .collect::<Vec<_>>()
        };

        // The same challenge again is one record; another one is its own.
        assert!(kept(b"first"));
        assert!(kept(b"first"));
        assert_eq!(files("json").len(), 1);
        let first = files("json").remove(0);
        for other in 1..MAX_CHALLENGES {
            assert!(kept(&[other as u8]));
        }
        assert!(!kept(b"one too many"));
        assert!(kept(b"first"));
        assert_eq!(files("json").len(), MAX_CHALLENGES);
        assert_eq!(files("answers").len(), MAX_CHALLENGES);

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
        assert!(files("json").is_empty() && files("answers").is_empty());
    }
}
