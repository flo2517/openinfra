//! ADR-080 §5: a node keeps the challenge a validator signed and its own
//! answer to it, to show in a dispute. The leaves it sent are not kept: their
//! digest is, and the blobs give them back while the commitment stands.

use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// How long a record is kept: well past the dispute window of a round.
const KEPT_FOR: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// One answered challenge.
pub struct Answer<'a> {
    pub round: u64,
    pub validator: [u8; 32],
    /// The statement the validator signed, and its signature.
    pub challenge: &'a [u8],
    pub validator_signature: &'a [u8],
    /// SHA-256 over the leaves sent, and the node's signature of the answer.
    pub leaves: [u8; 32],
    pub node_signature: &'a [u8],
}

/// Writes the record of `answer` under `dir` and removes the old ones. A try
/// repeated in a round replaces the record.
pub fn keep(dir: &Path, answer: &Answer<'_>) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    let record = serde_json::json!({
        "round": answer.round,
        "validator": hex::encode(answer.validator),
        "challenge": hex::encode(answer.challenge),
        "validator_signature": hex::encode(answer.validator_signature),
        "leaves": hex::encode(answer.leaves),
        "node_signature": hex::encode(answer.node_signature),
    });
    let name = format!("{}-{}.json", answer.round, hex::encode(answer.validator));
    let path = dir.join(name);
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, record.to_string())?;
    std::fs::rename(temporary, path)?;
    prune(dir, SystemTime::now())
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
    fn a_record_is_kept_and_then_removed() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("answers");
        let answer = Answer {
            round: 7,
            validator: [2; 32],
            challenge: b"challenge",
            validator_signature: &[3; 64],
            leaves: [4; 32],
            node_signature: &[5; 64],
        };
        keep(&folder, &answer).unwrap();
        keep(&folder, &answer).unwrap();
        let path = folder.join(format!("7-{}.json", "02".repeat(32)));
        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(record["challenge"], hex::encode(b"challenge"));
        assert_eq!(record["node_signature"], "05".repeat(64));
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);

        prune(&folder, SystemTime::now() + KEPT_FOR / 2).unwrap();
        assert!(path.exists());
        prune(&folder, SystemTime::now() + 2 * KEPT_FOR).unwrap();
        assert!(!path.exists());
    }
}
