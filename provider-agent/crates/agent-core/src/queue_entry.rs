//! ADR-060 Stage Q0: canonical encoding, message identity and per-producer
//! chain check for tenant queue entries. Byte-identical mirror of
//! `control-plane/internal/queueentry`. Both sides read the same committed
//! fixture, `testdata/queue-entry-vectors.json`, so drift in either language
//! fails a test. Pure functions only: no storage, no network, no clock.

use sha2::{Digest, Sha256};

pub const ENTRY_DOMAIN: &[u8] = b"openinfra-queue-entry-v1\0";
pub const MESSAGE_ID_DOMAIN: &[u8] = b"openinfra-queue-message-id-v1\0";
pub const MAX_QUEUE_ID_BYTES: usize = 64;
pub const MAX_GROUP_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub queue_id: Vec<u8>,
    pub producer_key: [u8; 32],
    pub sequence: u64,
    pub prev_entry_hash: [u8; 32],
    pub group: Vec<u8>,
    pub payload_hash: [u8; 32],
    pub ciphertext_hash: [u8; 32],
    /// Finalized block number, never wall-clock time (ADR-060 §2).
    pub deadline: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QueueEntryError {
    #[error("queue_id must be 1..{MAX_QUEUE_ID_BYTES} bytes, got {0}")]
    QueueIdLength(usize),
    #[error("group must be at most {MAX_GROUP_BYTES} bytes, got {0}")]
    GroupLength(usize),
    #[error("sequence starts at 1")]
    ZeroSequence,
    #[error("prev_entry_hash must be zero for sequence 1")]
    NonZeroPrevForFirst,
    #[error("entry {0}: a complete run starts at sequence 1, got {1}")]
    RunDoesNotStartAtOne(usize, u64),
    #[error("entry {0}: queue or producer differs from the run")]
    RunMixesProducers(usize),
    #[error("entry {0}: sequence {1} does not follow {2} (gap or reorder)")]
    SequenceGap(usize, u64, u64),
    #[error("entry {0}: prev_entry_hash does not match the entry before")]
    BrokenLink(usize),
}

impl Entry {
    pub fn validate(&self) -> Result<(), QueueEntryError> {
        if self.queue_id.is_empty() || self.queue_id.len() > MAX_QUEUE_ID_BYTES {
            return Err(QueueEntryError::QueueIdLength(self.queue_id.len()));
        }
        if self.group.len() > MAX_GROUP_BYTES {
            return Err(QueueEntryError::GroupLength(self.group.len()));
        }
        if self.sequence == 0 {
            return Err(QueueEntryError::ZeroSequence);
        }
        if self.sequence == 1 && self.prev_entry_hash != [0u8; 32] {
            return Err(QueueEntryError::NonZeroPrevForFirst);
        }
        Ok(())
    }

    /// Mirror of Go `CoreBytes`. Layout:
    /// ENTRY_DOMAIN ++ be_u32(len queue_id) ++ queue_id ++ producer_key ++
    /// be_u64(sequence) ++ prev_entry_hash ++ be_u32(len group) ++ group ++
    /// payload_hash ++ ciphertext_hash ++ be_u64(deadline)
    pub fn core_bytes(&self) -> Result<Vec<u8>, QueueEntryError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            ENTRY_DOMAIN.len()
                + 4
                + self.queue_id.len()
                + 32
                + 8
                + 32
                + 4
                + self.group.len()
                + 32
                + 32
                + 8,
        );
        out.extend_from_slice(ENTRY_DOMAIN);
        push_u32_prefixed(&mut out, &self.queue_id);
        out.extend_from_slice(&self.producer_key);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.prev_entry_hash);
        push_u32_prefixed(&mut out, &self.group);
        out.extend_from_slice(&self.payload_hash);
        out.extend_from_slice(&self.ciphertext_hash);
        out.extend_from_slice(&self.deadline.to_be_bytes());
        Ok(out)
    }

    pub fn entry_hash(&self) -> Result<[u8; 32], QueueEntryError> {
        Ok(Sha256::digest(self.core_bytes()?).into())
    }
}

/// Mirror of Go `MessageIDBytes`.
pub fn message_id_bytes(
    queue_id: &[u8],
    producer_key: &[u8; 32],
    sequence: u64,
    payload_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MESSAGE_ID_DOMAIN.len() + 4 + queue_id.len() + 32 + 8 + 32);
    out.extend_from_slice(MESSAGE_ID_DOMAIN);
    push_u32_prefixed(&mut out, queue_id);
    out.extend_from_slice(producer_key);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(payload_hash);
    out
}

pub fn message_id(
    queue_id: &[u8],
    producer_key: &[u8; 32],
    sequence: u64,
    payload_hash: &[u8; 32],
) -> [u8; 32] {
    Sha256::digest(message_id_bytes(
        queue_id,
        producer_key,
        sequence,
        payload_hash,
    ))
    .into()
}

/// Mirror of Go `VerifyProducerChain`.
pub fn verify_producer_chain(entries: &[Entry]) -> Result<(), QueueEntryError> {
    let mut prev: Option<(&Entry, [u8; 32])> = None;
    for (i, e) in entries.iter().enumerate() {
        e.validate()?;
        match prev {
            None => {
                if e.sequence != 1 {
                    return Err(QueueEntryError::RunDoesNotStartAtOne(i, e.sequence));
                }
            }
            Some((p, ph)) => {
                if e.queue_id != p.queue_id || e.producer_key != p.producer_key {
                    return Err(QueueEntryError::RunMixesProducers(i));
                }
                if e.sequence != p.sequence + 1 {
                    return Err(QueueEntryError::SequenceGap(i, e.sequence, p.sequence));
                }
                if e.prev_entry_hash != ph {
                    return Err(QueueEntryError::BrokenLink(i));
                }
            }
        }
        prev = Some((e, e.entry_hash()?));
    }
    Ok(())
}

fn push_u32_prefixed(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../testdata/queue-entry-vectors.json");

    fn hex32(s: &str) -> [u8; 32] {
        let b = hex::decode(s).expect("hex");
        b.try_into().expect("32 bytes")
    }

    fn load() -> (Vec<serde_json::Value>, Vec<Entry>) {
        let file: serde_json::Value = serde_json::from_str(FIXTURE).expect("json");
        assert_eq!(file["schema"], "openinfra-queue-entry-vectors-v1");
        let vectors = file["vectors"].as_array().expect("vectors").clone();
        let entries = vectors
            .iter()
            .map(|v| Entry {
                queue_id: hex::decode(v["queue_id_hex"].as_str().unwrap()).unwrap(),
                producer_key: hex32(v["producer_key_hex"].as_str().unwrap()),
                sequence: v["sequence"].as_u64().unwrap(),
                prev_entry_hash: hex32(v["prev_entry_hash_hex"].as_str().unwrap()),
                group: hex::decode(v["group_hex"].as_str().unwrap()).unwrap(),
                payload_hash: hex32(v["payload_hash_hex"].as_str().unwrap()),
                ciphertext_hash: hex32(v["ciphertext_hash_hex"].as_str().unwrap()),
                deadline: v["deadline"].as_u64().unwrap(),
            })
            .collect();
        (vectors, entries)
    }

    #[test]
    fn committed_vectors_match() {
        let (vectors, entries) = load();
        assert!(vectors.len() >= 3);
        for (v, e) in vectors.iter().zip(entries.iter()) {
            let name = v["name"].as_str().unwrap();
            assert_eq!(
                e.core_bytes().unwrap(),
                hex::decode(v["core_bytes_hex"].as_str().unwrap()).unwrap(),
                "{name}: core bytes drift"
            );
            assert_eq!(
                e.entry_hash().unwrap(),
                hex32(v["entry_hash_hex"].as_str().unwrap()),
                "{name}: entry hash drift"
            );
            assert_eq!(
                message_id(&e.queue_id, &e.producer_key, e.sequence, &e.payload_hash),
                hex32(v["message_id_hex"].as_str().unwrap()),
                "{name}: message id drift"
            );
        }
    }

    #[test]
    fn chain_rules_match_go() {
        let (_, entries) = load();
        assert!(verify_producer_chain(&entries[..2]).is_ok());
        assert!(verify_producer_chain(&entries[1..2]).is_err());
        assert!(verify_producer_chain(&[entries[1].clone(), entries[0].clone()]).is_err());
        assert!(verify_producer_chain(&[entries[0].clone(), entries[2].clone()]).is_err());
        let mut broken = entries[1].clone();
        broken.prev_entry_hash[0] ^= 1;
        assert!(verify_producer_chain(&[entries[0].clone(), broken]).is_err());
    }

    #[test]
    fn validation_rules_match_go() {
        let (_, entries) = load();
        let mut e = entries[0].clone();
        e.queue_id = vec![];
        assert!(matches!(
            e.core_bytes(),
            Err(QueueEntryError::QueueIdLength(0))
        ));
        let mut e = entries[0].clone();
        e.group = vec![b'g'; MAX_GROUP_BYTES + 1];
        assert!(e.core_bytes().is_err());
        let mut e = entries[0].clone();
        e.sequence = 0;
        assert!(e.core_bytes().is_err());
        let mut e = entries[0].clone();
        e.prev_entry_hash[5] = 1;
        assert!(e.core_bytes().is_err());
    }
}
