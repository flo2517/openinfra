//! ADR-068 §4 sealed chunks, opened by the Agent (ADR-077 RH6). Mirrors the Go writer in
//! `control-plane/pkg/tenantobjects/format.go`: each leaf of a blob is one chunk, sealed with
//! ChaCha20-Poly1305 under the object's data key. The nonce is the chunk index and a last-chunk
//! flag, and the associated data is the domain string plus the object id, so a chunk moved to
//! another place, index or object does not open.
//!
//! Only the chunk is opened here. Trimming the zero padding to the plaintext size, and choosing
//! the key, are the caller's: the key and the object id come from the sealed delivery part, never
//! from a log, and the caller drops them after use.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

/// The object id length (tenantsecrets.ObjectIDSize).
pub const OBJECT_ID_SIZE: usize = 16;
/// The size of every leaf but the last (tenantobjects.LeafSize, 1 MiB).
pub const LEAF_SIZE: u64 = 1 << 20;
const CHUNK_AAD_DOMAIN: &[u8] = b"openinfra-object-chunk-v1\x00";

/// A sealed chunk that does not open under this key, object, index and count. The reason is not
/// said, so nothing about the key or the data leaks through the error.
#[derive(Debug, PartialEq, Eq)]
pub struct Corrupt;

impl std::fmt::Display for Corrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the sealed chunk does not open")
    }
}

impl std::error::Error for Corrupt {}

/// The 12-byte nonce of chunk `index`: the index big endian in bytes 3 to 10, then a byte that is
/// 1 for the last chunk (the Go `chunkNonce`).
pub fn chunk_nonce(index: u64, last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&index.to_be_bytes());
    nonce[11] = u8::from(last);
    nonce
}

/// How many leaves a blob of `blob_size` bytes has.
pub fn leaf_count(blob_size: u64) -> u64 {
    blob_size.div_ceil(LEAF_SIZE)
}

/// Opens chunk `index` of a blob of `count` leaves. `sealed` is the leaf exactly as stored.
pub fn open_chunk(
    key: &[u8; 32],
    object_id: &[u8; OBJECT_ID_SIZE],
    index: u64,
    count: u64,
    sealed: &[u8],
) -> Result<Vec<u8>, Corrupt> {
    let aead = ChaCha20Poly1305::new(key.into());
    let mut aad = Vec::with_capacity(CHUNK_AAD_DOMAIN.len() + OBJECT_ID_SIZE);
    aad.extend_from_slice(CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(object_id);
    let last = count > 0 && index == count - 1;
    let nonce = chunk_nonce(index, last);
    aead.decrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: sealed,
            aad: &aad,
        },
    )
    .map_err(|_| Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vectors {
        entries: Vec<Entry>,
    }

    #[derive(Deserialize)]
    struct Entry {
        key: String,
        object_id: String,
        index: u64,
        count: u64,
        plaintext: String,
        sealed: String,
    }

    fn array<const N: usize>(hex_text: &str) -> [u8; N] {
        hex::decode(hex_text).unwrap().try_into().unwrap()
    }

    /// The vectors the Go writer produced (`go test ./pkg/tenantobjects -run SealedChunkVectors`).
    const VECTORS: &str = include_str!("../testdata/sealed-chunk-vectors.json");

    #[test]
    fn the_go_writer_chunks_open_here() {
        let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
        assert!(!vectors.entries.is_empty());
        for entry in vectors.entries {
            let key: [u8; 32] = array(&entry.key);
            let object_id: [u8; OBJECT_ID_SIZE] = array(&entry.object_id);
            let sealed = hex::decode(&entry.sealed).unwrap();
            let plain = open_chunk(&key, &object_id, entry.index, entry.count, &sealed).unwrap();
            assert_eq!(hex::encode(plain), entry.plaintext, "index {}", entry.index);
        }
    }

    #[test]
    fn a_chunk_does_not_open_at_another_index_count_or_object() {
        let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
        let entry = &vectors.entries[0];
        let key: [u8; 32] = array(&entry.key);
        let object_id: [u8; OBJECT_ID_SIZE] = array(&entry.object_id);
        let sealed = hex::decode(&entry.sealed).unwrap();
        // Moved to another index.
        assert_eq!(
            open_chunk(&key, &object_id, entry.index + 1, entry.count, &sealed),
            Err(Corrupt)
        );
        // Counted as if it were the last chunk, or as if it were not.
        let other_count = if entry.index == entry.count - 1 {
            entry.count + 1
        } else {
            entry.index + 1
        };
        assert_eq!(
            open_chunk(&key, &object_id, entry.index, other_count, &sealed),
            Err(Corrupt)
        );
        // Under another object.
        let mut other_object = object_id;
        other_object[0] ^= 1;
        assert_eq!(
            open_chunk(&key, &other_object, entry.index, entry.count, &sealed),
            Err(Corrupt)
        );
        // One byte changed.
        let mut flipped = sealed.clone();
        flipped[0] ^= 1;
        assert_eq!(
            open_chunk(&key, &object_id, entry.index, entry.count, &flipped),
            Err(Corrupt)
        );
        // Truncated.
        assert_eq!(
            open_chunk(
                &key,
                &object_id,
                entry.index,
                entry.count,
                &sealed[..sealed.len() - 1]
            ),
            Err(Corrupt)
        );
    }

    #[test]
    fn the_nonce_is_the_index_and_the_last_flag() {
        assert_eq!(chunk_nonce(0, false), [0u8; 12]);
        assert_eq!(chunk_nonce(1, true)[10], 1);
        assert_eq!(chunk_nonce(1, true)[11], 1);
        assert_eq!(chunk_nonce(1, false)[11], 0);
    }

    #[test]
    fn the_leaf_count_rounds_up() {
        assert_eq!(leaf_count(0), 0);
        assert_eq!(leaf_count(1), 1);
        assert_eq!(leaf_count(LEAF_SIZE), 1);
        assert_eq!(leaf_count(LEAF_SIZE + 1), 2);
    }
}
