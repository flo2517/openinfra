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
use zeroize::Zeroize;

/// The object id length (tenantsecrets.ObjectIDSize).
pub const OBJECT_ID_SIZE: usize = 16;
/// The size of every leaf but the last (tenantobjects.LeafSize, 1 MiB).
pub const LEAF_SIZE: u64 = 1 << 20;
const CHUNK_AAD_DOMAIN: &[u8] = b"openinfra-object-chunk-v1\x00";

/// The smallest padded size of an object (tenantobjects `minPadded`, 64 KiB).
pub const MIN_PADDED: u64 = 64 << 10;
/// The largest plaintext of an object (tenantobjects `MaxObjectSize`, 256 MiB).
pub const MAX_OBJECT_SIZE: u64 = 256 << 20;
const TAG_SIZE: u64 = 16;
/// The plaintext of one full chunk.
pub const PLAIN_CHUNK_BYTES: u64 = LEAF_SIZE - TAG_SIZE;

/// OS2: the data key of one object. It wipes itself when dropped, has no `Debug`, and never
/// appears in an error.
#[derive(Clone)]
pub struct ObjectKey([u8; 32]);

impl ObjectKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl Drop for ObjectKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The padded size of a plaintext of `size` bytes: the next power of two, at least 64 KiB
/// (tenantobjects `paddedSize`).
pub fn padded_size(size: u64) -> u64 {
    let mut padded = MIN_PADDED;
    while padded < size {
        padded <<= 1;
    }
    padded
}

/// The size of the blob of a plaintext of `size` bytes (tenantobjects `blobSize`).
pub fn blob_size(size: u64) -> u64 {
    let padded = padded_size(size);
    padded + padded.div_ceil(PLAIN_CHUNK_BYTES) * TAG_SIZE
}

/// Opens one object's blob leaf by leaf, from the Agent's reader. It checks the leaves in order
/// and the count (OS1): a leaf past the last one is refused, every leaf up to the last is read,
/// the padding is zero, and the total is the plaintext size before the padding is cut.
pub struct ObjectOpener {
    key: ObjectKey,
    object_id: [u8; OBJECT_ID_SIZE],
    size: u64,
    count: u64,
    next: u64,
    emitted: u64,
    padded_total: u64,
}

impl ObjectOpener {
    /// `size` is the plaintext size from the sealed delivery; `blob_size` is the blob's size as the
    /// node announces it. Both must agree with the format.
    pub fn new(
        key: ObjectKey,
        object_id: [u8; OBJECT_ID_SIZE],
        size: u64,
        blob_size_announced: u64,
    ) -> Result<Self, Corrupt> {
        if size == 0 || size > MAX_OBJECT_SIZE || blob_size_announced != blob_size(size) {
            return Err(Corrupt);
        }
        Ok(Self {
            key,
            object_id,
            size,
            count: leaf_count(blob_size_announced),
            next: 0,
            emitted: 0,
            padded_total: 0,
        })
    }

    /// Opens the next leaf and returns the object's bytes in it (the padding is cut).
    pub fn open_next(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Corrupt> {
        if self.next >= self.count {
            return Err(Corrupt);
        }
        let index = self.next;
        let plain = open_chunk(&self.key.0, &self.object_id, index, self.count, sealed)?;
        self.next += 1;
        let last = index + 1 == self.count;
        let len = plain.len() as u64;
        if (!last && len != PLAIN_CHUNK_BYTES) || (last && (len == 0 || len > PLAIN_CHUNK_BYTES)) {
            return Err(Corrupt);
        }
        self.padded_total += len;
        let take = (self.size - self.emitted).min(len);
        let take_usize = take as usize;
        if plain[take_usize..].iter().any(|byte| *byte != 0) {
            return Err(Corrupt);
        }
        self.emitted += take;
        if last && (self.padded_total != padded_size(self.size) || self.emitted != self.size) {
            return Err(Corrupt);
        }
        Ok(plain[..take_usize].to_vec())
    }

    /// Whether every leaf has been opened and the object is whole.
    pub fn finished(&self) -> bool {
        self.next == self.count && self.emitted == self.size
    }
}

/// Seals a whole object the way the Go writer does, for tests and for vectors. The Agent never
/// seals anything; the tenant does.
pub fn seal_object(key: &ObjectKey, object_id: &[u8; OBJECT_ID_SIZE], plain: &[u8]) -> Vec<u8> {
    let mut body = plain.to_vec();
    body.resize(padded_size(plain.len() as u64) as usize, 0);
    seal_padded_body(key, object_id, &body)
}

/// Seals an already padded body, chunk by chunk.
fn seal_padded_body(key: &ObjectKey, object_id: &[u8; OBJECT_ID_SIZE], body: &[u8]) -> Vec<u8> {
    let aead = ChaCha20Poly1305::new((&key.0).into());
    let mut aad = Vec::with_capacity(CHUNK_AAD_DOMAIN.len() + OBJECT_ID_SIZE);
    aad.extend_from_slice(CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(object_id);
    let chunks: Vec<&[u8]> = body.chunks(PLAIN_CHUNK_BYTES as usize).collect();
    let count = chunks.len() as u64;
    let mut out = Vec::new();
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index as u64 + 1 == count;
        let sealed = aead
            .encrypt(
                Nonce::from_slice(&chunk_nonce(index as u64, last)),
                Payload {
                    msg: chunk,
                    aad: &aad,
                },
            )
            .expect("sealing a chunk does not fail");
        out.extend_from_slice(&sealed);
    }
    out
}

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

    /// The object vector the Go writer seals (`TestSealedObjectVector`): one chunk, 64 KiB.
    const OBJECT_VECTOR: &[u8] = include_bytes!("../testdata/sealed-object-vector.bin");
    const OBJECT_PLAIN: &[u8] = b"a small layer, sealed by the tenant's writer";

    fn vector_key() -> ObjectKey {
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = 0x40 + i as u8;
        }
        ObjectKey::from_bytes(key)
    }

    fn vector_id() -> [u8; OBJECT_ID_SIZE] {
        let mut id = [0u8; OBJECT_ID_SIZE];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = 0xA0 + i as u8;
        }
        id
    }

    /// Opens a whole blob leaf by leaf, as the reader does.
    fn open_all(sealed: &[u8], size: u64, announced: u64) -> Result<Vec<u8>, Corrupt> {
        let mut opener = ObjectOpener::new(vector_key(), vector_id(), size, announced)?;
        let mut out = Vec::new();
        for leaf in sealed.chunks(LEAF_SIZE as usize) {
            out.extend(opener.open_next(leaf)?);
        }
        if opener.finished() {
            Ok(out)
        } else {
            Err(Corrupt)
        }
    }

    #[test]
    fn the_go_writer_object_opens_here_to_its_plaintext() {
        assert_eq!(
            OBJECT_VECTOR.len() as u64,
            blob_size(OBJECT_PLAIN.len() as u64)
        );
        let plain = open_all(
            OBJECT_VECTOR,
            OBJECT_PLAIN.len() as u64,
            OBJECT_VECTOR.len() as u64,
        )
        .unwrap();
        assert_eq!(plain, OBJECT_PLAIN);
    }

    #[test]
    fn a_sealed_object_round_trips_through_the_opener() {
        let plain: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let sealed = seal_object(&vector_key(), &vector_id(), &plain);
        assert_eq!(sealed.len() as u64, blob_size(plain.len() as u64));
        let opened = open_all(&sealed, plain.len() as u64, sealed.len() as u64).unwrap();
        assert_eq!(opened, plain);
    }

    #[test]
    fn a_leaf_past_the_last_one_is_refused() {
        let sealed = seal_object(&vector_key(), &vector_id(), OBJECT_PLAIN);
        let mut opener = ObjectOpener::new(
            vector_key(),
            vector_id(),
            OBJECT_PLAIN.len() as u64,
            sealed.len() as u64,
        )
        .unwrap();
        opener.open_next(&sealed).unwrap();
        assert!(opener.finished());
        assert_eq!(opener.open_next(&sealed), Err(Corrupt));
    }

    #[test]
    fn a_missing_leaf_does_not_finish_the_object() {
        let plain = vec![3u8; PLAIN_CHUNK_BYTES as usize + 1];
        let sealed = seal_object(&vector_key(), &vector_id(), &plain);
        let mut opener = ObjectOpener::new(
            vector_key(),
            vector_id(),
            plain.len() as u64,
            sealed.len() as u64,
        )
        .unwrap();
        opener.open_next(&sealed[..LEAF_SIZE as usize]).unwrap();
        assert!(!opener.finished());
    }

    #[test]
    fn non_zero_padding_is_refused() {
        let mut body = vec![0u8; MIN_PADDED as usize];
        body[..OBJECT_PLAIN.len()].copy_from_slice(OBJECT_PLAIN);
        body[MIN_PADDED as usize - 1] = 1;
        let sealed = seal_padded_body(&vector_key(), &vector_id(), &body);
        assert_eq!(
            open_all(&sealed, OBJECT_PLAIN.len() as u64, sealed.len() as u64),
            Err(Corrupt)
        );
    }

    #[test]
    fn an_announced_size_the_format_cannot_produce_is_refused() {
        let blob = blob_size(OBJECT_PLAIN.len() as u64);
        assert!(ObjectOpener::new(
            vector_key(),
            vector_id(),
            OBJECT_PLAIN.len() as u64,
            blob + 16
        )
        .is_err());
        assert!(ObjectOpener::new(vector_key(), vector_id(), 0, blob).is_err());
        assert!(ObjectOpener::new(vector_key(), vector_id(), MAX_OBJECT_SIZE + 1, blob).is_err());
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
