//! The pass summary (ADR-057 Amendment 9): the fixed bytes an Agent returns for one pass. It is the
//! plaintext of the sealed manifest return (`return_record::seal_manifest`), so the container is the
//! one that already exists and only the plaintext has a format here.
//!
//! The Agent never signs a manifest. The tenant's client decodes the summary, checks it against its
//! own order and the stored chunks, and then builds and signs the manifest (ADR-057 §4.1 step 4 and
//! Amendment 2). The layout has its own magic, so a summary can never be read as a manifest, and the
//! fields it shares with Amendment 2 are refused the same way.
//!
//! Layout, all integers little-endian:
//! `magic[8] "OISNAPSM" | u16 format=1 | snapshot_id[32] | chain_genesis[32] | u64 lease_id |
//! u64 order_sequence | volume_id[32] | u8 serialization=1 | u32 block_size=4096 | u64 stream_len |
//! content_root[32] | pass_salt[32] | u8 consistency (1 CRASH, 2 QUIESCED) | u8 reserved=0 |
//! u32 chunk_count | chunk_count × (u32 index | ciphertext_digest[32] | u64 ciphertext_len)`

use crate::order::SnapshotOrder;
use crate::seal::{self, ChunkInfo, BLOCKS_PER_CHUNK, BLOCK_SIZE, SEALED_BLOCK};

/// The summary's magic. Not the manifest's: a summary is never read as a manifest.
pub const SUMMARY_MAGIC: &[u8; 8] = b"OISNAPSM";
/// The summary format version. A decoder refuses any other value.
pub const SUMMARY_FORMAT: u16 = 1;
const SERIALIZATION_ARCHIVE: u8 = 1;
/// The largest stream a summary may describe: 2^40 bytes (1 TiB), as in Amendment 2.
pub const MAX_STREAM_LEN: u64 = 1 << 40;
/// A summary's chunk count is at most this, which follows from [`MAX_STREAM_LEN`].
const MAX_CHUNKS: u64 = 1 << 20;
const CHUNK_RECORD_LEN: usize = 4 + 32 + 8;

/// The consistency modes a summary may carry (the same codes as the order).
pub const CONSISTENCY_CRASH: u8 = 1;
pub const CONSISTENCY_QUIESCED: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("pass summary: {0}")]
pub struct SummaryError(pub &'static str);

/// What one pass returns about the snapshot it sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassSummary {
    pub snapshot_id: [u8; 32],
    pub chain_genesis: [u8; 32],
    pub lease_id: u64,
    pub order_sequence: u64,
    pub volume_id: [u8; 32],
    pub stream_len: u64,
    pub content_root: [u8; 32],
    pub pass_salt: [u8; 32],
    pub consistency: u8,
    pub chunks: Vec<ChunkInfo>,
}

/// The number of chunks a stream of `stream_len` bytes is cut into under the canonical cut: 256
/// sealed blocks per chunk, the last one holding the rest.
fn canonical_chunk_count(stream_len: u64) -> u64 {
    let blocks = stream_len.div_ceil(BLOCK_SIZE as u64);
    blocks.div_ceil(BLOCKS_PER_CHUNK as u64)
}

/// Reads a summary's fields in order, refusing any read past the end.
struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SummaryError> {
        let end = self.at.checked_add(n).ok_or(SummaryError("truncated"))?;
        let slice = self
            .data
            .get(self.at..end)
            .ok_or(SummaryError("truncated"))?;
        self.at = end;
        Ok(slice)
    }

    fn rest(&self) -> usize {
        self.data.len() - self.at
    }
}

impl PassSummary {
    /// The summary of a finished pass (ADR-057 Amendment 9). Every pass pauses the workload that mounts
    /// the volume, so the consistency it achieves is CRASH. An order that asks for another consistency
    /// is refused, and the tenant refuses a summary whose consistency differs from its order.
    pub fn of_pass(order: &SnapshotOrder, pass: &seal::Summary) -> Result<Self, SummaryError> {
        if order.consistency != CONSISTENCY_CRASH {
            return Err(SummaryError(
                "the pass achieves CRASH consistency only; the order asks for another",
            ));
        }
        let summary = PassSummary {
            snapshot_id: order.snapshot_id,
            chain_genesis: order.chain_genesis,
            lease_id: order.lease_id,
            order_sequence: order.sequence,
            volume_id: order.volume_id,
            stream_len: pass.stream_len,
            content_root: pass.content_root,
            pass_salt: pass.pass_salt,
            consistency: CONSISTENCY_CRASH,
            chunks: pass.chunks.clone(),
        };
        summary.check()?;
        Ok(summary)
    }

    /// The canonical bytes. Refuses exactly what [`PassSummary::decode`] refuses.
    pub fn encode(&self) -> Result<Vec<u8>, SummaryError> {
        self.check()?;
        let mut out = Vec::with_capacity(160 + self.chunks.len() * CHUNK_RECORD_LEN);
        out.extend_from_slice(SUMMARY_MAGIC);
        out.extend_from_slice(&SUMMARY_FORMAT.to_le_bytes());
        out.extend_from_slice(&self.snapshot_id);
        out.extend_from_slice(&self.chain_genesis);
        out.extend_from_slice(&self.lease_id.to_le_bytes());
        out.extend_from_slice(&self.order_sequence.to_le_bytes());
        out.extend_from_slice(&self.volume_id);
        out.push(SERIALIZATION_ARCHIVE);
        out.extend_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        out.extend_from_slice(&self.stream_len.to_le_bytes());
        out.extend_from_slice(&self.content_root);
        out.extend_from_slice(&self.pass_salt);
        out.push(self.consistency);
        out.push(0);
        out.extend_from_slice(&(self.chunks.len() as u32).to_le_bytes());
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.index.to_le_bytes());
            out.extend_from_slice(&chunk.digest);
            out.extend_from_slice(&chunk.len.to_le_bytes());
        }
        Ok(out)
    }

    fn check(&self) -> Result<(), SummaryError> {
        if self.consistency != CONSISTENCY_CRASH && self.consistency != CONSISTENCY_QUIESCED {
            return Err(SummaryError("consistency"));
        }
        if self.stream_len == 0 || self.stream_len > MAX_STREAM_LEN {
            return Err(SummaryError("stream length out of range"));
        }
        if self.chunks.len() as u64 > MAX_CHUNKS {
            return Err(SummaryError("too many chunks"));
        }
        if self.chunks.len() as u64 != canonical_chunk_count(self.stream_len) {
            return Err(SummaryError("chunk count does not match stream length"));
        }
        for (position, chunk) in self.chunks.iter().enumerate() {
            if chunk.index as usize != position {
                return Err(SummaryError("chunk index is not its position"));
            }
        }
        // Each chunk's length is the sealed size of the blocks its place in the cut holds.
        let blocks = self.stream_len.div_ceil(BLOCK_SIZE as u64);
        for (position, chunk) in self.chunks.iter().enumerate() {
            let first = position as u64 * BLOCKS_PER_CHUNK as u64;
            let here = blocks.saturating_sub(first).min(BLOCKS_PER_CHUNK as u64);
            if chunk.len != here * SEALED_BLOCK as u64 {
                return Err(SummaryError("chunk length is not its cut"));
            }
        }
        Ok(())
    }

    /// Parses canonical summary bytes. Refuses a wrong magic or format, a serialization, block size,
    /// consistency or reserved byte it does not know, a stream length out of range, a chunk count that
    /// is not the canonical cut, a chunk whose index is not its position, a chunk whose length is not
    /// its cut, and trailing bytes.
    pub fn decode(data: &[u8]) -> Result<Self, SummaryError> {
        let mut c = Cursor { data, at: 0 };
        if c.take(8)? != SUMMARY_MAGIC {
            return Err(SummaryError("magic"));
        }
        let format = u16::from_le_bytes(c.take(2)?.try_into().unwrap());
        if format != SUMMARY_FORMAT {
            return Err(SummaryError("format"));
        }
        let snapshot_id: [u8; 32] = c.take(32)?.try_into().unwrap();
        let chain_genesis: [u8; 32] = c.take(32)?.try_into().unwrap();
        let lease_id = u64::from_le_bytes(c.take(8)?.try_into().unwrap());
        let order_sequence = u64::from_le_bytes(c.take(8)?.try_into().unwrap());
        let volume_id: [u8; 32] = c.take(32)?.try_into().unwrap();
        if c.take(1)?[0] != SERIALIZATION_ARCHIVE {
            return Err(SummaryError("serialization"));
        }
        if u32::from_le_bytes(c.take(4)?.try_into().unwrap()) != BLOCK_SIZE as u32 {
            return Err(SummaryError("block size"));
        }
        let stream_len = u64::from_le_bytes(c.take(8)?.try_into().unwrap());
        let content_root: [u8; 32] = c.take(32)?.try_into().unwrap();
        let pass_salt: [u8; 32] = c.take(32)?.try_into().unwrap();
        let consistency = c.take(1)?[0];
        if consistency != CONSISTENCY_CRASH && consistency != CONSISTENCY_QUIESCED {
            return Err(SummaryError("consistency"));
        }
        if c.take(1)?[0] != 0 {
            return Err(SummaryError("reserved field"));
        }
        let count = u32::from_le_bytes(c.take(4)?.try_into().unwrap()) as usize;
        if stream_len == 0 || stream_len > MAX_STREAM_LEN {
            return Err(SummaryError("stream length out of range"));
        }
        if count as u64 != canonical_chunk_count(stream_len) {
            return Err(SummaryError("chunk count does not match stream length"));
        }
        // A count the input cannot hold is refused before anything is allocated for it.
        if c.rest() < count * CHUNK_RECORD_LEN {
            return Err(SummaryError("truncated"));
        }
        let mut chunks = Vec::with_capacity(count);
        for position in 0..count {
            let index = u32::from_le_bytes(c.take(4)?.try_into().unwrap());
            if index as usize != position {
                return Err(SummaryError("chunk index is not its position"));
            }
            let digest: [u8; 32] = c.take(32)?.try_into().unwrap();
            let len = u64::from_le_bytes(c.take(8)?.try_into().unwrap());
            chunks.push(ChunkInfo { index, digest, len });
        }
        if c.rest() != 0 {
            return Err(SummaryError("trailing bytes"));
        }
        let summary = Self {
            snapshot_id,
            chain_genesis,
            lease_id,
            order_sequence,
            volume_id,
            stream_len,
            content_root,
            pass_salt,
            consistency,
            chunks,
        };
        summary.check()?;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One chunk: 2 sealed blocks, so the chunk holds 2 × 4112 ciphertext bytes.
    fn one_chunk() -> PassSummary {
        PassSummary {
            snapshot_id: [0x22; 32],
            chain_genesis: [0x41; 32],
            lease_id: 4,
            order_sequence: 1,
            volume_id: [0x61; 32],
            stream_len: 5000,
            content_root: [0x71; 32],
            pass_salt: [0x33; 32],
            consistency: CONSISTENCY_CRASH,
            chunks: vec![ChunkInfo {
                index: 0,
                digest: [0x81; 32],
                len: 2 * 4112,
            }],
        }
    }

    /// Two chunks: 257 blocks, so the first chunk holds 256 blocks and the second one block.
    fn two_chunks() -> PassSummary {
        PassSummary {
            stream_len: 257 * 4096,
            chunks: vec![
                ChunkInfo {
                    index: 0,
                    digest: [0x82; 32],
                    len: 256 * 4112,
                },
                ChunkInfo {
                    index: 1,
                    digest: [0x83; 32],
                    len: 4112,
                },
            ],
            ..one_chunk()
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The pinned vectors. The Go decoder reads the same hex in `summary_v1_test.go`.
    const ONE_CHUNK_HEX: &str = "4f49534e4150534d01002222222222222222222222222222222222222222222222222222222222222222414141414141414141414141414141414141414141414141414141414141414104000000000000000100000000000000616161616161616161616161616161616161616161616161616161616161616101001000008813000000000000717171717171717171717171717171717171717171717171717171717171717133333333333333333333333333333333333333333333333333333333333333330100010000000000000081818181818181818181818181818181818181818181818181818181818181812020000000000000";
    const TWO_CHUNK_HEX: &str = "4f49534e4150534d010022222222222222222222222222222222222222222222222222222222222222224141414141414141414141414141414141414141414141414141414141414141040000000000000001000000000000006161616161616161616161616161616161616161616161616161616161616161010010000000101000000000007171717171717171717171717171717171717171717171717171717171717171333333333333333333333333333333333333333333333333333333333333333301000200000000000000828282828282828282828282828282828282828282828282828282828282828200101000000000000100000083838383838383838383838383838383838383838383838383838383838383831010000000000000";

    #[test]
    fn the_vectors_are_pinned_and_read_back() {
        assert_eq!(hex(&one_chunk().encode().unwrap()), ONE_CHUNK_HEX);
        assert_eq!(hex(&two_chunks().encode().unwrap()), TWO_CHUNK_HEX);
        let bytes = (0..ONE_CHUNK_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&ONE_CHUNK_HEX[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>();
        assert_eq!(PassSummary::decode(&bytes).unwrap(), one_chunk());
    }

    #[test]
    fn a_summary_round_trips_with_two_chunks() {
        let bytes = two_chunks().encode().unwrap();
        assert_eq!(PassSummary::decode(&bytes).unwrap(), two_chunks());
    }

    #[test]
    fn a_summary_is_never_read_as_a_manifest() {
        let bytes = one_chunk().encode().unwrap();
        assert_eq!(&bytes[..8], SUMMARY_MAGIC);
        assert_ne!(&bytes[..8], b"OISNAPMF");
    }

    #[test]
    fn decode_refuses_what_the_layout_does_not_allow() {
        let good = one_chunk().encode().unwrap();
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(PassSummary::decode(&bad_magic).is_err());
        let mut bad_format = good.clone();
        bad_format[8] = 2;
        assert!(PassSummary::decode(&bad_format).is_err());
        // serialization sits after magic, format, 2 ids, lease, sequence, volume: 8+2+32+32+8+8+32.
        let serialization = 8 + 2 + 32 + 32 + 8 + 8 + 32;
        let mut bad_serialization = good.clone();
        bad_serialization[serialization] = 2;
        assert!(PassSummary::decode(&bad_serialization).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(PassSummary::decode(&trailing).is_err());
        // A wrong length in the one chunk's record, which is the last eight bytes.
        let mut wrong_length = good.clone();
        let n = wrong_length.len();
        wrong_length[n - 8..].copy_from_slice(&(2 * 4112 + 1u64).to_le_bytes());
        assert!(PassSummary::decode(&wrong_length).is_err());
        assert!(PassSummary::decode(&good[..good.len() - 1]).is_err());
    }

    #[test]
    fn encode_refuses_a_cut_that_decode_would_refuse() {
        let mut wrong_count = one_chunk();
        wrong_count.chunks.push(ChunkInfo {
            index: 1,
            digest: [0; 32],
            len: 1,
        });
        assert!(wrong_count.encode().is_err());
        let mut wrong_index = two_chunks();
        wrong_index.chunks[1].index = 5;
        assert!(wrong_index.encode().is_err());
        let mut empty_stream = one_chunk();
        empty_stream.stream_len = 0;
        assert!(empty_stream.encode().is_err());
        let mut bad_consistency = one_chunk();
        bad_consistency.consistency = 3;
        assert!(bad_consistency.encode().is_err());
    }
}

#[cfg(test)]
mod of_pass_tests {
    use super::*;
    use crate::order::SnapshotOrder;
    use crate::seal::Summary;

    fn order(consistency: u8) -> SnapshotOrder {
        SnapshotOrder {
            chain_genesis: [0x41; 32],
            provider_id: [0x42; 32],
            lease_id: 4,
            volume_id: [0x61; 32],
            snapshot_id: [0x22; 32],
            sequence: 1,
            consistency,
            expires_at_block: 100,
            dek_wrapper: vec![1],
            tenant_public_key: vec![2],
            signature: vec![3],
        }
    }

    fn pass() -> Summary {
        Summary {
            stream_len: 5000,
            content_root: [0x71; 32],
            pass_salt: [0x33; 32],
            chunks: vec![ChunkInfo {
                index: 0,
                digest: [0x81; 32],
                len: 2 * 4112,
            }],
        }
    }

    /// The summary takes its identity from the order and its facts from the pass, and it
    /// is the one-chunk vector's content.
    #[test]
    fn a_finished_pass_becomes_the_summary_of_its_order() {
        let summary = PassSummary::of_pass(&order(CONSISTENCY_CRASH), &pass()).unwrap();
        assert_eq!(summary.snapshot_id, [0x22; 32]);
        assert_eq!(summary.chain_genesis, [0x41; 32]);
        assert_eq!(summary.lease_id, 4);
        assert_eq!(summary.order_sequence, 1);
        assert_eq!(summary.volume_id, [0x61; 32]);
        assert_eq!(summary.pass_salt, [0x33; 32]);
        assert_eq!(summary.consistency, CONSISTENCY_CRASH);
        let bytes = summary.encode().unwrap();
        assert_eq!(PassSummary::decode(&bytes).unwrap(), summary);
    }

    /// No pass achieves QUIESCED, so an order that asks for it is refused rather than
    /// answered with a CRASH summary in its place.
    #[test]
    fn an_order_for_another_consistency_is_refused() {
        assert!(PassSummary::of_pass(&order(CONSISTENCY_QUIESCED), &pass()).is_err());
    }

    /// A pass whose chunk list is not the canonical cut of its stream does not become a summary.
    #[test]
    fn a_pass_with_a_chunk_cut_the_layout_refuses_does_not_become_a_summary() {
        let mut bad = pass();
        bad.chunks.clear();
        assert!(PassSummary::of_pass(&order(CONSISTENCY_CRASH), &bad).is_err());
    }
}
