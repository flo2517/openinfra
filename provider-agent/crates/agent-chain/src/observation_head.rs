//! Signed heads (ADR-053 OW1b, SG4). A head says that the Agent was alive at a time, and
//! what it had recorded then: the last sequence and its link. It is written at a fixed pace
//! even with no records, outside the batch chain: it never takes a sequence number.
//!
//! A head has its own signature domain and context, so a batch signature never verifies as a
//! head and a head never verifies as a batch. The store allows no overwrite, so each head has
//! its own name, from its signed time.

use agent_core::composite::{self, CompositeError, CompositeKeyPair};
use agent_core::observation::Stream;
use thiserror::Error;

/// Signed message prefix for a head. Distinct from the batch domain on purpose.
pub const HEAD_SIGNED_DOMAIN: &[u8] = b"openinfra-observation-head-v1\0";
/// Composite signature context for a head.
pub const HEAD_SIGNATURE_CONTEXT: &str = "openinfra-observation-head-v1";
/// The pace of heads while a segment is open: at least this many finalized blocks apart
/// (about a minute at the 3-second slot). Old heads are not deleted (the store has no delete),
/// so the number of heads per segment is bounded by the lease's length over this pace, and by
/// the write grant's quota.
pub const HEAD_INTERVAL_BLOCKS: u64 = 20;
/// Name suffix of a head object. The batch reader lists `*.sealed` only, so heads never decode
/// as batches.
pub const HEAD_SUFFIX: &str = ".head";

const MAGIC: &[u8] = b"OISH";
const HEAD_VERSION: u8 = 1;

#[derive(Debug, Error)]
pub enum HeadError {
    #[error("signing failed: {0}")]
    Sign(CompositeError),
    #[error("head signature does not verify")]
    Signature,
    #[error("malformed head: {0}")]
    Malformed(&'static str),
}

/// What a head covers: the last recorded batch of the segment, or nothing yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Covered {
    pub last_sequence: u64,
    pub link: [u8; 32],
}

/// What a head is anchored to: the finalized height, the genesis of the chain, and the hash of the
/// finalized block at that height (SG15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    pub height: u64,
    pub genesis: [u8; 32],
    pub block_hash: [u8; 32],
}

/// A signed head. The signature is over the head's fields under the head domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHead {
    pub lease_id: u64,
    pub stream: Stream,
    pub segment: [u8; 16],
    /// `None` until the segment has a recorded batch.
    pub covered: Option<Covered>,
    /// The chain's finalized block number when the head was made. Never the Agent's clock.
    pub height: u64,
    /// The genesis hash the head belongs to (SG15): a head of another chain never passes.
    pub genesis: [u8; 32],
    /// The hash of the finalized block at `height` (SG15): a head cannot be signed in advance,
    /// and the reader checks that this block is on the finalized chain.
    pub block_hash: [u8; 32],
    pub signature: Vec<u8>,
}

fn stream_byte(stream: Stream) -> u8 {
    match stream {
        Stream::Stdout => 0,
        Stream::Stderr => 1,
        Stream::Metrics => 2,
    }
}

fn stream_from_byte(byte: u8) -> Result<Stream, HeadError> {
    match byte {
        0 => Ok(Stream::Stdout),
        1 => Ok(Stream::Stderr),
        2 => Ok(Stream::Metrics),
        _ => Err(HeadError::Malformed("unknown stream byte")),
    }
}

/// The fields in their fixed layout: the signed bytes after the domain.
fn fields(
    lease_id: u64,
    stream: Stream,
    segment: &[u8; 16],
    covered: Option<Covered>,
    height: u64,
    genesis: &[u8; 32],
    block_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 1 + 16 + 1 + 8 + 32 + 8);
    out.extend_from_slice(&lease_id.to_le_bytes());
    out.push(stream_byte(stream));
    out.extend_from_slice(segment);
    match covered {
        Some(c) => {
            out.push(1);
            out.extend_from_slice(&c.last_sequence.to_le_bytes());
            out.extend_from_slice(&c.link);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 8 + 32]);
        }
    }
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(genesis);
    out.extend_from_slice(block_hash);
    out
}

fn signed_message(head: &SignedHead) -> Vec<u8> {
    let mut message = HEAD_SIGNED_DOMAIN.to_vec();
    message.extend(fields(
        head.lease_id,
        head.stream,
        &head.segment,
        head.covered,
        head.height,
        &head.genesis,
        &head.block_hash,
    ));
    message
}

/// Signs a head for the segment, covering what was recorded, at finalized `height`.
pub fn seal_head(
    signer: &CompositeKeyPair,
    lease_id: u64,
    stream: Stream,
    segment: [u8; 16],
    covered: Option<Covered>,
    anchor: Anchor,
) -> Result<SignedHead, HeadError> {
    let unsigned = SignedHead {
        lease_id,
        stream,
        segment,
        covered,
        height: anchor.height,
        genesis: anchor.genesis,
        block_hash: anchor.block_hash,
        signature: Vec::new(),
    };
    let signature = signer
        .sign(HEAD_SIGNATURE_CONTEXT, &signed_message(&unsigned))
        .map_err(HeadError::Sign)?;
    Ok(SignedHead {
        signature,
        ..unsigned
    })
}

/// Checks a head's signature under the head domain.
pub fn check_head(signer_public_key: &[u8], head: &SignedHead) -> Result<(), HeadError> {
    composite::verify(
        signer_public_key,
        HEAD_SIGNATURE_CONTEXT,
        &signed_message(head),
        &head.signature,
    )
    .map_err(|_| HeadError::Signature)
}

/// Whether a head is due at finalized `height`, given the height of the last head written for
/// this segment (`None` before the first one).
pub fn head_due(last_height: Option<u64>, height: u64) -> bool {
    last_height.is_none_or(|last| height >= last.saturating_add(HEAD_INTERVAL_BLOCKS))
}

/// The object name of a head: under the segment's folder, named by its finalized height and
/// its cover, so a head at a new height or with a new cover always has a new name.
pub fn head_object_name(
    lease_id: u64,
    stream: Stream,
    segment: &[u8; 16],
    covered: Option<Covered>,
    height: u64,
) -> String {
    let cover = match covered {
        Some(c) => format!("{:020}", c.last_sequence),
        None => "none".to_string(),
    };
    format!(
        "observation/{lease_id}/{}/{}/head-{height:020}-{cover}{HEAD_SUFFIX}",
        stream.as_str(),
        hex::encode(segment)
    )
}

/// Encodes a head: `"OISH" | version u8 | fields | signature_len u32 | signature`.
pub fn encode_head(head: &SignedHead) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(HEAD_VERSION);
    out.extend(fields(
        head.lease_id,
        head.stream,
        &head.segment,
        head.covered,
        head.height,
        &head.genesis,
        &head.block_hash,
    ));
    out.extend_from_slice(&(head.signature.len() as u32).to_le_bytes());
    out.extend_from_slice(&head.signature);
    out
}

/// Decodes a head, refusing any other version, a non-canonical absent cover, and trailing bytes.
pub fn decode_head(bytes: &[u8]) -> Result<SignedHead, HeadError> {
    let fixed = MAGIC.len() + 1 + 8 + 1 + 16 + 1 + 8 + 32 + 8 + 32 + 32 + 4;
    if bytes.len() < fixed {
        return Err(HeadError::Malformed("shorter than a head"));
    }
    if &bytes[..MAGIC.len()] != MAGIC {
        return Err(HeadError::Malformed("not a head"));
    }
    let mut at = MAGIC.len();
    if bytes[at] != HEAD_VERSION {
        return Err(HeadError::Malformed("unsupported head version"));
    }
    at += 1;
    let lease_id = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    at += 8;
    let stream = stream_from_byte(bytes[at])?;
    at += 1;
    let segment: [u8; 16] = bytes[at..at + 16].try_into().unwrap();
    at += 16;
    let present = bytes[at];
    at += 1;
    let last_sequence = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    at += 8;
    let link: [u8; 32] = bytes[at..at + 32].try_into().unwrap();
    at += 32;
    let covered = match present {
        1 => Some(Covered {
            last_sequence,
            link,
        }),
        0 => {
            if last_sequence != 0 || link != [0u8; 32] {
                return Err(HeadError::Malformed("cover bytes without a cover"));
            }
            None
        }
        _ => return Err(HeadError::Malformed("cover flag")),
    };
    let height = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    at += 8;
    let genesis: [u8; 32] = bytes[at..at + 32].try_into().unwrap();
    at += 32;
    let block_hash: [u8; 32] = bytes[at..at + 32].try_into().unwrap();
    at += 32;
    let sig_len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    at += 4;
    if bytes.len() != at + sig_len {
        return Err(HeadError::Malformed("length does not match the signature"));
    }
    Ok(SignedHead {
        lease_id,
        stream,
        segment,
        covered,
        height,
        genesis,
        block_hash,
        signature: bytes[at..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::composite::ParamSet;

    /// Test values for SG15: a genesis hash and a finalized block hash.
    const GEN: [u8; 32] = [0xaa; 32];
    const HASH: [u8; 32] = [0xbb; 32];

    fn anchor(height: u64) -> Anchor {
        Anchor {
            height,
            genesis: GEN,
            block_hash: HASH,
        }
    }

    fn signer() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x44; 64]).unwrap()
    }

    fn covered() -> Option<Covered> {
        Some(Covered {
            last_sequence: 7,
            link: [9; 32],
        })
    }

    #[test]
    fn a_head_round_trips_and_verifies() {
        let s = signer();
        let head = seal_head(&s, 42, Stream::Stdout, [1; 16], covered(), anchor(1_000)).unwrap();
        let bytes = encode_head(&head);
        assert_eq!(decode_head(&bytes).unwrap(), head);
        check_head(&s.public_key(), &head).unwrap();
    }

    #[test]
    fn a_head_with_nothing_recorded_round_trips() {
        let s = signer();
        let head = seal_head(&s, 42, Stream::Stdout, [1; 16], None, anchor(5)).unwrap();
        assert_eq!(decode_head(&encode_head(&head)).unwrap(), head);
        check_head(&s.public_key(), &head).unwrap();
    }

    #[test]
    fn a_changed_field_fails_the_check() {
        let s = signer();
        let head = seal_head(&s, 42, Stream::Stdout, [1; 16], covered(), anchor(1_000)).unwrap();
        let mut moved = head.clone();
        moved.covered = Some(Covered {
            last_sequence: 8,
            link: [9; 32],
        });
        assert!(check_head(&s.public_key(), &moved).is_err());
        let mut later = head.clone();
        later.height = 1_001;
        assert!(check_head(&s.public_key(), &later).is_err());
        let mut other_chain = head.clone();
        other_chain.genesis = [0xcc; 32];
        assert!(
            check_head(&s.public_key(), &other_chain).is_err(),
            "a head of another genesis verified"
        );
        let mut moved_block = head.clone();
        moved_block.block_hash = [0xdd; 32];
        assert!(check_head(&s.public_key(), &moved_block).is_err());
        assert!(check_head(&s.public_key(), &later).is_err());
    }

    /// The domains differ: a head's signature is not a batch's, and the head's message does not
    /// begin like a batch's.
    #[test]
    fn a_head_never_passes_as_a_batch_and_the_domains_differ() {
        assert_ne!(HEAD_SIGNED_DOMAIN, crate::observation_seal::SIGNED_DOMAIN);
        assert_ne!(
            HEAD_SIGNATURE_CONTEXT,
            crate::observation_seal::SIGNATURE_CONTEXT
        );
        let s = signer();
        let head = seal_head(&s, 42, Stream::Stdout, [1; 16], covered(), anchor(1_000)).unwrap();
        let as_batch = composite::verify(
            &s.public_key(),
            crate::observation_seal::SIGNATURE_CONTEXT,
            &signed_message(&head),
            &head.signature,
        );
        assert!(
            as_batch.is_err(),
            "a head signature verifies under the batch context"
        );
    }

    #[test]
    fn a_head_is_named_by_its_height_and_cover_and_never_as_a_batch() {
        let name = head_object_name(42, Stream::Stdout, &[1; 16], covered(), 1_000);
        assert!(name.ends_with(".head"));
        assert!(!name.ends_with(".sealed"));
        assert_eq!(
            name,
            "observation/42/stdout/01010101010101010101010101010101/head-00000000000000001000-00000000000000000007.head"
        );
        assert_ne!(
            name,
            head_object_name(42, Stream::Stdout, &[1; 16], covered(), 1_001),
            "a later height is a new name"
        );
        assert_eq!(
            head_object_name(42, Stream::Stdout, &[1; 16], None, 1_000),
            "observation/42/stdout/01010101010101010101010101010101/head-00000000000000001000-none.head"
        );
    }

    #[test]
    fn heads_are_paced_by_finalized_blocks_not_time() {
        assert!(head_due(None, 5), "the first head is due at once");
        assert!(!head_due(Some(100), 100));
        assert!(!head_due(Some(100), 100 + HEAD_INTERVAL_BLOCKS - 1));
        assert!(head_due(Some(100), 100 + HEAD_INTERVAL_BLOCKS));
    }

    #[test]
    fn malformed_heads_are_refused() {
        let s = signer();
        let bytes =
            encode_head(&seal_head(&s, 42, Stream::Stdout, [1; 16], covered(), anchor(1)).unwrap());
        assert!(decode_head(&bytes[..bytes.len() - 1]).is_err());
        let mut version = bytes.clone();
        version[4] = 2;
        assert!(decode_head(&version).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_head(&trailing).is_err());
        let mut no_cover =
            encode_head(&seal_head(&s, 42, Stream::Stdout, [1; 16], None, anchor(1)).unwrap());
        no_cover[MAGIC.len() + 1 + 8 + 1 + 16] = 0; // present=0 already; set the sequence bytes
        no_cover[MAGIC.len() + 1 + 8 + 1 + 16 + 1] = 5;
        assert!(decode_head(&no_cover).is_err());
    }

    const GO_HEAD_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/observationbatch/testdata/head_rust_v2.bin"
    );
    const GO_HEAD_KEY_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/observationbatch/testdata/head_rust_v2.pub"
    );

    /// Writes a head the Go reader must verify: `cargo test -p agent-chain write_go_head_vector
    /// -- --ignored`. Test keys only.
    #[test]
    #[ignore = "regenerates control-plane/internal/observationbatch/testdata"]
    fn write_go_head_vector() {
        let s = signer();
        let head = seal_head(&s, 42, Stream::Stdout, [0x11; 16], covered(), anchor(1_234)).unwrap();
        std::fs::write(GO_HEAD_PATH, encode_head(&head)).unwrap();
        let hex: String = s.public_key().iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(GO_HEAD_KEY_PATH, hex).unwrap();
    }
}
