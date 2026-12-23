//! Sealing and signing one observation batch for a tenant, ADR-053 §2 and §5
//! (Refs #343).
//!
//! A batch holds records and gap records for one `(lease, stream)` over one
//! sequence range. Sealing does three things:
//!
//! 1. Encodes the batch (versioned, length-prefixed, little-endian).
//! 2. Encrypts it to the tenant's observation key with the hybrid X-Wing KEM and
//!    HPKE base mode, from [`crate::hybridkem`]. The HPKE `info` binds the batch to
//!    `genesis_hash || lease_id || stream || first_sequence` (ADR-053 §2).
//! 3. Computes `sha256(envelope || lease || stream || range)` over the ciphertext
//!    (ADR-053 Amendment 1, accepted 2026-12-21) and signs
//!    `(lease, stream, range, digest)` with the Agent's composite identity from
//!    [`agent_core::composite`]. Each seal uses a fresh encapsulation, so a sink
//!    cannot test a guessed plaintext against the digest.
//!
//! [`open_batch`] checks in the order a client needs: the signature, then the
//! digest over the received envelope, then the AEAD.
//!
//! The encoding is an internal v1 format. It is not a protobuf message, so it
//! needs a contract review before a sink or client outside this crate depends
//! on it. Nothing calls this module from the running Agent yet.

use agent_core::composite::{self, CompositeError, CompositeKeyPair};
use agent_core::observation::{GapRecord, Record, Stream};
use prost::Message;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::hybridkem::{self, HybridKemError, PrivateKey, PublicKey};

/// HPKE `info` domain for observation batches (ADR-053 §2).
pub const INFO_DOMAIN: &[u8] = b"openinfra-observation-v2\0";
/// Domain prefix of the signed message, before the composite framing.
pub const SIGNED_DOMAIN: &[u8] = b"openinfra-observation-batch-v2\0";
/// Composite signature context for observation batches.
pub const SIGNATURE_CONTEXT: &str = "openinfra-observation-v2";

/// The plaintext contract, generated from protocol/proto/openinfra/observation/v1.
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/openinfra.observation.v1.rs"));
}

/// Version carried in the plaintext. A reader refuses any other value.
pub const PROTO_VERSION: u32 = 1;
/// Limits from the contract: checked before decoding and again after.
pub const MAX_PLAINTEXT_BYTES: usize = 1024 * 1024;
pub const MAX_RECORDS: usize = 4096;
pub const MAX_GAPS: usize = 4096;
/// Segment fields: id (16), predecessor flag (1), predecessor segment (16), predecessor head (32).
const SEGMENT_LEN: usize = 16 + 1 + 16 + 32;
const HEADER_TAIL_LEN: usize = 8 + 1 + 8 + 8 + SEGMENT_LEN;
const GENESIS_HASH_LEN: usize = 32;

/// The part of a batch that is signed and bound into the HPKE `info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchHeader {
    pub lease_id: u64,
    pub stream: Stream,
    pub first_sequence: u64,
    pub last_sequence: u64,
    /// The segment this batch belongs to (OW1b). Signed, digested and bound into `info`.
    pub segment: Segment,
}

/// The segment of a stream an Agent run writes in. Every batch names its segment; the first
/// batch of a segment also names the segment it continues and that segment's last head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Segment {
    pub id: [u8; 16],
    pub predecessor: Option<Predecessor>,
}

/// The last batch of the segment a new segment continues: its segment id and link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Predecessor {
    pub segment: [u8; 16],
    pub head: [u8; 32],
}

/// A batch as it leaves the Agent: the only form a sink ever sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBatch {
    pub header: BatchHeader,
    /// HPKE encapsulation followed by the ciphertext of the encoded batch.
    pub envelope: Vec<u8>,
    pub digest: [u8; 32],
    /// Composite signature over `(header, digest)`.
    pub signature: Vec<u8>,
}

/// A batch after a successful [`open_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedBatch {
    pub header: BatchHeader,
    pub records: Vec<Record>,
    pub gaps: Vec<GapRecord>,
    /// ADR-053 Amendment 4: the link to the previous batch of this stream, or
    /// [`NO_PREVIOUS_LINK`] for the first batch. The reader checks it against the
    /// previous batch's [`batch_link`].
    pub previous_digest: [u8; 32],
}

/// The `previous_digest` a stream's first batch carries (32 zero bytes).
pub const NO_PREVIOUS_LINK: [u8; 32] = [0; 32];

/// ADR-053 Amendment 4: the link the next batch of a stream carries: sha256 over
/// this batch's header tail, envelope, digest and signature.
pub fn batch_link(sealed: &SealedBatch) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(header_tail(&sealed.header));
    hasher.update(&sealed.envelope);
    hasher.update(sealed.digest);
    hasher.update(&sealed.signature);
    let out: [u8; 32] = hasher.finalize().into();
    out
}

#[derive(Debug, Error)]
pub enum SealError {
    #[error("invalid batch: {0}")]
    InvalidBatch(&'static str),
    #[error("recipient key rejected: {0}")]
    Recipient(HybridKemError),
    #[error("signing failed: {0}")]
    Sign(CompositeError),
    #[error("signature does not verify")]
    Signature,
    #[error("envelope does not open: {0}")]
    Open(HybridKemError),
    #[error("digest does not match the decrypted batch")]
    DigestMismatch,
    #[error("malformed batch encoding: {0}")]
    Malformed(&'static str),
}

/// Seals `records` and `gaps` for `recipient`, signed by `signer`.
///
/// Every record and gap must belong to `header.stream` and lie inside
/// `header.first_sequence..=header.last_sequence`. A batch that breaks that is
/// refused, so a sealed batch always has a consistent range.
pub fn seal_batch(
    recipient: &PublicKey,
    genesis_hash: &[u8; GENESIS_HASH_LEN],
    signer: &CompositeKeyPair,
    header: BatchHeader,
    records: &[Record],
    gaps: &[GapRecord],
) -> Result<SealedBatch, SealError> {
    seal_batch_linked(
        recipient,
        genesis_hash,
        signer,
        header,
        &NO_PREVIOUS_LINK,
        records,
        gaps,
    )
}

/// Seals a batch that continues a stream: `previous_digest` is the [`batch_link`]
/// of the stream's previous batch, or [`NO_PREVIOUS_LINK`] for its first.
pub fn seal_batch_linked(
    recipient: &PublicKey,
    genesis_hash: &[u8; GENESIS_HASH_LEN],
    signer: &CompositeKeyPair,
    header: BatchHeader,
    previous_digest: &[u8; 32],
    records: &[Record],
    gaps: &[GapRecord],
) -> Result<SealedBatch, SealError> {
    validate_batch(&header, records, gaps)?;
    let plaintext = encode(&header, previous_digest, records, gaps)?;
    let info = info(genesis_hash, &header);
    let envelope = hybridkem::seal(recipient, &info, &plaintext).map_err(SealError::Recipient)?;
    let digest = digest_of(&envelope, &header);
    let signature = signer
        .sign(SIGNATURE_CONTEXT, &signed_message(&header, &digest))
        .map_err(SealError::Sign)?;
    Ok(SealedBatch {
        header,
        envelope,
        digest,
        signature,
    })
}

/// Checks a sealed batch as a client does, then decodes it.
///
/// Order: signature (over the header and digest), then the digest over the
/// received envelope, then the HPKE open (which binds the header through `info`).
/// Any failure returns an error and no record.
/// The checks a writer can make without the recipient's key: the signature over the header
/// and digest, then the digest over the received envelope (OW8). Run on a pending file before
/// its bytes are put, so an altered file is refused at once.
pub fn check_sealed(signer_public_key: &[u8], sealed: &SealedBatch) -> Result<(), SealError> {
    composite::verify(
        signer_public_key,
        SIGNATURE_CONTEXT,
        &signed_message(&sealed.header, &sealed.digest),
        &sealed.signature,
    )
    .map_err(|_| SealError::Signature)?;
    if digest_of(&sealed.envelope, &sealed.header) != sealed.digest {
        return Err(SealError::DigestMismatch);
    }
    Ok(())
}

pub fn open_batch(
    recipient: &PrivateKey,
    genesis_hash: &[u8; GENESIS_HASH_LEN],
    signer_public_key: &[u8],
    sealed: &SealedBatch,
) -> Result<OpenedBatch, SealError> {
    composite::verify(
        signer_public_key,
        SIGNATURE_CONTEXT,
        &signed_message(&sealed.header, &sealed.digest),
        &sealed.signature,
    )
    .map_err(|_| SealError::Signature)?;

    if digest_of(&sealed.envelope, &sealed.header) != sealed.digest {
        return Err(SealError::DigestMismatch);
    }

    let info = info(genesis_hash, &sealed.header);
    let plaintext = hybridkem::open(recipient, &info, &sealed.envelope).map_err(SealError::Open)?;

    let (mut header, records, gaps, previous_digest) = decode(&plaintext)?;
    // The segment is not in the plaintext; it is authenticated by the signature and `info`.
    header.segment = sealed.header.segment;
    if header != sealed.header {
        return Err(SealError::Malformed(
            "decoded header differs from the sealed header",
        ));
    }
    Ok(OpenedBatch {
        header,
        records,
        gaps,
        previous_digest,
    })
}

fn validate_batch(
    header: &BatchHeader,
    records: &[Record],
    gaps: &[GapRecord],
) -> Result<(), SealError> {
    if header.first_sequence > header.last_sequence {
        return Err(SealError::InvalidBatch(
            "first sequence is after last sequence",
        ));
    }
    let in_range =
        |sequence: u64| sequence >= header.first_sequence && sequence <= header.last_sequence;
    for record in records {
        if record.stream != header.stream {
            return Err(SealError::InvalidBatch("record belongs to another stream"));
        }
        if !in_range(record.sequence) {
            return Err(SealError::InvalidBatch(
                "record sequence is outside the batch range",
            ));
        }
    }
    for gap in gaps {
        if gap.stream != header.stream {
            return Err(SealError::InvalidBatch("gap belongs to another stream"));
        }
        if gap.first_sequence > gap.last_sequence
            || !in_range(gap.first_sequence)
            || !in_range(gap.last_sequence)
        {
            return Err(SealError::InvalidBatch(
                "gap range is outside the batch range",
            ));
        }
    }
    Ok(())
}

fn info(genesis_hash: &[u8; GENESIS_HASH_LEN], header: &BatchHeader) -> Vec<u8> {
    let mut info = Vec::with_capacity(INFO_DOMAIN.len() + GENESIS_HASH_LEN + HEADER_TAIL_LEN);
    info.extend_from_slice(INFO_DOMAIN);
    info.extend_from_slice(genesis_hash);
    info.extend_from_slice(&header_tail(header));
    info
}

/// `sha256(envelope || lease || stream || first || last)` (ADR-053 Amendment 1).
fn digest_of(envelope: &[u8], header: &BatchHeader) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(envelope);
    hasher.update(header_tail(header));
    hasher.finalize().into()
}

fn header_tail(header: &BatchHeader) -> [u8; HEADER_TAIL_LEN] {
    let mut tail = [0u8; HEADER_TAIL_LEN];
    tail[0..8].copy_from_slice(&header.lease_id.to_le_bytes());
    tail[8] = stream_byte(header.stream);
    tail[9..17].copy_from_slice(&header.first_sequence.to_le_bytes());
    tail[17..25].copy_from_slice(&header.last_sequence.to_le_bytes());
    tail[25..41].copy_from_slice(&header.segment.id);
    match header.segment.predecessor {
        Some(predecessor) => {
            tail[41] = 1;
            tail[42..58].copy_from_slice(&predecessor.segment);
            tail[58..90].copy_from_slice(&predecessor.head);
        }
        None => tail[41] = 0,
    }
    tail
}

fn signed_message(header: &BatchHeader, digest: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNED_DOMAIN.len() + HEADER_TAIL_LEN + 32);
    message.extend_from_slice(SIGNED_DOMAIN);
    message.extend_from_slice(&header_tail(header));
    message.extend_from_slice(digest);
    message
}

fn stream_byte(stream: Stream) -> u8 {
    match stream {
        Stream::Stdout => 0,
        Stream::Stderr => 1,
        Stream::Metrics => 2,
    }
}

fn stream_to_proto(stream: Stream) -> proto::Stream {
    match stream {
        Stream::Stdout => proto::Stream::Stdout,
        Stream::Stderr => proto::Stream::Stderr,
        Stream::Metrics => proto::Stream::Metrics,
    }
}

fn stream_from_proto(value: i32) -> Result<Stream, SealError> {
    match proto::Stream::try_from(value) {
        Ok(proto::Stream::Stdout) => Ok(Stream::Stdout),
        Ok(proto::Stream::Stderr) => Ok(Stream::Stderr),
        Ok(proto::Stream::Metrics) => Ok(Stream::Metrics),
        Ok(proto::Stream::Unspecified) | Err(_) => {
            Err(SealError::Malformed("stream is unspecified or unknown"))
        }
    }
}

fn encode(
    header: &BatchHeader,
    previous_digest: &[u8; 32],
    records: &[Record],
    gaps: &[GapRecord],
) -> Result<Vec<u8>, SealError> {
    if records.len() > MAX_RECORDS || gaps.len() > MAX_GAPS {
        return Err(SealError::InvalidBatch(
            "batch exceeds the record or gap limit",
        ));
    }
    let message = proto::ObservationBatch {
        version: PROTO_VERSION,
        lease_id: header.lease_id,
        stream: stream_to_proto(header.stream) as i32,
        first_sequence: header.first_sequence,
        last_sequence: header.last_sequence,
        previous_digest: previous_digest.to_vec(),
        records: records
            .iter()
            .map(|r| proto::Record {
                sequence: r.sequence,
                received_at_ms: r.received_at_ms,
                payload: r.payload.clone(),
            })
            .collect(),
        gaps: gaps
            .iter()
            .map(|g| proto::Gap {
                stream: stream_to_proto(g.stream) as i32,
                first_sequence: g.first_sequence,
                last_sequence: g.last_sequence,
                dropped_records: g.dropped_records,
                dropped_bytes: g.dropped_bytes,
            })
            .collect(),
    };
    let bytes = message.encode_to_vec();
    if bytes.len() > MAX_PLAINTEXT_BYTES {
        return Err(SealError::InvalidBatch("plaintext exceeds the 1 MiB limit"));
    }
    Ok(bytes)
}

/// A decoded batch: header, records, gaps and the ADR-053 Amendment 4 link.
type DecodedBatch = (BatchHeader, Vec<Record>, Vec<GapRecord>, [u8; 32]);

/// Checks the size limits before decoding, then decodes and checks the contract
/// rules: the version, the stream values, and that every gap is on the batch's stream.
fn decode(bytes: &[u8]) -> Result<DecodedBatch, SealError> {
    if bytes.len() > MAX_PLAINTEXT_BYTES {
        return Err(SealError::Malformed("plaintext exceeds the 1 MiB limit"));
    }
    let message = proto::ObservationBatch::decode(bytes)
        .map_err(|_| SealError::Malformed("not a valid ObservationBatch"))?;
    // Decoding drops unknown fields, so bytes that do not re-encode to themselves
    // carry something this reader does not understand. A change is a new version.
    if message.encode_to_vec() != bytes {
        return Err(SealError::Malformed(
            "batch has unknown or non-canonical fields",
        ));
    }
    if message.version != PROTO_VERSION {
        return Err(SealError::Malformed("unsupported batch version"));
    }
    if message.records.len() > MAX_RECORDS || message.gaps.len() > MAX_GAPS {
        return Err(SealError::Malformed(
            "batch exceeds the record or gap limit",
        ));
    }
    let stream = stream_from_proto(message.stream)?;
    let header = BatchHeader {
        lease_id: message.lease_id,
        segment: Segment::default(),
        stream,
        first_sequence: message.first_sequence,
        last_sequence: message.last_sequence,
    };
    let records = message
        .records
        .into_iter()
        .map(|r| Record {
            stream,
            sequence: r.sequence,
            received_at_ms: r.received_at_ms,
            payload: r.payload,
        })
        .collect();
    let mut gaps = Vec::with_capacity(message.gaps.len());
    for g in message.gaps {
        let gap_stream = stream_from_proto(g.stream)?;
        if gap_stream != stream {
            return Err(SealError::Malformed(
                "gap is on another stream than the batch",
            ));
        }
        gaps.push(GapRecord {
            stream: gap_stream,
            first_sequence: g.first_sequence,
            last_sequence: g.last_sequence,
            dropped_records: g.dropped_records,
            dropped_bytes: g.dropped_bytes,
        });
    }
    let previous_digest: [u8; 32] = message
        .previous_digest
        .as_slice()
        .try_into()
        .map_err(|_| SealError::Malformed("previous_digest is not 32 bytes"))?;
    Ok((header, records, gaps, previous_digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [7; 32];
    const SECRET_LINE: &[u8] = b"DB_PASSWORD=hunter2-very-secret";

    fn header(lease_id: u64) -> BatchHeader {
        BatchHeader {
            lease_id,
            stream: Stream::Stdout,
            first_sequence: 0,
            last_sequence: 2,
            segment: Segment::default(),
        }
    }

    fn record(sequence: u64, payload: &[u8]) -> Record {
        Record {
            stream: Stream::Stdout,
            sequence,
            received_at_ms: 1_000 + sequence,
            payload: payload.to_vec(),
        }
    }

    fn gap() -> GapRecord {
        GapRecord {
            stream: Stream::Stdout,
            first_sequence: 1,
            last_sequence: 1,
            dropped_records: 1,
            dropped_bytes: 4,
        }
    }

    fn sample_batch(recipient: &PublicKey, signer: &CompositeKeyPair) -> SealedBatch {
        seal_batch(
            recipient,
            &GENESIS,
            signer,
            header(42),
            &[record(0, b"hello"), record(2, SECRET_LINE)],
            &[gap()],
        )
        .unwrap()
    }

    fn keys() -> (PublicKey, PrivateKey, CompositeKeyPair) {
        let (pk, sk) = hybridkem::generate_keypair().unwrap();
        let signer = CompositeKeyPair::generate(composite::ParamSet::Composite65).unwrap();
        (pk, sk, signer)
    }

    #[test]
    fn seal_then_open_round_trips_records_and_gaps() {
        let (pk, sk, signer) = keys();
        let sealed = sample_batch(&pk, &signer);
        let opened = open_batch(&sk, &GENESIS, &signer.public_key(), &sealed).unwrap();

        assert_eq!(opened.header, header(42));
        assert_eq!(opened.records.len(), 2);
        assert_eq!(opened.records[1].payload, SECRET_LINE);
        assert_eq!(opened.gaps, vec![gap()]);
    }

    #[test]
    fn plaintext_never_appears_in_the_sealed_batch() {
        let (pk, _sk, signer) = keys();
        let sealed = sample_batch(&pk, &signer);
        let contains = |haystack: &[u8]| {
            haystack
                .windows(SECRET_LINE.len())
                .any(|w| w == SECRET_LINE)
        };
        assert!(!contains(&sealed.envelope));
        assert!(!contains(&sealed.signature));
    }

    #[test]
    fn a_batch_moved_to_another_lease_fails_the_hpke_open() {
        // An attacker who re-signs the header for lease 43 still cannot make the
        // envelope open: the HPKE info binds lease 42.
        let (pk, sk, signer) = keys();
        let mut moved = sample_batch(&pk, &signer);
        moved.header.lease_id = 43;
        moved.digest = digest_of(&moved.envelope, &moved.header);
        moved.signature = signer
            .sign(
                SIGNATURE_CONTEXT,
                &signed_message(&moved.header, &moved.digest),
            )
            .unwrap();
        let err = open_batch(&sk, &GENESIS, &signer.public_key(), &moved).unwrap_err();
        assert!(matches!(err, SealError::Open(_)), "got {err:?}");
    }

    #[test]
    fn a_batch_opened_under_another_chain_fails_the_hpke_open() {
        let (pk, sk, signer) = keys();
        let sealed = sample_batch(&pk, &signer);
        let other_genesis = [8u8; 32];
        let err = open_batch(&sk, &other_genesis, &signer.public_key(), &sealed).unwrap_err();
        assert!(matches!(err, SealError::Open(_)), "got {err:?}");
    }

    #[test]
    fn tampered_envelope_is_refused_by_digest() {
        let (pk, sk, signer) = keys();
        let mut sealed = sample_batch(&pk, &signer);
        let last = sealed.envelope.len() - 1;
        sealed.envelope[last] ^= 1;
        let err = open_batch(&sk, &GENESIS, &signer.public_key(), &sealed).unwrap_err();
        assert!(matches!(err, SealError::DigestMismatch), "got {err:?}");
    }

    #[test]
    fn tampered_envelope_with_resigned_digest_is_refused_by_aead() {
        // An attacker who recomputes the digest and re-signs still fails the AEAD.
        let (pk, sk, signer) = keys();
        let mut sealed = sample_batch(&pk, &signer);
        let last = sealed.envelope.len() - 1;
        sealed.envelope[last] ^= 1;
        sealed.digest = digest_of(&sealed.envelope, &sealed.header);
        sealed.signature = signer
            .sign(
                SIGNATURE_CONTEXT,
                &signed_message(&sealed.header, &sealed.digest),
            )
            .unwrap();
        let err = open_batch(&sk, &GENESIS, &signer.public_key(), &sealed).unwrap_err();
        assert!(matches!(err, SealError::Open(_)), "got {err:?}");
    }

    #[test]
    fn same_plaintext_sealed_twice_gives_different_digests() {
        // A sink cannot test a guessed line: each seal has a fresh encapsulation.
        let (pk, _sk, signer) = keys();
        let a = sample_batch(&pk, &signer);
        let b = sample_batch(&pk, &signer);
        assert_ne!(a.digest, b.digest);
        assert_ne!(a.envelope, b.envelope);
    }

    #[test]
    fn tampered_digest_fails_the_signature() {
        let (pk, sk, signer) = keys();
        let mut sealed = sample_batch(&pk, &signer);
        sealed.digest[0] ^= 1;
        let err = open_batch(&sk, &GENESIS, &signer.public_key(), &sealed).unwrap_err();
        assert!(matches!(err, SealError::Signature), "got {err:?}");
    }

    #[test]
    fn batch_signed_by_another_identity_is_refused() {
        let (pk, sk, signer) = keys();
        let other = CompositeKeyPair::generate(composite::ParamSet::Composite65).unwrap();
        let sealed = sample_batch(&pk, &signer);
        let err = open_batch(&sk, &GENESIS, &other.public_key(), &sealed).unwrap_err();
        assert!(matches!(err, SealError::Signature), "got {err:?}");
    }

    #[test]
    fn signed_wrong_digest_is_caught_before_decryption() {
        // The signature is valid over a digest that does not match the envelope.
        let (pk, sk, signer) = keys();
        let mut sealed = sample_batch(&pk, &signer);
        sealed.digest = [0u8; 32];
        sealed.signature = signer
            .sign(
                SIGNATURE_CONTEXT,
                &signed_message(&sealed.header, &sealed.digest),
            )
            .unwrap();
        let err = open_batch(&sk, &GENESIS, &signer.public_key(), &sealed).unwrap_err();
        assert!(matches!(err, SealError::DigestMismatch), "got {err:?}");
    }

    #[test]
    fn record_outside_the_range_is_refused_on_seal() {
        let (pk, _sk, signer) = keys();
        let err =
            seal_batch(&pk, &GENESIS, &signer, header(42), &[record(9, b"x")], &[]).unwrap_err();
        assert!(matches!(err, SealError::InvalidBatch(_)));
    }

    #[test]
    fn record_of_another_stream_is_refused_on_seal() {
        let (pk, _sk, signer) = keys();
        let mut wrong = record(0, b"x");
        wrong.stream = Stream::Stderr;
        let err = seal_batch(&pk, &GENESIS, &signer, header(42), &[wrong], &[]).unwrap_err();
        assert!(matches!(err, SealError::InvalidBatch(_)));
    }

    fn message_with(version: u32, stream: i32, gap_stream: i32) -> Vec<u8> {
        proto::ObservationBatch {
            version,
            lease_id: 42,
            stream,
            first_sequence: 0,
            last_sequence: 2,
            previous_digest: vec![0; 32],
            records: vec![proto::Record {
                sequence: 0,
                received_at_ms: 1,
                payload: b"hello".to_vec(),
            }],
            gaps: vec![proto::Gap {
                stream: gap_stream,
                first_sequence: 1,
                last_sequence: 1,
                dropped_records: 1,
                dropped_bytes: 4,
            }],
        }
        .encode_to_vec()
    }

    #[test]
    fn a_well_formed_message_decodes() {
        let bytes = message_with(
            PROTO_VERSION,
            proto::Stream::Stdout as i32,
            proto::Stream::Stdout as i32,
        );
        let (header, records, gaps, _) = decode(&bytes).unwrap();
        assert_eq!(header.stream, Stream::Stdout);
        assert_eq!(records.len(), 1);
        assert_eq!(gaps.len(), 1);
    }

    #[test]
    fn garbage_plaintext_is_malformed_not_a_panic() {
        assert!(matches!(decode(&[0xff; 9]), Err(SealError::Malformed(_))));
    }

    /// The shared negative vectors (sdk/vectors/observation-batch-negative.json) are read
    /// by both the Go and the Rust tests: the base batch decodes, and each refused case is malformed.
    #[test]
    fn shared_negative_vectors_are_refused_and_the_base_decodes() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../sdk/vectors/observation-batch-negative.json"
        );
        let text = std::fs::read_to_string(path).expect("read vectors");
        let v: serde_json::Value = serde_json::from_str(&text).expect("parse vectors");
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
                .collect()
        };
        let base = unhex(v["base"].as_str().expect("base"));
        decode(&base).expect("base batch must decode");
        let refused = v["refused"].as_array().expect("refused");
        assert!(!refused.is_empty());
        for c in refused {
            let bytes = unhex(c["hex"].as_str().expect("hex"));
            assert!(
                matches!(decode(&bytes), Err(SealError::Malformed(_))),
                "{}: must be refused as malformed",
                c["name"]
            );
        }
    }

    #[test]
    fn a_trailing_zero_byte_is_refused() {
        let mut bytes = message_with(
            PROTO_VERSION,
            proto::Stream::Stdout as i32,
            proto::Stream::Stdout as i32,
        );
        bytes.push(0);
        assert!(matches!(decode(&bytes), Err(SealError::Malformed(_))));
    }

    #[test]
    fn oversize_plaintext_is_refused_before_decoding() {
        let bytes = vec![0u8; MAX_PLAINTEXT_BYTES + 1];
        assert!(matches!(decode(&bytes), Err(SealError::Malformed(_))));
    }

    #[test]
    fn unsupported_version_is_refused() {
        let bytes = message_with(
            2,
            proto::Stream::Stdout as i32,
            proto::Stream::Stdout as i32,
        );
        assert!(matches!(decode(&bytes), Err(SealError::Malformed(_))));
    }

    #[test]
    fn unspecified_stream_is_refused() {
        let bytes = message_with(PROTO_VERSION, 0, proto::Stream::Stdout as i32);
        assert!(matches!(decode(&bytes), Err(SealError::Malformed(_))));
    }

    #[test]
    fn gap_on_another_stream_is_refused() {
        let bytes = message_with(
            PROTO_VERSION,
            proto::Stream::Stdout as i32,
            proto::Stream::Stderr as i32,
        );
        assert!(matches!(decode(&bytes), Err(SealError::Malformed(_))));
    }

    #[test]
    fn metrics_batch_from_the_pipeline_seals_and_opens_on_the_metrics_stream() {
        use agent_core::alarm::{AlarmEvaluator, AlarmRule, Operator};
        use agent_core::observation::{BufferLimits, LeaseBuffer};
        use agent_core::tenant_metrics::{MetricPipeline, MetricRecord};

        let buffer = LeaseBuffer::new(
            "42",
            BufferLimits {
                max_bytes: 4_096,
                max_age_ms: 600_000,
            },
        )
        .unwrap();
        let alarms = AlarmEvaluator::new(vec![AlarmRule {
            name: "cpu-high".into(),
            metric: "cpu_millicores".into(),
            operator: Operator::GreaterThan,
            threshold: 800,
            window_samples: 2,
        }])
        .unwrap();
        let mut pipeline = MetricPipeline::new(buffer, alarms);
        pipeline.record_sample("cpu_millicores", 900, 1).unwrap();
        pipeline.record_sample("cpu_millicores", 950, 2).unwrap();
        let records = pipeline.take_records();
        assert_eq!(records.len(), 3, "two samples and one firing transition");

        let (pk, sk, signer) = keys();
        let header = BatchHeader {
            lease_id: 42,
            segment: Segment::default(),
            stream: Stream::Metrics,
            first_sequence: 0,
            last_sequence: 2,
        };
        let sealed = seal_batch(&pk, &GENESIS, &signer, header, &records, &[]).unwrap();
        let opened = open_batch(&sk, &GENESIS, &signer.public_key(), &sealed).unwrap();

        assert_eq!(opened.header.stream, Stream::Metrics);
        let decoded: Vec<MetricRecord> = opened
            .records
            .iter()
            .map(|r| MetricRecord::decode(&r.payload).unwrap())
            .collect();
        assert!(matches!(decoded[2], MetricRecord::Alarm(_)));
    }

    /// The Go side reads this file (control-plane/internal/observationbatch). The
    /// keys in it are test keys, not real identities.
    const GO_VECTOR_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/observationbatch/testdata/observation_batch_proto_v2.json"
    );

    /// The segment a vector batch names (see `batch_to_json`).
    pub(super) fn segment_from_json(batch: &serde_json::Value) -> Segment {
        let id: [u8; 16] = hex::decode(batch["segment_id_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let predecessor = match (
            batch["predecessor_segment_hex"].as_str(),
            batch["predecessor_head_hex"].as_str(),
        ) {
            (Some(segment), Some(head)) => Some(Predecessor {
                segment: hex::decode(segment).unwrap().try_into().unwrap(),
                head: hex::decode(head).unwrap().try_into().unwrap(),
            }),
            _ => None,
        };
        Segment { id, predecessor }
    }

    fn stream_from_name(name: &str) -> Stream {
        match name {
            "stdout" => Stream::Stdout,
            "stderr" => Stream::Stderr,
            "metrics" => Stream::Metrics,
            other => panic!("unknown stream name {other}"),
        }
    }

    fn batch_to_json(
        sealed: &SealedBatch,
        previous: &[u8; 32],
        records: &[Record],
        gaps: &[GapRecord],
    ) -> serde_json::Value {
        serde_json::json!({
            "lease_id": sealed.header.lease_id,
            "stream": sealed.header.stream.as_str(),
            "first_sequence": sealed.header.first_sequence,
            "last_sequence": sealed.header.last_sequence,
            "segment_id_hex": hex::encode(sealed.header.segment.id),
            "predecessor_segment_hex": sealed.header.segment.predecessor.map(|p| hex::encode(p.segment)),
            "predecessor_head_hex": sealed.header.segment.predecessor.map(|p| hex::encode(p.head)),
            "previous_digest_hex": hex::encode(previous),
            "envelope_hex": hex::encode(&sealed.envelope),
            "digest_hex": hex::encode(sealed.digest),
            "signature_hex": hex::encode(&sealed.signature),
            "records": records.iter().map(|r| serde_json::json!({
                "sequence": r.sequence,
                "received_at_ms": r.received_at_ms,
                "payload_hex": hex::encode(&r.payload),
            })).collect::<Vec<_>>(),
            "gaps": gaps.iter().map(|g| serde_json::json!({
                "first_sequence": g.first_sequence,
                "last_sequence": g.last_sequence,
                "dropped_records": g.dropped_records,
                "dropped_bytes": g.dropped_bytes,
            })).collect::<Vec<_>>(),
        })
    }

    /// Regenerates the Go vector: `cargo test -p agent-chain write_go_vector -- --ignored`.
    #[test]
    #[ignore = "regenerates control-plane/internal/observationbatch/testdata"]
    fn write_go_vector() {
        use agent_core::alarm::{AlarmEvaluator, AlarmRule, Operator};
        use agent_core::observation::{BufferLimits, LeaseBuffer};
        use agent_core::tenant_metrics::MetricPipeline;

        let (pk, sk, signer) = keys();

        // Stdout batch with a gap in the middle.
        let stdout_records = vec![record(0, b"hello"), record(2, SECRET_LINE)];
        let stdout_gaps = vec![gap()];
        let stdout_segment = Segment {
            id: [0x11; 16],
            predecessor: None,
        };
        let stdout_sealed = seal_batch(
            &pk,
            &GENESIS,
            &signer,
            BatchHeader {
                segment: stdout_segment,
                ..header(42)
            },
            &stdout_records,
            &stdout_gaps,
        )
        .unwrap();

        // Metrics batch from the pipeline: two samples and one firing transition.
        let buffer = LeaseBuffer::new(
            "42",
            BufferLimits {
                max_bytes: 4_096,
                max_age_ms: 600_000,
            },
        )
        .unwrap();
        let alarms = AlarmEvaluator::new(vec![AlarmRule {
            name: "cpu-high".into(),
            metric: "cpu_millicores".into(),
            operator: Operator::GreaterThan,
            threshold: 800,
            window_samples: 2,
        }])
        .unwrap();
        let mut pipeline = MetricPipeline::new(buffer, alarms);
        pipeline.record_sample("cpu_millicores", 900, 1).unwrap();
        pipeline.record_sample("cpu_millicores", 950, 2).unwrap();
        let metric_records = pipeline.take_records();
        let metrics_header = BatchHeader {
            lease_id: 42,
            segment: Segment {
                id: [0x33; 16],
                predecessor: None,
            },
            stream: Stream::Metrics,
            first_sequence: 0,
            last_sequence: 2,
        };
        let metrics_sealed =
            seal_batch(&pk, &GENESIS, &signer, metrics_header, &metric_records, &[]).unwrap();

        // A second stdout batch that continues the first: it carries the first's link.
        let continuation_records = vec![record(3, b"after the first batch")];
        // A new segment of the stdout stream: it names the first segment and that segment's
        // last head, which is the link this batch carries.
        let continuation_header = BatchHeader {
            lease_id: 42,
            segment: Segment {
                id: [0x22; 16],
                predecessor: Some(Predecessor {
                    segment: stdout_segment.id,
                    head: batch_link(&stdout_sealed),
                }),
            },
            stream: Stream::Stdout,
            first_sequence: 3,
            last_sequence: 3,
        };
        let stdout_link = batch_link(&stdout_sealed);
        let continuation_sealed = seal_batch_linked(
            &pk,
            &GENESIS,
            &signer,
            continuation_header,
            &stdout_link,
            &continuation_records,
            &[],
        )
        .unwrap();

        let vector = serde_json::json!({
            "format": "openinfra-observation-go-vector-v2",
            "genesis_hex": hex::encode(GENESIS),
            "recipient_seed_hex": hex::encode(sk.to_bytes()),
            "signer_public_key_hex": hex::encode(signer.public_key()),
            "batches": [
                batch_to_json(&stdout_sealed, &NO_PREVIOUS_LINK, &stdout_records, &stdout_gaps),
                batch_to_json(&metrics_sealed, &NO_PREVIOUS_LINK, &metric_records, &[]),
                batch_to_json(&continuation_sealed, &stdout_link, &continuation_records, &[]),
            ],
        });
        std::fs::write(
            GO_VECTOR_PATH,
            serde_json::to_string_pretty(&vector).unwrap() + "\n",
        )
        .unwrap();
    }

    /// Amendment 4: a continuation opens with the link of the batch before it, and
    /// that link is what `batch_link` computes over the predecessor.
    #[test]
    fn continuation_opens_with_the_link_of_its_predecessor() {
        let (pk, sk, signer) = keys();
        let first_records = vec![record(0, b"one")];
        let first = seal_batch(&pk, &GENESIS, &signer, header(42), &first_records, &[]).unwrap();
        let link = batch_link(&first);
        let next_header = BatchHeader {
            lease_id: 42,
            segment: Segment::default(),
            stream: Stream::Stdout,
            first_sequence: 1,
            last_sequence: 1,
        };
        let next = seal_batch_linked(
            &pk,
            &GENESIS,
            &signer,
            next_header,
            &link,
            &[record(1, b"two")],
            &[],
        )
        .unwrap();
        let opened = open_batch(&sk, &GENESIS, &signer.public_key(), &next).unwrap();
        assert_eq!(opened.previous_digest, link);
        let first_opened = open_batch(&sk, &GENESIS, &signer.public_key(), &first).unwrap();
        assert_eq!(first_opened.previous_digest, NO_PREVIOUS_LINK);
    }

    /// The committed Go vector must still open and verify on the Rust side.
    #[test]
    fn committed_go_vector_opens_in_rust() {
        let text = std::fs::read_to_string(GO_VECTOR_PATH).unwrap();
        let vector: serde_json::Value = serde_json::from_str(&text).unwrap();
        let genesis: [u8; 32] = hex::decode(vector["genesis_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sk = hybridkem::PrivateKey::from_seed(
            &hex::decode(vector["recipient_seed_hex"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let signer_pub = hex::decode(vector["signer_public_key_hex"].as_str().unwrap()).unwrap();

        for batch in vector["batches"].as_array().unwrap() {
            let sealed = SealedBatch {
                header: BatchHeader {
                    lease_id: batch["lease_id"].as_u64().unwrap(),
                    segment: segment_from_json(batch),
                    stream: stream_from_name(batch["stream"].as_str().unwrap()),
                    first_sequence: batch["first_sequence"].as_u64().unwrap(),
                    last_sequence: batch["last_sequence"].as_u64().unwrap(),
                },
                envelope: hex::decode(batch["envelope_hex"].as_str().unwrap()).unwrap(),
                digest: hex::decode(batch["digest_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                signature: hex::decode(batch["signature_hex"].as_str().unwrap()).unwrap(),
            };
            let opened = open_batch(&sk, &genesis, &signer_pub, &sealed).unwrap();
            let previous: [u8; 32] = hex::decode(batch["previous_digest_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            assert_eq!(opened.previous_digest, previous);
            let expected: Vec<Vec<u8>> = batch["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| hex::decode(r["payload_hex"].as_str().unwrap()).unwrap())
                .collect();
            let got: Vec<Vec<u8>> = opened.records.iter().map(|r| r.payload.clone()).collect();
            assert_eq!(got, expected);
        }
    }
}

/// The committed Go vector is also read here: the Rust reader must open the same bytes
/// the Go reader opens, and see the same declared gap (ADR-053 Amendment 4).
#[cfg(test)]
mod committed_vector_tests {
    use super::tests::segment_from_json;
    use super::*;
    use serde_json::Value;

    const VECTOR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/observationbatch/testdata/observation_batch_proto_v2.json"
    );

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_committed_vector_opens_in_rust_with_the_same_declared_gap() {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTOR).unwrap()).unwrap();
        let seed: [u8; 32] = unhex(v["recipient_seed_hex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let recipient = crate::hybridkem::PrivateKey::from_seed(&seed).unwrap();
        let signer = unhex(v["signer_public_key_hex"].as_str().unwrap());
        let genesis: [u8; 32] = unhex(v["genesis_hex"].as_str().unwrap())
            .try_into()
            .unwrap();

        let first = &v["batches"][0];
        let stream = match first["stream"].as_str().unwrap() {
            "metrics" => Stream::Metrics,
            _ => Stream::Stdout,
        };
        let sealed = SealedBatch {
            header: BatchHeader {
                lease_id: first["lease_id"].as_u64().unwrap(),
                segment: segment_from_json(first),
                stream,
                first_sequence: first["first_sequence"].as_u64().unwrap(),
                last_sequence: first["last_sequence"].as_u64().unwrap(),
            },
            envelope: unhex(first["envelope_hex"].as_str().unwrap()),
            digest: unhex(first["digest_hex"].as_str().unwrap())
                .try_into()
                .unwrap(),
            signature: unhex(first["signature_hex"].as_str().unwrap()),
        };
        let opened = open_batch(&recipient, &genesis, &signer, &sealed).unwrap();
        assert_eq!(opened.gaps.len(), 1);
        let gap = &opened.gaps[0];
        assert_eq!(
            (
                gap.first_sequence,
                gap.last_sequence,
                gap.dropped_records,
                gap.dropped_bytes
            ),
            (1, 1, 1, 4),
            "the Rust reader sees the gap the Go reader prints"
        );
    }
}
