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
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::hybridkem::{self, HybridKemError, PrivateKey, PublicKey};

/// HPKE `info` domain for observation batches (ADR-053 §2).
pub const INFO_DOMAIN: &[u8] = b"openinfra-observation-v1\0";
/// Domain prefix of the signed message, before the composite framing.
pub const SIGNED_DOMAIN: &[u8] = b"openinfra-observation-batch-v1\0";
/// Composite signature context for observation batches.
pub const SIGNATURE_CONTEXT: &str = "openinfra-observation-v1";

const FORMAT_VERSION: u8 = 1;
const HEADER_TAIL_LEN: usize = 8 + 1 + 8 + 8;
const GENESIS_HASH_LEN: usize = 32;

/// The part of a batch that is signed and bound into the HPKE `info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchHeader {
    pub lease_id: u64,
    pub stream: Stream,
    pub first_sequence: u64,
    pub last_sequence: u64,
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
    validate_batch(&header, records, gaps)?;
    let plaintext = encode(&header, records, gaps)?;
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

    let (header, records, gaps) = decode(&plaintext)?;
    if header != sealed.header {
        return Err(SealError::Malformed(
            "decoded header differs from the sealed header",
        ));
    }
    Ok(OpenedBatch {
        header,
        records,
        gaps,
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
    let mut info = Vec::with_capacity(INFO_DOMAIN.len() + GENESIS_HASH_LEN + 8 + 1 + 8);
    info.extend_from_slice(INFO_DOMAIN);
    info.extend_from_slice(genesis_hash);
    info.extend_from_slice(&header.lease_id.to_le_bytes());
    info.push(stream_byte(header.stream));
    info.extend_from_slice(&header.first_sequence.to_le_bytes());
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

fn stream_from_byte(byte: u8) -> Result<Stream, SealError> {
    match byte {
        0 => Ok(Stream::Stdout),
        1 => Ok(Stream::Stderr),
        2 => Ok(Stream::Metrics),
        _ => Err(SealError::Malformed("unknown stream byte")),
    }
}

fn encode(
    header: &BatchHeader,
    records: &[Record],
    gaps: &[GapRecord],
) -> Result<Vec<u8>, SealError> {
    let too_big = || SealError::InvalidBatch("batch field exceeds the 32-bit length limit");
    let mut out = Vec::new();
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&header_tail(header));
    out.extend_from_slice(
        &u32::try_from(records.len())
            .map_err(|_| too_big())?
            .to_le_bytes(),
    );
    for record in records {
        out.extend_from_slice(&record.sequence.to_le_bytes());
        out.extend_from_slice(&record.received_at_ms.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(record.payload.len())
                .map_err(|_| too_big())?
                .to_le_bytes(),
        );
        out.extend_from_slice(&record.payload);
    }
    out.extend_from_slice(
        &u32::try_from(gaps.len())
            .map_err(|_| too_big())?
            .to_le_bytes(),
    );
    for gap in gaps {
        out.push(stream_byte(gap.stream));
        out.extend_from_slice(&gap.first_sequence.to_le_bytes());
        out.extend_from_slice(&gap.last_sequence.to_le_bytes());
        out.extend_from_slice(&gap.dropped_records.to_le_bytes());
        out.extend_from_slice(&gap.dropped_bytes.to_le_bytes());
    }
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SealError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(SealError::Malformed("truncated batch"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, SealError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, SealError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| SealError::Malformed("truncated batch"))?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, SealError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| SealError::Malformed("truncated batch"))?;
        Ok(u64::from_le_bytes(bytes))
    }
}

fn decode(bytes: &[u8]) -> Result<(BatchHeader, Vec<Record>, Vec<GapRecord>), SealError> {
    let mut reader = Reader { bytes, pos: 0 };
    if reader.u8()? != FORMAT_VERSION {
        return Err(SealError::Malformed("unsupported batch format version"));
    }
    let lease_id = reader.u64()?;
    let stream = stream_from_byte(reader.u8()?)?;
    let first_sequence = reader.u64()?;
    let last_sequence = reader.u64()?;
    let header = BatchHeader {
        lease_id,
        stream,
        first_sequence,
        last_sequence,
    };

    let record_count = reader.u32()?;
    let mut records = Vec::new();
    for _ in 0..record_count {
        let sequence = reader.u64()?;
        let received_at_ms = reader.u64()?;
        let len = reader.u32()? as usize;
        let payload = reader.take(len)?.to_vec();
        records.push(Record {
            stream,
            sequence,
            received_at_ms,
            payload,
        });
    }

    let gap_count = reader.u32()?;
    let mut gaps = Vec::new();
    for _ in 0..gap_count {
        let gap_stream = stream_from_byte(reader.u8()?)?;
        gaps.push(GapRecord {
            stream: gap_stream,
            first_sequence: reader.u64()?,
            last_sequence: reader.u64()?,
            dropped_records: reader.u64()?,
            dropped_bytes: reader.u64()?,
        });
    }

    if reader.pos != bytes.len() {
        return Err(SealError::Malformed("trailing bytes after the batch"));
    }
    Ok((header, records, gaps))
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

    #[test]
    fn truncated_plaintext_is_malformed_not_a_panic() {
        let plaintext = encode(&header(42), &[record(0, b"hello")], &[gap()]).unwrap();
        for cut in 0..plaintext.len() {
            assert!(decode(&plaintext[..cut]).is_err(), "cut at {cut} decoded");
        }
        assert!(decode(&plaintext).is_ok());
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut plaintext = encode(&header(42), &[record(0, b"hello")], &[]).unwrap();
        plaintext.push(0);
        assert!(matches!(decode(&plaintext), Err(SealError::Malformed(_))));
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
        "/../../../control-plane/internal/observationbatch/testdata/observation_batch_v1.json"
    );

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
        records: &[Record],
        gaps: &[GapRecord],
    ) -> serde_json::Value {
        serde_json::json!({
            "lease_id": sealed.header.lease_id,
            "stream": sealed.header.stream.as_str(),
            "first_sequence": sealed.header.first_sequence,
            "last_sequence": sealed.header.last_sequence,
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
        let stdout_sealed = seal_batch(
            &pk,
            &GENESIS,
            &signer,
            header(42),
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
            stream: Stream::Metrics,
            first_sequence: 0,
            last_sequence: 2,
        };
        let metrics_sealed =
            seal_batch(&pk, &GENESIS, &signer, metrics_header, &metric_records, &[]).unwrap();

        let vector = serde_json::json!({
            "format": "openinfra-observation-go-vector-v1",
            "genesis_hex": hex::encode(GENESIS),
            "recipient_seed_hex": hex::encode(sk.to_bytes()),
            "signer_public_key_hex": hex::encode(signer.public_key()),
            "batches": [
                batch_to_json(&stdout_sealed, &stdout_records, &stdout_gaps),
                batch_to_json(&metrics_sealed, &metric_records, &[]),
            ],
        });
        std::fs::write(
            GO_VECTOR_PATH,
            serde_json::to_string_pretty(&vector).unwrap() + "\n",
        )
        .unwrap();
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
