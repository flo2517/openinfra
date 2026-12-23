//! ADR-039 Amendment 2: the Agent's side of the provider-attested SNAPSHOT
//! (issue #213).
//!
//! A PROVIDER_ATTESTED chain takes a SNAPSHOT once it has grown
//! [`PROVIDER_SNAPSHOT_INTERVAL`] entries past its last snapshot. The
//! snapshot is the entry right after the one it covers. It reuses the chain
//! anchor of an earlier entry, and its payload names that entry, so a
//! verifier knows what the anchor proves.
//!
//! Only the two sequences decide whether a snapshot is due, so the Agent
//! persists no counter. The encoding mirrors
//! `control-plane/internal/eventlog/provider_snapshot.go` byte for byte. The
//! payload is the same JSON, with the same field order, and the Control
//! Plane's decoder refuses unknown fields.
//!
//! This module only builds and signs the snapshot. It does not decide which
//! entries the chain holds or where they are stored, so it stays independent
//! of the Agent's local state.

use crate::errors::IdentityError;
use crate::eventlog::{sign_entry, ChainAnchor, EntryFields, SignedEntry};
use crate::identity::IdentityManager;
use serde::{Deserialize, Serialize};

/// Default number of entries a provider-attested chain takes before it needs a
/// snapshot (ADR-039 Amendment 2). Mirrors `ProviderSnapshotInterval` in Go.
pub const PROVIDER_SNAPSHOT_INTERVAL: u64 = 256;

/// A producer's snapshot cadence. It is a setting, not a protocol rule: a
/// verifier never reads the interval, so the Agent and the Control Plane may
/// use different values. Mirrors `SnapshotPolicy` in Go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPolicy {
    interval: u64,
}

impl SnapshotPolicy {
    /// Builds a policy for a configured interval. Zero is refused, because it
    /// would make every entry due.
    pub fn new(interval: u64) -> Result<Self, SnapshotError> {
        if interval == 0 {
            return Err(SnapshotError::Invalid(
                "snapshot interval must be at least 1",
            ));
        }
        Ok(Self { interval })
    }

    pub fn interval(&self) -> u64 {
        self.interval
    }

    /// Whether a chain needs a snapshot. `last_snapshot_sequence` is the
    /// sequence of its last snapshot (0 for none); `latest_sequence` is its
    /// newest entry. A subtraction, not an addition, so a sequence near the top
    /// of u64 cannot wrap.
    pub fn due(&self, last_snapshot_sequence: u64, latest_sequence: u64) -> bool {
        latest_sequence >= last_snapshot_sequence
            && latest_sequence - last_snapshot_sequence >= self.interval
    }
}

impl Default for SnapshotPolicy {
    fn default() -> Self {
        Self {
            interval: PROVIDER_SNAPSHOT_INTERVAL,
        }
    }
}

/// Event type of a snapshot entry. Must equal the Go constant.
pub const PROVIDER_SNAPSHOT_EVENT_TYPE: &str = "SNAPSHOT";

/// The SNAPSHOT payload. Field order is the wire order; the Go struct has the
/// same order, so both sides produce the same bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSnapshotPayload {
    pub covered_sequence: u64,
    /// Lowercase hex of the covered entry's event_id (64 characters).
    pub covered_event_id: String,
    pub anchor_sequence: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("provider snapshot cover is invalid: {0}")]
    Invalid(&'static str),
    #[error("provider snapshot payload is malformed: {0}")]
    Payload(String),
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

/// Whether a provider-attested chain needs a snapshot at the default cadence.
/// Mirrors `ProviderSnapshotDue` in Go.
pub fn snapshot_due(last_snapshot_sequence: u64, latest_sequence: u64) -> bool {
    SnapshotPolicy::default().due(last_snapshot_sequence, latest_sequence)
}

/// The entries a snapshot names: the entry it covers, and the earlier entry
/// whose chain anchor it reuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCover {
    pub covered_sequence: u64,
    pub covered_event_id: [u8; 32],
    pub anchor_sequence: u64,
    /// The anchor of the entry at `anchor_sequence`.
    pub anchor: ChainAnchor,
}

/// A snapshot ready to place in an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSnapshot {
    pub sequence: u64,
    pub prev_event_hash: [u8; 32],
    pub payload: Vec<u8>,
    pub chain_anchor: ChainAnchor,
    pub signed: SignedEntry,
}

/// Canonical JSON payload, byte-identical to Go's `json.Marshal` of the struct.
pub fn encode_payload(payload: &ProviderSnapshotPayload) -> Result<Vec<u8>, SnapshotError> {
    serde_json::to_vec(payload).map_err(|e| SnapshotError::Payload(e.to_string()))
}

/// Accepts exactly the payload shape the Control Plane accepts: no unknown
/// fields, one JSON value, a 32-byte hex event id, and an anchor sequence
/// inside the covered range.
pub fn decode_payload(bytes: &[u8]) -> Result<ProviderSnapshotPayload, SnapshotError> {
    let payload: ProviderSnapshotPayload =
        serde_json::from_slice(bytes).map_err(|e| SnapshotError::Payload(e.to_string()))?;
    if payload.covered_event_id.len() != 64 || hex::decode(&payload.covered_event_id).is_err() {
        return Err(SnapshotError::Payload(
            "covered_event_id must be 32 bytes of hex".into(),
        ));
    }
    if payload.covered_sequence == 0
        || payload.anchor_sequence == 0
        || payload.anchor_sequence > payload.covered_sequence
    {
        return Err(SnapshotError::Payload(
            "sequences must be positive and the anchor must lie within the covered range".into(),
        ));
    }
    Ok(payload)
}

/// Builds and signs the snapshot that follows `cover`, with the Agent's
/// identity key. The entry chains from the covered entry and carries the
/// anchor of the entry at `anchor_sequence`, as the Control Plane checks.
pub async fn sign_snapshot(
    identity: &dyn IdentityManager,
    subject_id: &[u8],
    cover: &SnapshotCover,
) -> Result<SignedSnapshot, SnapshotError> {
    if cover.covered_sequence == 0 {
        return Err(SnapshotError::Invalid(
            "the covered sequence must be positive",
        ));
    }
    if cover.anchor_sequence == 0 || cover.anchor_sequence > cover.covered_sequence {
        return Err(SnapshotError::Invalid(
            "the anchor must lie within the covered range",
        ));
    }
    let sequence = cover
        .covered_sequence
        .checked_add(1)
        .ok_or(SnapshotError::Invalid(
            "the covered sequence is at its maximum",
        ))?;
    let payload = encode_payload(&ProviderSnapshotPayload {
        covered_sequence: cover.covered_sequence,
        covered_event_id: hex::encode(cover.covered_event_id),
        anchor_sequence: cover.anchor_sequence,
    })?;
    let fields = EntryFields {
        subject_type: "PROVIDER_ATTESTED",
        subject_id,
        sequence,
        prev_event_hash: cover.covered_event_id,
        event_type: PROVIDER_SNAPSHOT_EVENT_TYPE,
        payload: &payload,
        chain_anchor: Some(cover.anchor),
    };
    let signed = sign_entry(identity, &fields).await?;
    Ok(SignedSnapshot {
        sequence,
        prev_event_hash: cover.covered_event_id,
        payload,
        chain_anchor: cover.anchor,
        signed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eventlog::{core_bytes, signed_bytes};
    use async_trait::async_trait;
    use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

    struct SeedIdentity(SigningKey);

    #[async_trait]
    impl IdentityManager for SeedIdentity {
        async fn get_public_key(&self) -> Result<String, IdentityError> {
            Ok(hex::encode(self.0.verifying_key().to_bytes()))
        }
        async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
            Ok(self.0.sign(message).to_bytes().to_vec())
        }
        async fn verify(
            &self,
            message: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, IdentityError> {
            let key = VerifyingKey::from_bytes(
                public_key
                    .try_into()
                    .map_err(|_| IdentityError::InvalidKey)?,
            )
            .map_err(|_| IdentityError::InvalidKey)?;
            let sig = ed25519_dalek::Signature::from_slice(signature)
                .map_err(|_| IdentityError::InvalidKey)?;
            Ok(key.verify(message, &sig).is_ok())
        }
    }

    fn identity() -> SeedIdentity {
        SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))
    }

    // The bytes whose lowercase hex is the GO_PAYLOAD event id.
    const COVERED_EVENT_ID: [u8; 32] = {
        let mut id = [0u8; 32];
        id[0] = 0xab;
        id[31] = 0x01;
        id
    };

    fn cover() -> SnapshotCover {
        SnapshotCover {
            covered_sequence: 256,
            covered_event_id: COVERED_EVENT_ID,
            anchor_sequence: 1,
            anchor: ChainAnchor {
                lease_id: 7,
                block_hash: [0x11u8; 32],
            },
        }
    }

    // Go: json.Marshal of ProviderSnapshotPayload with the same inputs.
    const GO_PAYLOAD: &str = r#"{"covered_sequence":256,"covered_event_id":"ab00000000000000000000000000000000000000000000000000000000000001","anchor_sequence":1}"#;

    #[test]
    fn payload_bytes_match_the_go_encoding() {
        let payload = ProviderSnapshotPayload {
            covered_sequence: 256,
            covered_event_id: "ab00000000000000000000000000000000000000000000000000000000000001"
                .into(),
            anchor_sequence: 1,
        };
        assert_eq!(encode_payload(&payload).unwrap(), GO_PAYLOAD.as_bytes());
    }

    #[test]
    fn due_exactly_one_interval_past_the_last_snapshot() {
        assert!(!snapshot_due(0, 255));
        assert!(snapshot_due(0, 256));
        assert!(!snapshot_due(256, 511));
        assert!(snapshot_due(256, 512));
        assert!(!snapshot_due(u64::MAX - 10, u64::MAX));
    }

    #[test]
    fn decode_refuses_anything_but_the_exact_shape() {
        assert!(decode_payload(GO_PAYLOAD.as_bytes()).is_ok());
        let unknown = r#"{"covered_sequence":256,"covered_event_id":"ab00000000000000000000000000000000000000000000000000000000000001","anchor_sequence":1,"extra":true}"#;
        assert!(decode_payload(unknown.as_bytes()).is_err());
        let short_id = r#"{"covered_sequence":256,"covered_event_id":"ab","anchor_sequence":1}"#;
        assert!(decode_payload(short_id.as_bytes()).is_err());
        let anchor_past_cover = r#"{"covered_sequence":2,"covered_event_id":"ab00000000000000000000000000000000000000000000000000000000000001","anchor_sequence":3}"#;
        assert!(decode_payload(anchor_past_cover.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn snapshot_chains_from_the_covered_entry_and_carries_its_anchor() {
        let id = identity();
        let subject = b"11111111-1111-1111-1111-111111111111";
        let snapshot = sign_snapshot(&id, subject, &cover()).await.unwrap();

        assert_eq!(snapshot.sequence, 257);
        assert_eq!(snapshot.prev_event_hash, COVERED_EVENT_ID);
        assert_eq!(snapshot.chain_anchor, cover().anchor);
        assert_eq!(snapshot.payload, GO_PAYLOAD.as_bytes());

        // The signature covers the core bytes and the anchor, as the Control
        // Plane recomputes them.
        let payload_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&snapshot.payload).into()
        };
        let core = core_bytes(
            "PROVIDER_ATTESTED",
            subject,
            257,
            &COVERED_EVENT_ID,
            PROVIDER_SNAPSHOT_EVENT_TYPE,
            &payload_hash,
        );
        assert_eq!(
            snapshot.signed.payload_hash, payload_hash,
            "payload hash must match the payload bytes"
        );
        let public_key = id.0.verifying_key().to_bytes();
        let signed = signed_bytes(&core, Some(cover().anchor), &public_key);
        let signature = ed25519_dalek::Signature::from_bytes(&snapshot.signed.signature);
        assert!(VerifyingKey::from_bytes(&public_key)
            .unwrap()
            .verify(&signed, &signature)
            .is_ok());
    }

    #[tokio::test]
    async fn sign_refuses_a_cover_outside_its_own_range() {
        let id = identity();
        let subject = b"s";
        let mut bad = cover();
        bad.anchor_sequence = 0;
        assert!(sign_snapshot(&id, subject, &bad).await.is_err());
        bad.anchor_sequence = 257;
        assert!(sign_snapshot(&id, subject, &bad).await.is_err());
        let mut zero = cover();
        zero.covered_sequence = 0;
        assert!(sign_snapshot(&id, subject, &zero).await.is_err());
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn default_policy_is_the_adr_interval() {
        assert_eq!(
            SnapshotPolicy::default().interval(),
            PROVIDER_SNAPSHOT_INTERVAL
        );
        assert_eq!(PROVIDER_SNAPSHOT_INTERVAL, 256);
    }

    #[test]
    fn custom_interval_is_due_exactly_every_interval_entries() {
        let policy = SnapshotPolicy::new(10).expect("interval 10 is valid");
        assert!(!policy.due(0, 9));
        assert!(policy.due(0, 10));
        assert!(!policy.due(10, 19));
        assert!(policy.due(10, 20));
    }

    #[test]
    fn zero_interval_is_refused() {
        assert!(matches!(
            SnapshotPolicy::new(0),
            Err(SnapshotError::Invalid(_))
        ));
    }

    #[test]
    fn near_maximum_sequence_does_not_wrap_into_a_due_snapshot() {
        let policy = SnapshotPolicy::default();
        assert!(!policy.due(u64::MAX - 5, u64::MAX));
    }

    #[test]
    fn default_policy_agrees_with_snapshot_due() {
        let policy = SnapshotPolicy::default();
        for (last, latest) in [(0, 0), (0, 255), (0, 256), (256, 511), (256, 512), (10, 5)] {
            assert_eq!(policy.due(last, latest), snapshot_due(last, latest));
        }
    }
}
