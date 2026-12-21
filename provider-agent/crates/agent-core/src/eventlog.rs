//! ADR-039 §1-§3 provider-signed event log entries (issue #339, K9).
//!
//! A Provider Agent signs each event it emits with its own identity key.
//! The encoding is the byte-for-byte mirror of
//! `control-plane/internal/eventlog/eventlog.go` (`CoreBytes`, `SignedBytes`)
//! and is pinned by the same vector in
//! `control-plane/internal/providerjoin/providerevents_test.go`. Any change
//! here must change both sides.
//!
//! The Agent never submits chain extrinsics for these entries (ADR-044 keeps
//! chain access narrow). This module only builds and signs them.

use crate::errors::IdentityError;
use crate::identity::IdentityManager;
use sha2::{Digest, Sha256};

/// Domain separator for event_id and signed bytes. Must equal
/// `eventlog.domain` in Go, including the trailing NUL.
pub const DOMAIN: &[u8] = b"openinfra-eventlog-v1\x00";

/// ADR-039 §5 chain anchor: a finalized `pallet-lease` fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainAnchor {
    pub lease_id: u64,
    pub block_hash: [u8; 32],
}

/// The fields an Agent chooses. The Agent fills in nothing else.
#[derive(Debug, Clone)]
pub struct EntryFields<'a> {
    pub subject_type: &'a str,
    pub subject_id: &'a [u8],
    /// Monotonic per (subject_type, subject_id), starting at 1.
    pub sequence: u64,
    /// The previous entry's event_id, or all zeros for sequence 1.
    pub prev_event_hash: [u8; 32],
    pub event_type: &'a str,
    pub payload: &'a [u8],
    pub chain_anchor: Option<ChainAnchor>,
}

/// A fully signed entry, ready to be placed in an `EventEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEntry {
    pub event_id: [u8; 32],
    pub payload_hash: [u8; 32],
    pub signer_public_key: [u8; 32],
    pub signature: [u8; 64],
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn append_u32_prefixed(dst: &mut Vec<u8>, value: &[u8]) {
    dst.extend_from_slice(&(value.len() as u32).to_be_bytes());
    dst.extend_from_slice(value);
}

/// ADR-039 §1 `CoreBytes`: the bytes event_id is the hash of.
pub fn core_bytes(
    subject_type: &str,
    subject_id: &[u8],
    sequence: u64,
    prev_event_hash: &[u8; 32],
    event_type: &str,
    payload_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len() + subject_type.len() + 128);
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(subject_type.as_bytes());
    append_u32_prefixed(&mut out, subject_id);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(prev_event_hash);
    append_u32_prefixed(&mut out, event_type.as_bytes());
    out.extend_from_slice(payload_hash);
    out
}

/// ADR-039 §3 `SignedBytes`: core bytes, then the chain anchor (or zeros),
/// then the signer's Ed25519 public key. This is what the signature covers.
pub fn signed_bytes(
    core: &[u8],
    chain_anchor: Option<ChainAnchor>,
    signer_public_key: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(core.len() + 1 + 8 + 32 + 32);
    out.extend_from_slice(core);
    match chain_anchor {
        Some(anchor) => {
            out.push(1);
            out.extend_from_slice(&anchor.lease_id.to_be_bytes());
            out.extend_from_slice(&anchor.block_hash);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 32]);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
    out.extend_from_slice(signer_public_key);
    out
}

/// Builds and signs one entry with the Agent's identity key. The key is
/// the caller's `IdentityManager`, so no second key is introduced (ADR-039
/// §3). The returned event_id and signature are exactly what the Control
/// Plane's `eventlog.VerifyEntry` recomputes and checks.
pub async fn sign_entry(
    identity: &dyn IdentityManager,
    fields: &EntryFields<'_>,
) -> Result<SignedEntry, IdentityError> {
    let signer_public_key = decode_public_key(&identity.get_public_key().await?)?;
    let payload_hash = sha256(fields.payload);
    let core = core_bytes(
        fields.subject_type,
        fields.subject_id,
        fields.sequence,
        &fields.prev_event_hash,
        fields.event_type,
        &payload_hash,
    );
    let event_id = sha256(&core);
    let signed = signed_bytes(&core, fields.chain_anchor, &signer_public_key);
    let signature_bytes = identity.sign(&signed).await?;
    let signature: [u8; 64] = signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::SigningFailure)?;
    Ok(SignedEntry {
        event_id,
        payload_hash,
        signer_public_key,
        signature,
    })
}

fn decode_public_key(hex_key: &str) -> Result<[u8; 32], IdentityError> {
    let bytes = hex::decode(hex_key).map_err(|_| IdentityError::InvalidKey)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidKey)
}

/// The last entry this Agent signed for one subject, so the next entry can
/// carry the right sequence and prev_event_hash (ADR-039 §2). Sequence 1 has
/// no head and uses all-zero prev_event_hash.
#[derive(Debug, Default)]
pub struct EventChain {
    heads: std::collections::HashMap<(String, Vec<u8>), (u64, [u8; 32])>,
}

impl EventChain {
    pub fn new() -> Self {
        Self::default()
    }

    /// The (sequence, prev_event_hash) the next entry for this subject must use.
    pub fn next_position(&self, subject_type: &str, subject_id: &[u8]) -> (u64, [u8; 32]) {
        match self
            .heads
            .get(&(subject_type.to_string(), subject_id.to_vec()))
        {
            Some((sequence, event_id)) => (sequence + 1, *event_id),
            None => (1, [0u8; 32]),
        }
    }

    /// Records a signed entry as the new head. Call this only after the entry
    /// has been durably accepted or definitively refused, so a failed send can
    /// be retried at the same position.
    pub fn advance(
        &mut self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) {
        self.heads.insert(
            (subject_type.to_string(), subject_id.to_vec()),
            (sequence, event_id),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

    // The cross-language vector. Inputs match vectorEntry in
    // providerevents_test.go: seed 0x42*32, subject, sequence, etc.
    const VECTOR_EVENT_ID: &str =
        "ea40a1685c57337eed004edb91aece726f78714c595bd962f7cf68be47bb9be3";
    const VECTOR_SIGNATURE: &str = "23ede6c70d7673ba6f1cb673e1dfbfd0b32514da41d05423f6f0710f5d3995917cbd4686d4c4f5e36f9ff40e4b4e6553fb6592bc543c752ac14dd54d8bbb0e05";
    const VECTOR_PUBLIC_KEY: &str =
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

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

    fn vector_fields() -> (Vec<u8>, [u8; 32], Option<ChainAnchor>, Vec<u8>) {
        let subject_id = b"11111111-1111-1111-1111-111111111111".to_vec();
        let prev = [0xabu8; 32];
        let anchor = Some(ChainAnchor {
            lease_id: 7,
            block_hash: [0x11u8; 32],
        });
        (subject_id, prev, anchor, br#"{"state":"RUNNING"}"#.to_vec())
    }

    #[tokio::test]
    async fn matches_go_vector() {
        let identity = SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]));
        let (subject_id, prev, anchor, payload) = vector_fields();
        let signed = sign_entry(
            &identity,
            &EntryFields {
                subject_type: "WORKLOAD_LIFECYCLE",
                subject_id: &subject_id,
                sequence: 2,
                prev_event_hash: prev,
                event_type: "RUNNING",
                payload: &payload,
                chain_anchor: anchor,
            },
        )
        .await
        .expect("sign_entry");
        assert_eq!(hex::encode(signed.event_id), VECTOR_EVENT_ID);
        assert_eq!(hex::encode(signed.signer_public_key), VECTOR_PUBLIC_KEY);
        assert_eq!(hex::encode(signed.signature), VECTOR_SIGNATURE);
    }

    #[tokio::test]
    async fn signature_covers_anchor_and_signer() {
        let identity = SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]));
        let (subject_id, prev, _, payload) = vector_fields();
        let fields = |chain_anchor| EntryFields {
            subject_type: "WORKLOAD_LIFECYCLE",
            subject_id: &subject_id,
            sequence: 2,
            prev_event_hash: prev,
            event_type: "RUNNING",
            payload: &payload,
            chain_anchor,
        };
        let with_anchor = sign_entry(&identity, &fields(vector_fields().2))
            .await
            .unwrap();
        let without = sign_entry(&identity, &fields(None)).await.unwrap();
        assert_ne!(with_anchor.signature, without.signature);
        // Same core, so the event_id does not depend on the anchor.
        assert_eq!(with_anchor.event_id, without.event_id);
    }

    #[tokio::test]
    async fn signature_verifies_over_signed_bytes() {
        let identity = SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]));
        let (subject_id, prev, anchor, payload) = vector_fields();
        let signed = sign_entry(
            &identity,
            &EntryFields {
                subject_type: "WORKLOAD_LIFECYCLE",
                subject_id: &subject_id,
                sequence: 2,
                prev_event_hash: prev,
                event_type: "RUNNING",
                payload: &payload,
                chain_anchor: anchor,
            },
        )
        .await
        .unwrap();
        let core = core_bytes(
            "WORKLOAD_LIFECYCLE",
            &subject_id,
            2,
            &prev,
            "RUNNING",
            &signed.payload_hash,
        );
        let message = signed_bytes(&core, anchor, &signed.signer_public_key);
        let key = VerifyingKey::from_bytes(&signed.signer_public_key).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&signed.signature);
        assert!(key.verify(&message, &sig).is_ok());
        // A tampered payload must not verify under the same signature.
        let tampered = sha256(b"tampered");
        let other = signed_bytes(
            &core_bytes(
                "WORKLOAD_LIFECYCLE",
                &subject_id,
                2,
                &prev,
                "RUNNING",
                &tampered,
            ),
            anchor,
            &signed.signer_public_key,
        );
        assert!(key.verify(&other, &sig).is_err());
    }

    #[test]
    fn chain_starts_at_one_with_zero_prev_and_links_after_advance() {
        let mut chain = EventChain::new();
        let (sequence, prev) = chain.next_position("WORKLOAD_LIFECYCLE", b"w1");
        assert_eq!(sequence, 1);
        assert_eq!(prev, [0u8; 32]);
        chain.advance("WORKLOAD_LIFECYCLE", b"w1", 1, [7u8; 32]);
        let (sequence, prev) = chain.next_position("WORKLOAD_LIFECYCLE", b"w1");
        assert_eq!(sequence, 2);
        assert_eq!(prev, [7u8; 32]);
        // Another subject is unaffected.
        assert_eq!(chain.next_position("WORKLOAD_LIFECYCLE", b"w2").0, 1);
    }
}
