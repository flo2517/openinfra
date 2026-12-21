//! Provider-signed event log submission (ADR-039 §3, issue #339).
//!
//! Builds the `EventEnvelope` for an entry the Agent has signed with
//! `agent_core::eventlog::sign_entry`, and sends it to the Control Plane's
//! `SubmitProviderEvent`. The Control Plane checks the entry against this
//! Agent's registered key, its workload ownership, and its chain anchor.
//! This module emits nothing by itself: the call sites that decide what to
//! emit (deploy and stop confirmations) are wired in a later change.

use agent_api::openinfra::{controlplane::v1 as controlplanev1, shared::v1 as sharedv1};
use agent_core::eventlog::{ChainAnchor, EntryFields, SignedEntry};
use anyhow::{Context, Result};
use tonic::transport::Channel;

/// Builds the wire envelope for one signed entry. `fields` must be the same
/// fields the entry was signed over, so the Control Plane's recomputed
/// event_id and signature check succeed. The timestamp is informational only.
pub fn envelope_for(
    signed: &SignedEntry,
    fields: &EntryFields<'_>,
    timestamp: prost_types::Timestamp,
) -> sharedv1::EventEnvelope {
    sharedv1::EventEnvelope {
        event_id: hex::encode(signed.event_id),
        event_type: fields.event_type.to_string(),
        timestamp: Some(timestamp),
        source: String::new(),
        payload: fields.payload.to_vec(),
        signature: String::new(),
        subject_type: fields.subject_type.to_string(),
        subject_id: fields.subject_id.to_vec(),
        sequence: fields.sequence,
        prev_event_hash: fields.prev_event_hash.to_vec(),
        chain_anchor: fields.chain_anchor.map(anchor_to_wire),
        payload_hash: signed.payload_hash.to_vec(),
        signer_public_key: signed.signer_public_key.to_vec(),
        signature_bytes: signed.signature.to_vec(),
        composite_signature: Vec::new(),
    }
}

fn anchor_to_wire(anchor: ChainAnchor) -> sharedv1::ChainAnchor {
    sharedv1::ChainAnchor {
        lease_id: anchor.lease_id,
        block_hash: anchor.block_hash.to_vec(),
    }
}

/// Sends one envelope to the Control Plane and returns the stored event_id.
/// The caller passes an mTLS client, the same kind the heartbeat path uses.
pub async fn submit(
    client: &mut controlplanev1::control_plane_service_client::ControlPlaneServiceClient<Channel>,
    provider_id: &str,
    envelope: sharedv1::EventEnvelope,
) -> Result<String> {
    let response = client
        .submit_provider_event(controlplanev1::SubmitProviderEventRequest {
            provider_id: provider_id.to_string(),
            envelope: Some(envelope),
        })
        .await
        .context("SubmitProviderEvent")?;
    Ok(response.into_inner().event_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed() -> SignedEntry {
        SignedEntry {
            event_id: [1u8; 32],
            payload_hash: [2u8; 32],
            signer_public_key: [3u8; 32],
            signature: [4u8; 64],
        }
    }

    #[test]
    fn envelope_carries_every_signed_field_unchanged() {
        let fields = EntryFields {
            subject_type: "WORKLOAD_LIFECYCLE",
            subject_id: b"11111111-1111-1111-1111-111111111111",
            sequence: 2,
            prev_event_hash: [5u8; 32],
            event_type: "RUNNING",
            payload: br#"{"state":"RUNNING"}"#,
            chain_anchor: Some(ChainAnchor {
                lease_id: 7,
                block_hash: [6u8; 32],
            }),
        };
        let envelope = envelope_for(&signed(), &fields, prost_types::Timestamp::default());
        assert_eq!(envelope.event_id, hex::encode([1u8; 32]));
        assert_eq!(envelope.subject_type, "WORKLOAD_LIFECYCLE");
        assert_eq!(envelope.subject_id, fields.subject_id);
        assert_eq!(envelope.sequence, 2);
        assert_eq!(envelope.prev_event_hash, vec![5u8; 32]);
        assert_eq!(envelope.payload, fields.payload);
        assert_eq!(envelope.payload_hash, vec![2u8; 32]);
        assert_eq!(envelope.signer_public_key, vec![3u8; 32]);
        assert_eq!(envelope.signature_bytes, vec![4u8; 64]);
        assert!(envelope.composite_signature.is_empty());
        let anchor = envelope.chain_anchor.expect("anchor present");
        assert_eq!(anchor.lease_id, 7);
        assert_eq!(anchor.block_hash, vec![6u8; 32]);
    }

    #[test]
    fn envelope_for_an_unanchored_entry_omits_the_anchor() {
        let fields = EntryFields {
            subject_type: "WORKLOAD_LIFECYCLE",
            subject_id: b"w",
            sequence: 1,
            prev_event_hash: [0u8; 32],
            event_type: "SCHEDULING",
            payload: b"{}",
            chain_anchor: None,
        };
        let envelope = envelope_for(&signed(), &fields, prost_types::Timestamp::default());
        assert!(envelope.chain_anchor.is_none());
    }
}
