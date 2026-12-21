//! ADR-039 §3 / ADR-076 (issue #339): the Agent's own signed event log.
//!
//! The Agent attests deploy and stop outcomes on its own per-provider chain,
//! subject `PROVIDER_ATTESTED`, keyed by `"<provider_id>:<workload_id>"`. The
//! Control Plane appends to a different chain, WORKLOAD_LIFECYCLE, so the two
//! writers never share a sequence. Each entry is signed with the Agent's
//! identity key and sent through a `EventSubmitter` to `SubmitProviderEvent`.
//! A failed submission leaves the chain where it was, so the same position is
//! retried later.

use agent_core::eventlog::{sign_entry, ChainAnchor, EntryFields, EventChain, SignedEntry};
use agent_core::identity::IdentityManager;
use anyhow::Result;
use async_trait::async_trait;
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;

use crate::openinfra::shared::v1 as sharedv1;

/// The subject class for Agent attestations (ADR-076).
pub const PROVIDER_ATTESTED: &str = "PROVIDER_ATTESTED";

/// Sends one envelope to the Control Plane. agent-cli implements this over
/// its mTLS client, the same way the heartbeat path does.
#[async_trait]
pub trait EventSubmitter: Send + Sync {
    async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()>;
}

/// Signs and sends this Agent's attestations, one chain per workload.
pub struct ProviderEventEmitter {
    identity: Arc<dyn IdentityManager>,
    provider_id: String,
    submitter: Arc<dyn EventSubmitter>,
    /// Held across the whole attest call, so two attestations for this Agent
    /// cannot read the same head and sign the same sequence.
    chain: AsyncMutex<EventChain>,
}

impl ProviderEventEmitter {
    pub fn new(
        identity: Arc<dyn IdentityManager>,
        provider_id: String,
        submitter: Arc<dyn EventSubmitter>,
    ) -> Self {
        Self {
            identity,
            provider_id,
            submitter,
            chain: AsyncMutex::new(EventChain::new()),
        }
    }

    /// The subject_id this Agent uses for one workload.
    pub fn subject_id(&self, workload_id: &str) -> Vec<u8> {
        format!("{}:{}", self.provider_id, workload_id).into_bytes()
    }

    /// Signs one attestation for `workload_id` and submits it. The chain
    /// advances only after the Control Plane has accepted the entry, so a
    /// failed submission is retried at the same sequence. Returns the signed
    /// event_id.
    pub async fn attest(
        &self,
        workload_id: &str,
        event_type: &str,
        payload: &[u8],
        chain_anchor: Option<ChainAnchor>,
    ) -> Result<SignedEntry> {
        let subject_id = self.subject_id(workload_id);
        let mut chain = self.chain.lock().await;
        let (sequence, prev_event_hash) = chain.next_position(PROVIDER_ATTESTED, &subject_id);
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: &subject_id,
            sequence,
            prev_event_hash,
            event_type,
            payload,
            chain_anchor,
        };
        let signed = sign_entry(&*self.identity, &fields).await?;
        let envelope = envelope_for(&signed, &fields, now_timestamp());
        self.submitter.submit(envelope).await?;
        chain.advance(PROVIDER_ATTESTED, &subject_id, sequence, signed.event_id);
        Ok(signed)
    }
}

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
        chain_anchor: fields.chain_anchor.map(|anchor| sharedv1::ChainAnchor {
            lease_id: anchor.lease_id,
            block_hash: anchor.block_hash.to_vec(),
        }),
        payload_hash: signed.payload_hash.to_vec(),
        signer_public_key: signed.signer_public_key.to_vec(),
        signature_bytes: signed.signature.to_vec(),
        composite_signature: Vec::new(),
    }
}

fn now_timestamp() -> prost_types::Timestamp {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    prost_types::Timestamp {
        seconds: now.as_secs() as i64,
        nanos: now.subsec_nanos() as i32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::errors::IdentityError;
    use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
    use std::sync::Mutex;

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

    /// Records every submitted envelope, and can be told to fail.
    #[derive(Default)]
    struct RecordingSubmitter {
        sent: Mutex<Vec<sharedv1::EventEnvelope>>,
        fail: Mutex<bool>,
    }

    #[async_trait]
    impl EventSubmitter for RecordingSubmitter {
        async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()> {
            if *self.fail.lock().unwrap() {
                anyhow::bail!("control plane unreachable");
            }
            self.sent.lock().unwrap().push(envelope);
            Ok(())
        }
    }

    fn emitter(submitter: Arc<RecordingSubmitter>) -> ProviderEventEmitter {
        ProviderEventEmitter::new(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
            "provider-a".to_string(),
            submitter,
        )
    }

    #[tokio::test]
    async fn attestation_is_signed_over_its_own_subject_and_chains() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        let first = emitter
            .attest("w1", "RUNNING", br#"{"state":"RUNNING"}"#, None)
            .await
            .unwrap();
        let second = emitter
            .attest("w1", "STOPPED", br#"{"state":"STOPPED"}"#, None)
            .await
            .unwrap();

        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].subject_type, PROVIDER_ATTESTED);
        assert_eq!(sent[0].subject_id, b"provider-a:w1".to_vec());
        assert_eq!(sent[0].sequence, 1);
        assert_eq!(sent[0].prev_event_hash, vec![0u8; 32]);
        assert_eq!(sent[1].sequence, 2);
        assert_eq!(sent[1].prev_event_hash, first.event_id.to_vec());
        assert_eq!(sent[1].event_id, hex::encode(second.event_id));
    }

    #[tokio::test]
    async fn the_signature_verifies_over_the_submitted_fields() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        emitter.attest("w1", "RUNNING", b"{}", None).await.unwrap();
        let envelope = submitter.sent.lock().unwrap()[0].clone();

        let core = agent_core::eventlog::core_bytes(
            &envelope.subject_type,
            &envelope.subject_id,
            envelope.sequence,
            &envelope.prev_event_hash.clone().try_into().unwrap(),
            &envelope.event_type,
            &envelope.payload_hash.clone().try_into().unwrap(),
        );
        let signer: [u8; 32] = envelope.signer_public_key.clone().try_into().unwrap();
        let message = agent_core::eventlog::signed_bytes(&core, None, &signer);
        let key = VerifyingKey::from_bytes(&signer).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&envelope.signature_bytes).unwrap();
        assert!(key.verify(&message, &sig).is_ok());
    }

    #[tokio::test]
    async fn a_failed_submission_keeps_the_chain_where_it_was() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        *submitter.fail.lock().unwrap() = true;
        assert!(emitter.attest("w1", "RUNNING", b"{}", None).await.is_err());

        *submitter.fail.lock().unwrap() = false;
        emitter.attest("w1", "RUNNING", b"{}", None).await.unwrap();
        // The failed attempt did not consume sequence 1.
        assert_eq!(submitter.sent.lock().unwrap()[0].sequence, 1);
    }

    #[tokio::test]
    async fn each_workload_has_its_own_chain() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        emitter.attest("w1", "RUNNING", b"{}", None).await.unwrap();
        emitter.attest("w2", "RUNNING", b"{}", None).await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent[1].sequence, 1);
        assert_eq!(sent[1].prev_event_hash, vec![0u8; 32]);
    }
}
