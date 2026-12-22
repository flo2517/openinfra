//! ADR-039 Amendment 1 (issue #339): the Agent's own signed event log.
//!
//! The Agent attests deploy and stop outcomes on its own per-provider chain,
//! subject `PROVIDER_ATTESTED`, keyed by `"<provider_id>:<workload_id>"`. The
//! Control Plane appends to a different chain, WORKLOAD_LIFECYCLE, so the two
//! writers never share a sequence. Each entry is signed with the Agent's
//! identity key, carries a chain anchor naming a lease that is on chain at a
//! finalized block (ADR-039 §5), and is sent through an `EventSubmitter` to
//! `SubmitProviderEvent`.
//!
//! The chain head for each subject is kept durably (`EventHeadStore`, backed
//! by LocalState in production), so a restart continues the chain. The head
//! advances only after the Control Plane has accepted the entry, so a failed
//! submission is retried at the same position. A head that cannot be read is
//! an error, and nothing is signed.

use agent_chain::ChainVerifier;
use agent_core::eventlog::{sign_entry, ChainAnchor, EntryFields, SignedEntry};
use agent_core::identity::IdentityManager;
use agent_core::local_state::{EventHead, LocalState};
use agent_core::provider_snapshot::{
    sign_snapshot, snapshot_due, SnapshotCover, PROVIDER_SNAPSHOT_EVENT_TYPE,
};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tracing::{error, warn};

use crate::openinfra::shared::v1 as sharedv1;

/// The subject class for Agent attestations (ADR-039 Amendment 1).
pub const PROVIDER_ATTESTED: &str = "PROVIDER_ATTESTED";

/// Sends one envelope to the Control Plane. agent-cli implements this over
/// its mTLS client, the same way the heartbeat path does.
#[async_trait]
pub trait EventSubmitter: Send + Sync {
    async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()>;
}

/// Production retry delays for one attestation: about half a minute in total.
const DEFAULT_RETRY_DELAYS: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];

/// The Agent's durable event state: each subject's accepted head, and the
/// attestation requests that have not yet been accepted by the Control Plane.
pub trait EventHeadStore: Send + Sync {
    /// Persists one attestation request before it is queued. Durable when it
    /// returns; the returned id orders the requests.
    fn push_pending(&self, record: &[u8]) -> Result<u64>;
    /// Removes a request once the Control Plane has accepted its entry.
    fn remove_pending(&self, id: u64) -> Result<()>;
    /// Every pending request, oldest first.
    fn pending(&self) -> Result<Vec<(u64, Vec<u8>)>>;

    /// `None` when no entry has been accepted for the subject yet. An error
    /// (for example a corrupt stored value) must never read as `None`.
    fn head(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<EventHead>>;
    /// Records a new head. Durable when it returns. `snapshot` marks the entry
    /// as the subject's latest SNAPSHOT.
    fn advance(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
        anchor: ChainAnchor,
        snapshot: bool,
    ) -> Result<()>;
}

impl EventHeadStore for LocalState {
    fn push_pending(&self, record: &[u8]) -> Result<u64> {
        Ok(self.push_pending_attestation(record)?)
    }

    fn remove_pending(&self, id: u64) -> Result<()> {
        Ok(self.remove_pending_attestation(id)?)
    }

    fn pending(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        Ok(self.pending_attestations()?)
    }

    fn head(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<EventHead>> {
        Ok(self.event_head_record(subject_type, subject_id)?)
    }

    fn advance(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
        anchor: ChainAnchor,
        snapshot: bool,
    ) -> Result<()> {
        Ok(self.advance_event_head(
            subject_type,
            subject_id,
            sequence,
            event_id,
            anchor,
            snapshot,
        )?)
    }
}

/// Produces the chain anchor for a lease (ADR-039 §5).
#[async_trait]
pub trait LeaseAnchorSource: Send + Sync {
    /// Fails when the lease is not on chain, or the chain cannot be read. The
    /// Agent then does not attest, because an anchor it cannot justify would
    /// be refused by the Control Plane.
    async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor>;
}

/// Anchors on the chain verifier's finalized head.
pub struct ChainLeaseAnchors {
    verifier: Arc<dyn ChainVerifier>,
}

impl ChainLeaseAnchors {
    pub fn new(verifier: Arc<dyn ChainVerifier>) -> Self {
        Self { verifier }
    }
}

#[async_trait]
impl LeaseAnchorSource for ChainLeaseAnchors {
    async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor> {
        // Order matters. A lease present at finalized head F1 is still present
        // at any later finalized head F2 >= F1, so reading the head after the
        // lease gives an anchor at which the lease exists.
        if self.verifier.read_lease(lease_id).await?.is_none() {
            return Err(anyhow!(
                "lease {lease_id} is not on chain at the finalized head"
            ));
        }
        let head = self.verifier.finalized_head().await?;
        Ok(ChainAnchor {
            lease_id,
            block_hash: head.hash,
        })
    }
}

/// One attestation request. `id` is its durable pending record.
struct Job {
    id: u64,
    workload_id: String,
    lease_id: u64,
    event_type: String,
    payload: Vec<u8>,
}

/// Encodes a request for the pending store. The payload is JSON text.
fn encode_job(
    workload_id: &str,
    lease_id: u64,
    event_type: &str,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let payload =
        std::str::from_utf8(payload).map_err(|_| anyhow!("attestation payload is not UTF-8"))?;
    Ok(serde_json::to_vec(&serde_json::json!({
        "workload_id": workload_id,
        "lease_id": lease_id,
        "event_type": event_type,
        "payload": payload,
    }))?)
}

fn decode_job(id: u64, bytes: &[u8]) -> Result<Job> {
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    let text = |key: &str| {
        value[key]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("pending attestation {id} has no {key}"))
    };
    Ok(Job {
        id,
        workload_id: text("workload_id")?,
        lease_id: value["lease_id"]
            .as_u64()
            .ok_or_else(|| anyhow!("pending attestation {id} has no lease_id"))?,
        event_type: text("event_type")?,
        payload: text("payload")?.into_bytes(),
    })
}

/// The signing state, shared by the worker and direct callers.
struct Signer {
    identity: Arc<dyn IdentityManager>,
    provider_id: String,
    submitter: Arc<dyn EventSubmitter>,
    heads: Arc<dyn EventHeadStore>,
    anchors: Arc<dyn LeaseAnchorSource>,
    /// Held across the whole attest call, so two attestations for this Agent
    /// cannot read the same head and sign the same sequence.
    gate: AsyncMutex<()>,
}

impl Signer {
    fn subject_id(&self, workload_id: &str) -> Vec<u8> {
        format!("{}:{}", self.provider_id, workload_id).into_bytes()
    }

    async fn attest(
        &self,
        workload_id: &str,
        lease_id: u64,
        event_type: &str,
        payload: &[u8],
    ) -> Result<SignedEntry> {
        let subject_id = self.subject_id(workload_id);
        let _gate = self.gate.lock().await;

        // A snapshot that is due comes before the next entry. If it cannot be
        // sent, nothing new is signed, so the request is retried whole.
        self.snapshot_if_due(&subject_id).await?;

        let (sequence, prev_event_hash) = match self.heads.head(PROVIDER_ATTESTED, &subject_id)? {
            Some(head) => (
                head.sequence
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("attestation sequence overflow"))?,
                head.event_id,
            ),
            None => (1, [0u8; 32]),
        };
        let anchor = self.anchors.anchor_for_lease(lease_id).await?;
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: &subject_id,
            sequence,
            prev_event_hash,
            event_type,
            payload,
            chain_anchor: Some(anchor),
        };
        let signed = sign_entry(&*self.identity, &fields).await?;
        let envelope = envelope_for(&signed, &fields, now_timestamp());
        self.submitter.submit(envelope).await?;
        // The Control Plane has the entry. If this write fails, the next
        // attempt reuses the sequence and the Control Plane rejects the
        // duplicate, so the error is surfaced rather than hidden.
        self.heads.advance(
            PROVIDER_ATTESTED,
            &subject_id,
            sequence,
            signed.event_id,
            anchor,
            false,
        )?;

        // The entry is accepted, so the attestation succeeds even if the
        // snapshot that may now be due is not sent. The next attestation
        // sends it first.
        if let Err(e) = self.snapshot_if_due(&subject_id).await {
            warn!(error = %e, "provider snapshot not sent; it is retried before the next attestation");
        }
        Ok(signed)
    }

    /// Sends the SNAPSHOT that is due for this subject, if any (ADR-039
    /// Amendment 2). The snapshot covers the latest entry and reuses its
    /// anchor, so it needs nothing the head does not already hold.
    async fn snapshot_if_due(&self, subject_id: &[u8]) -> Result<()> {
        let Some(head) = self.heads.head(PROVIDER_ATTESTED, subject_id)? else {
            return Ok(());
        };
        if !snapshot_due(head.last_snapshot, head.sequence) {
            return Ok(());
        }
        let cover = SnapshotCover {
            covered_sequence: head.sequence,
            covered_event_id: head.event_id,
            anchor_sequence: head.sequence,
            anchor: head.anchor,
        };
        let snapshot = sign_snapshot(&*self.identity, subject_id, &cover).await?;
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id,
            sequence: snapshot.sequence,
            prev_event_hash: snapshot.prev_event_hash,
            event_type: PROVIDER_SNAPSHOT_EVENT_TYPE,
            payload: &snapshot.payload,
            chain_anchor: Some(snapshot.chain_anchor),
        };
        let envelope = envelope_for(&snapshot.signed, &fields, now_timestamp());
        self.submitter.submit(envelope).await?;
        self.heads.advance(
            PROVIDER_ATTESTED,
            subject_id,
            snapshot.sequence,
            snapshot.signed.event_id,
            snapshot.chain_anchor,
            true,
        )?;
        Ok(())
    }
}

/// Signs and sends this Agent's attestations, one chain per workload.
///
/// `record` queues an attestation and returns at once, so a deploy or stop
/// never waits on the chain or the Control Plane. One worker drains the queue
/// in order, so the attestations for a workload keep the order they were
/// produced in.
pub struct ProviderEventEmitter {
    jobs: mpsc::UnboundedSender<Job>,
    signer: Arc<Signer>,
}

impl ProviderEventEmitter {
    /// Must be called inside a Tokio runtime: it starts the worker. Requests
    /// still pending from an earlier run are queued first, oldest first.
    pub fn new(
        identity: Arc<dyn IdentityManager>,
        provider_id: String,
        submitter: Arc<dyn EventSubmitter>,
        heads: Arc<dyn EventHeadStore>,
        anchors: Arc<dyn LeaseAnchorSource>,
    ) -> Self {
        Self::with_retry_delays(
            identity,
            provider_id,
            submitter,
            heads,
            anchors,
            DEFAULT_RETRY_DELAYS.to_vec(),
        )
    }

    /// As `new`, with the delays between in-place retries of one attestation.
    /// After the last delay fails, the request stays pending and is retried at
    /// the next start.
    pub fn with_retry_delays(
        identity: Arc<dyn IdentityManager>,
        provider_id: String,
        submitter: Arc<dyn EventSubmitter>,
        heads: Arc<dyn EventHeadStore>,
        anchors: Arc<dyn LeaseAnchorSource>,
        retry_delays: Vec<Duration>,
    ) -> Self {
        let signer = Arc::new(Signer {
            identity,
            provider_id,
            submitter,
            heads,
            anchors,
            gate: AsyncMutex::new(()),
        });
        let (jobs, mut queue) = mpsc::unbounded_channel::<Job>();
        match signer.heads.pending() {
            Ok(items) => {
                for (id, bytes) in items {
                    match decode_job(id, &bytes) {
                        Ok(job) => {
                            let _ = jobs.send(job);
                        }
                        Err(e) => error!(
                            pending = id,
                            error = %e,
                            "pending attestation could not be decoded; it is kept, not replayed"
                        ),
                    }
                }
            }
            Err(e) => error!(error = %e, "pending attestations could not be read at start"),
        }
        let worker = Arc::clone(&signer);
        tokio::spawn(async move {
            while let Some(job) = queue.recv().await {
                let mut attempt = 0usize;
                loop {
                    match worker
                        .attest(
                            &job.workload_id,
                            job.lease_id,
                            &job.event_type,
                            &job.payload,
                        )
                        .await
                    {
                        Ok(_) => {
                            if let Err(e) = worker.heads.remove_pending(job.id) {
                                error!(
                                    pending = job.id,
                                    error = %e,
                                    "attestation accepted but its pending record could not be removed; it will be sent again at the next start"
                                );
                            }
                            break;
                        }
                        Err(e) => {
                            if let Some(delay) = retry_delays.get(attempt) {
                                attempt += 1;
                                warn!(
                                    workload_id = %job.workload_id,
                                    attempt,
                                    error = %e,
                                    "attestation failed; retrying"
                                );
                                tokio::time::sleep(*delay).await;
                                continue;
                            }
                            error!(
                                workload_id = %job.workload_id,
                                event_type = %job.event_type,
                                attempts = attempt + 1,
                                error = %e,
                                "attestation not accepted; it stays pending and is retried at the next start"
                            );
                            break;
                        }
                    }
                }
            }
        });
        Self { jobs, signer }
    }

    /// The subject_id this Agent uses for one workload.
    pub fn subject_id(&self, workload_id: &str) -> Vec<u8> {
        self.signer.subject_id(workload_id)
    }

    /// Persists an attestation request, then queues it. Returns at once. A
    /// request that cannot be persisted is logged as an error and not recorded;
    /// the workload itself is unaffected.
    pub fn record(&self, workload_id: &str, lease_id: u64, event_type: &str, payload: Vec<u8>) {
        let encoded = match encode_job(workload_id, lease_id, event_type, &payload) {
            Ok(encoded) => encoded,
            Err(e) => {
                error!(workload_id, error = %e, "attestation not recorded");
                return;
            }
        };
        let id = match self.signer.heads.push_pending(&encoded) {
            Ok(id) => id,
            Err(e) => {
                error!(workload_id, error = %e, "attestation could not be persisted; not recorded");
                return;
            }
        };
        let job = Job {
            id,
            workload_id: workload_id.to_string(),
            lease_id,
            event_type: event_type.to_string(),
            payload,
        };
        if self.jobs.send(job).is_err() {
            error!(
                workload_id,
                "attestation worker has stopped; it stays pending until the next start"
            );
        }
    }

    /// Signs and submits one attestation now, outside the queue. Used by
    /// tests and tools; the Agent's own deploy and stop paths use `record`.
    pub async fn attest(
        &self,
        workload_id: &str,
        lease_id: u64,
        event_type: &str,
        payload: &[u8],
    ) -> Result<SignedEntry> {
        self.signer
            .attest(workload_id, lease_id, event_type, payload)
            .await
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
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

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
        attempts: Mutex<usize>,
    }

    #[async_trait]
    impl EventSubmitter for RecordingSubmitter {
        async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()> {
            *self.attempts.lock().unwrap() += 1;
            if *self.fail.lock().unwrap() {
                anyhow::bail!("control plane unreachable");
            }
            self.sent.lock().unwrap().push(envelope);
            Ok(())
        }
    }

    /// Fails the first SNAPSHOT it is given, and records everything else.
    #[derive(Default)]
    struct SnapshotFailingOnce {
        inner: RecordingSubmitter,
        failed: Mutex<bool>,
    }

    #[async_trait]
    impl EventSubmitter for SnapshotFailingOnce {
        async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()> {
            let fail_now = {
                let mut failed = self.failed.lock().unwrap();
                let fail_now = envelope.event_type == "SNAPSHOT" && !*failed;
                if fail_now {
                    *failed = true;
                }
                fail_now
            };
            if fail_now {
                anyhow::bail!("control plane unreachable");
            }
            self.inner.submit(envelope).await
        }
    }

    type HeadMap = HashMap<(String, Vec<u8>), EventHead>;

    /// Keeps heads in memory. Can be told to fail reads.
    #[derive(Default)]
    struct MemoryHeads {
        heads: Mutex<HeadMap>,
        unreadable: Mutex<bool>,
        pending: Mutex<Vec<(u64, Vec<u8>)>>,
    }

    impl EventHeadStore for MemoryHeads {
        fn head(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<EventHead>> {
            if *self.unreadable.lock().unwrap() {
                anyhow::bail!("stored head is corrupt");
            }
            Ok(self
                .heads
                .lock()
                .unwrap()
                .get(&(subject_type.to_string(), subject_id.to_vec()))
                .cloned())
        }
        fn advance(
            &self,
            subject_type: &str,
            subject_id: &[u8],
            sequence: u64,
            event_id: [u8; 32],
            anchor: ChainAnchor,
            snapshot: bool,
        ) -> Result<()> {
            let mut heads = self.heads.lock().unwrap();
            let key = (subject_type.to_string(), subject_id.to_vec());
            let last_snapshot = if snapshot {
                sequence
            } else {
                heads.get(&key).map_or(0, |head| head.last_snapshot)
            };
            heads.insert(
                key,
                EventHead {
                    sequence,
                    event_id,
                    anchor,
                    last_snapshot,
                },
            );
            Ok(())
        }
        fn push_pending(&self, record: &[u8]) -> Result<u64> {
            let mut pending = self.pending.lock().unwrap();
            let id = pending.last().map_or(1, |(id, _)| id + 1);
            pending.push((id, record.to_vec()));
            Ok(id)
        }
        fn remove_pending(&self, id: u64) -> Result<()> {
            self.pending
                .lock()
                .unwrap()
                .retain(|(pending, _)| *pending != id);
            Ok(())
        }
        fn pending(&self) -> Result<Vec<(u64, Vec<u8>)>> {
            Ok(self.pending.lock().unwrap().clone())
        }
    }

    /// Anchors every lease at one fixed block, or refuses when told to.
    struct FixedAnchors {
        refuse: bool,
    }

    #[async_trait]
    impl LeaseAnchorSource for FixedAnchors {
        async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor> {
            if self.refuse {
                anyhow::bail!("lease not on chain");
            }
            Ok(ChainAnchor {
                lease_id,
                block_hash: [7u8; 32],
            })
        }
    }

    fn emitter_with(
        submitter: Arc<RecordingSubmitter>,
        heads: Arc<dyn EventHeadStore>,
        anchors: Arc<dyn LeaseAnchorSource>,
    ) -> ProviderEventEmitter {
        ProviderEventEmitter::new(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
            "provider-a".to_string(),
            submitter,
            heads,
            anchors,
        )
    }

    fn emitter(submitter: Arc<RecordingSubmitter>) -> ProviderEventEmitter {
        emitter_with(
            submitter,
            Arc::new(MemoryHeads::default()),
            Arc::new(FixedAnchors { refuse: false }),
        )
    }

    #[tokio::test]
    async fn attestation_is_signed_over_its_own_subject_and_chains() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        let first = emitter
            .attest("w1", 9, "RUNNING", br#"{"state":"RUNNING"}"#)
            .await
            .unwrap();
        let second = emitter
            .attest("w1", 9, "STOPPED", br#"{"state":"STOPPED"}"#)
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
    async fn no_snapshot_before_256_entries_and_one_after() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        for _ in 0..255 {
            emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        }
        assert_eq!(submitter.sent.lock().unwrap().len(), 255);
        assert!(submitter
            .sent
            .lock()
            .unwrap()
            .iter()
            .all(|e| e.event_type != "SNAPSHOT"));

        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 257, "the 256th entry is followed by a snapshot");
        let snapshot = &sent[256];
        assert_eq!(snapshot.event_type, "SNAPSHOT");
        assert_eq!(snapshot.sequence, 257);
        assert_eq!(hex::encode(&snapshot.prev_event_hash), sent[255].event_id);
        let payload = agent_core::provider_snapshot::decode_payload(&snapshot.payload).unwrap();
        assert_eq!(payload.covered_sequence, 256);
        assert_eq!(payload.anchor_sequence, 256);
        assert_eq!(payload.covered_event_id, sent[255].event_id);
        assert_eq!(snapshot.chain_anchor, sent[255].chain_anchor);
    }

    /// Gives a different anchor on every read, so any anchor taken from a
    /// fresh read instead of the stored entry would show up as a mismatch.
    #[derive(Default)]
    struct ShiftingAnchors {
        reads: Mutex<u8>,
    }

    #[async_trait]
    impl LeaseAnchorSource for ShiftingAnchors {
        async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor> {
            let mut reads = self.reads.lock().unwrap();
            *reads = reads.wrapping_add(1);
            Ok(ChainAnchor {
                lease_id,
                block_hash: [*reads; 32],
            })
        }
    }

    #[tokio::test]
    async fn the_snapshot_cover_comes_only_from_the_stored_chain() {
        // PS1: the covered entry, its anchor and the snapshot's anchor are read
        // from the Agent's own stored head. A fresh read of the lease would now
        // return a different anchor, and the snapshot must not carry it.
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = ProviderEventEmitter::new(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
            "provider-a".to_string(),
            submitter.clone(),
            Arc::new(MemoryHeads::default()),
            Arc::new(ShiftingAnchors::default()),
        );
        for _ in 0..256 {
            emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        }
        let sent = submitter.sent.lock().unwrap();
        let covered = &sent[255];
        let snapshot = &sent[256];
        assert_eq!(snapshot.event_type, "SNAPSHOT");
        assert_eq!(snapshot.chain_anchor, covered.chain_anchor);
        let payload = agent_core::provider_snapshot::decode_payload(&snapshot.payload).unwrap();
        assert_eq!(payload.covered_event_id, covered.event_id);
        assert_eq!(payload.anchor_sequence, payload.covered_sequence);
        assert_eq!(
            snapshot.prev_event_hash,
            hex::decode(&covered.event_id).unwrap()
        );
    }

    #[tokio::test]
    async fn a_snapshot_that_cannot_be_sent_goes_before_the_next_entry() {
        let submitter = Arc::new(SnapshotFailingOnce::default());
        let emitter = ProviderEventEmitter::new(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
            "provider-a".to_string(),
            submitter.clone(),
            Arc::new(MemoryHeads::default()),
            Arc::new(FixedAnchors { refuse: false }),
        );
        for _ in 0..256 {
            emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        }
        // The 256th entry was accepted, so its attestation succeeded. The
        // snapshot was not sent, and the next attestation sends it first.
        assert_eq!(submitter.inner.sent.lock().unwrap().len(), 256);
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();

        let sent = submitter.inner.sent.lock().unwrap();
        assert_eq!(sent.len(), 258);
        assert_eq!(sent[256].event_type, "SNAPSHOT");
        assert_eq!(sent[256].sequence, 257);
        assert_eq!(
            sent[257].sequence, 258,
            "the new entry follows the snapshot"
        );
        assert_eq!(sent[257].event_type, "RUNNING");
    }

    #[tokio::test]
    async fn the_signature_verifies_over_the_submitted_fields() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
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
        let anchor = envelope.chain_anchor.clone().map(|a| ChainAnchor {
            lease_id: a.lease_id,
            block_hash: a.block_hash.try_into().unwrap(),
        });
        let message = agent_core::eventlog::signed_bytes(&core, anchor, &signer);
        let key = VerifyingKey::from_bytes(&signer).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&envelope.signature_bytes).unwrap();
        assert!(key.verify(&message, &sig).is_ok());
    }

    #[tokio::test]
    async fn a_failed_submission_keeps_the_chain_where_it_was() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        *submitter.fail.lock().unwrap() = true;
        assert!(emitter.attest("w1", 9, "RUNNING", b"{}").await.is_err());

        *submitter.fail.lock().unwrap() = false;
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        // The failed attempt did not consume sequence 1.
        assert_eq!(submitter.sent.lock().unwrap()[0].sequence, 1);
    }

    #[tokio::test]
    async fn each_workload_has_its_own_chain() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        emitter.attest("w2", 9, "RUNNING", b"{}").await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent[1].sequence, 1);
        assert_eq!(sent[1].prev_event_hash, vec![0u8; 32]);
    }

    #[tokio::test]
    async fn the_anchor_names_the_lease_and_its_finalized_block() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = emitter(submitter.clone());
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        let anchor = sent[0].chain_anchor.clone().expect("anchor present");
        assert_eq!(anchor.lease_id, 9);
        assert_eq!(anchor.block_hash, vec![7u8; 32]);
    }

    #[tokio::test]
    async fn a_refused_anchor_means_nothing_is_signed_or_sent() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let emitter = emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: true }),
        );
        assert!(emitter.attest("w1", 9, "RUNNING", b"{}").await.is_err());
        assert!(submitter.sent.lock().unwrap().is_empty());
        assert!(heads.heads.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_head_refuses_to_sign() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        *heads.unreadable.lock().unwrap() = true;
        let emitter = emitter_with(
            submitter.clone(),
            heads,
            Arc::new(FixedAnchors { refuse: false }),
        );
        assert!(emitter.attest("w1", 9, "RUNNING", b"{}").await.is_err());
        assert!(submitter.sent.lock().unwrap().is_empty());
    }

    /// The worker releases its handle once the emitter is dropped, which
    /// happens asynchronously, so a reopen retries briefly on the lock.
    async fn reopen(path: &std::path::Path) -> LocalState {
        for _ in 0..200 {
            if let Ok(state) = LocalState::open(path) {
                return state;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        LocalState::open(path).expect("reopen state")
    }

    /// Waits until the worker has made `attempts` submissions, then a moment
    /// longer so any extra attempt would show.
    async fn wait_for_attempts(submitter: &RecordingSubmitter, attempts: usize) {
        for _ in 0..200 {
            if *submitter.attempts.lock().unwrap() >= attempts {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    #[tokio::test]
    async fn a_request_persisted_before_a_crash_is_sent_at_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        // The crash: the request was persisted, then the process died before
        // the worker sent it.
        {
            let state = LocalState::open(dir.path()).unwrap();
            let encoded = encode_job("w1", 9, "RUNNING", br#"{"state":"RUNNING"}"#).unwrap();
            state.push_pending_attestation(&encoded).unwrap();
        }
        let submitter = Arc::new(RecordingSubmitter::default());
        let state = Arc::new(reopen(dir.path()).await);
        let _emitter = emitter_with(
            submitter.clone(),
            state.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        wait_for_attempts(&submitter, 1).await;

        let sent = submitter.sent.lock().unwrap();
        assert_eq!(
            sent.len(),
            1,
            "the pending request is sent after the restart"
        );
        assert_eq!(sent[0].event_type, "RUNNING");
        assert_eq!(sent[0].subject_id, b"provider-a:w1".to_vec());
        assert!(state.pending_attestations().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_attestation_that_keeps_failing_stays_pending_until_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        let failing = Arc::new(RecordingSubmitter::default());
        *failing.fail.lock().unwrap() = true;
        {
            let state = Arc::new(LocalState::open(dir.path()).unwrap());
            let emitter = ProviderEventEmitter::with_retry_delays(
                Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
                "provider-a".to_string(),
                failing.clone(),
                state.clone(),
                Arc::new(FixedAnchors { refuse: false }),
                vec![Duration::ZERO, Duration::ZERO],
            );
            emitter.record("w1", 9, "STOPPED", br#"{"state":"STOPPED"}"#.to_vec());
            wait_for_attempts(&failing, 3).await;
            assert_eq!(
                *failing.attempts.lock().unwrap(),
                3,
                "one try and two retries"
            );
            assert_eq!(
                state.pending_attestations().unwrap().len(),
                1,
                "kept, not dropped"
            );
        }

        let working = Arc::new(RecordingSubmitter::default());
        let state = Arc::new(reopen(dir.path()).await);
        let _emitter = emitter_with(
            working.clone(),
            state.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        wait_for_attempts(&working, 1).await;
        let sent = working.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].event_type, "STOPPED");
        assert!(state.pending_attestations().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_restarted_agent_continues_the_chain_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let submitter = Arc::new(RecordingSubmitter::default());
        let first_event = {
            let state = Arc::new(reopen(dir.path()).await);
            let emitter = emitter_with(
                submitter.clone(),
                state,
                Arc::new(FixedAnchors { refuse: false }),
            );
            emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
            emitter
                .attest("w1", 9, "STOPPED", b"{}")
                .await
                .unwrap()
                .event_id
        };

        let state = Arc::new(reopen(dir.path()).await);
        let emitter = emitter_with(
            submitter.clone(),
            state,
            Arc::new(FixedAnchors { refuse: false }),
        );
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();

        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent[2].sequence, 3);
        assert_eq!(sent[2].prev_event_hash, first_event.to_vec());
    }

    /// A chain that answers the two reads the anchor source makes, and
    /// records their order.
    struct FakeChain {
        lease: Option<agent_chain::codec::Lease>,
        rpc_fails: bool,
        calls: Mutex<Vec<&'static str>>,
    }

    #[async_trait]
    impl agent_chain::ChainVerifier for FakeChain {
        fn source_name(&self) -> &'static str {
            "fake"
        }
        async fn finalized_head(
            &self,
        ) -> std::result::Result<agent_chain::FinalizedHead, agent_chain::ChainError> {
            self.calls.lock().unwrap().push("head");
            Ok(agent_chain::FinalizedHead {
                hash: [9u8; 32],
                number: 42,
            })
        }
        async fn runtime_version(
            &self,
        ) -> std::result::Result<agent_chain::RuntimeVersionInfo, agent_chain::ChainError> {
            unimplemented!("not read by the anchor source")
        }
        async fn lag_status(
            &self,
        ) -> std::result::Result<agent_chain::LagStatus, agent_chain::ChainError> {
            unimplemented!("not read by the anchor source")
        }
        async fn read_storage_finalized(
            &self,
            _key: &[u8],
        ) -> std::result::Result<Option<Vec<u8>>, agent_chain::ChainError> {
            unimplemented!("not read by the anchor source")
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> std::result::Result<Vec<Vec<u8>>, agent_chain::ChainError> {
            unimplemented!("not read by the anchor source")
        }
        async fn read_lease(
            &self,
            _lease_id: u64,
        ) -> std::result::Result<Option<agent_chain::codec::Lease>, agent_chain::ChainError>
        {
            self.calls.lock().unwrap().push("lease");
            if self.rpc_fails {
                return Err(agent_chain::ChainError::ChainSpec("rpc unreachable".into()));
            }
            Ok(self.lease.clone())
        }
        fn genesis_hash(&self) -> Option<[u8; 32]> {
            None
        }
        async fn signing_genesis_hash(
            &self,
        ) -> std::result::Result<[u8; 32], agent_chain::ChainError> {
            unimplemented!("not used by the anchor source")
        }
        async fn account_nonce(
            &self,
            _account: &[u8; 32],
        ) -> std::result::Result<u64, agent_chain::ChainError> {
            unimplemented!("not used by the anchor source")
        }
        async fn submit_extrinsic(
            &self,
            _extrinsic: &[u8],
        ) -> std::result::Result<(), agent_chain::ChainError> {
            unimplemented!("not used by the anchor source")
        }
        fn expected_runtime_version(&self) -> agent_chain::verifier::ExpectedRuntimeVersion {
            unimplemented!("not used by the anchor source")
        }
        fn max_finality_lag(&self) -> u64 {
            unimplemented!("not used by the anchor source")
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            unimplemented!("not used by the anchor source")
        }
    }

    fn a_lease() -> agent_chain::codec::Lease {
        agent_chain::codec::Lease {
            provider: [0u8; 32],
            consumer: [0u8; 32],
            resource_hash: [0u8; 32],
            start: 1,
            end: 100,
            state: agent_chain::codec::LeaseState::Active,
        }
    }

    #[tokio::test]
    async fn a_lease_on_chain_is_anchored_at_the_finalized_head_read_after_it() {
        let chain = Arc::new(FakeChain {
            lease: Some(a_lease()),
            rpc_fails: false,
            calls: Mutex::new(Vec::new()),
        });
        let anchors = ChainLeaseAnchors::new(chain.clone());
        let anchor = anchors.anchor_for_lease(7).await.unwrap();
        assert_eq!(anchor.lease_id, 7);
        assert_eq!(anchor.block_hash, [9u8; 32]);
        assert_eq!(*chain.calls.lock().unwrap(), vec!["lease", "head"]);
    }

    #[tokio::test]
    async fn a_lease_not_on_chain_yet_is_refused_without_an_anchor() {
        let chain = Arc::new(FakeChain {
            lease: None,
            rpc_fails: false,
            calls: Mutex::new(Vec::new()),
        });
        let anchors = ChainLeaseAnchors::new(chain.clone());
        assert!(anchors.anchor_for_lease(7).await.is_err());
        assert_eq!(*chain.calls.lock().unwrap(), vec!["lease"]);
    }

    #[tokio::test]
    async fn a_failed_chain_read_is_refused_without_an_anchor() {
        let chain = Arc::new(FakeChain {
            lease: Some(a_lease()),
            rpc_fails: true,
            calls: Mutex::new(Vec::new()),
        });
        let anchors = ChainLeaseAnchors::new(chain.clone());
        assert!(anchors.anchor_for_lease(7).await.is_err());
        assert_eq!(*chain.calls.lock().unwrap(), vec!["lease"]);
    }
}
