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
use agent_core::eventlog::{sign_entry, verify_entry, ChainAnchor, EntryFields, SignedEntry};
use agent_core::identity::IdentityManager;
use agent_core::local_state::LocalState;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use prost::Message as _;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, warn};

use crate::openinfra::shared::v1 as sharedv1;

/// The subject class for Agent attestations (ADR-039 Amendment 1).
pub const PROVIDER_ATTESTED: &str = "PROVIDER_ATTESTED";

/// A refusal that may clear: a lease not finalized yet, a Control Plane still
/// catching up, a key being reloaded. The subject is parked and retried slowly,
/// and the other workloads of the Agent are not held back (EA7).
#[derive(Debug)]
pub struct HealableRefusal(pub String);

impl std::fmt::Display for HealableRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused for now: {}", self.0)
    }
}

impl std::error::Error for HealableRefusal {}

/// A refusal that retrying cannot change: the Control Plane has the sequence
/// taken by another entry, or the entry or its lease is not acceptable. The
/// Agent stops that subject, persists the stop, and signs nothing more for it
/// (EA7). Anything else is treated as a failure that may clear, and retried.
#[derive(Debug)]
pub struct PermanentRefusal(pub String);

impl std::fmt::Display for PermanentRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused for good: {}", self.0)
    }
}

impl std::error::Error for PermanentRefusal {}

/// Sends one envelope to the Control Plane. agent-cli implements this over
/// its mTLS client, the same way the heartbeat path does.
#[async_trait]
pub trait EventSubmitter: Send + Sync {
    async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()>;

    /// ADR-064 Amendment 2: the Portal that takes this subject's entries, so
    /// that only its own entries wait for its slow answers. `None`: there is
    /// one Control Plane, or the subject belongs to no Portal.
    fn lane(&self, _subject_id: &[u8]) -> Option<[u8; 32]> {
        None
    }
}

/// Production retry schedule for one entry. It ramps up to a 30 second cap,
/// and the last delay repeats: after an outage of any length, the same bytes
/// are retried until they are accepted. Only a refusal stops a subject.
const DEFAULT_RETRY_DELAYS: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];

/// Delays between slow retries of a parked subject. The last delay repeats.
const DEFAULT_PARK_DELAYS: &[Duration] = &[
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
];

fn park_delay(delays: &[Duration], attempt: usize) -> Duration {
    delays
        .get(attempt)
        .or(delays.last())
        .copied()
        .unwrap_or(Duration::from_secs(300))
}

/// One subject parked for a healable refusal: its requests, in order.
struct Parked {
    due: tokio::time::Instant,
    attempt: u32,
    jobs: VecDeque<Job>,
}

/// What one run of a job came to.
enum Step {
    Done(std::result::Result<SignedEntry, anyhow::Error>),
    Park(anyhow::Error),
}

/// Most requests that may be pending at once in one Agent.
pub const DEFAULT_QUEUE_LIMIT: usize = 10_000;

/// EA9: at most this many waiting requests for one parked subject.
pub const PER_SUBJECT_CAP: usize = 64;

/// The Control Plane's stored head of one subject, read at start
/// (`GetProviderSubjectHead`). `Ok(None)` means it holds no entry for the
/// subject; an error means it could not answer.
#[async_trait]
pub trait ProviderHeadSource: Send + Sync {
    async fn stored_head(&self, subject_id: &[u8]) -> Result<Option<sharedv1::EventEnvelope>>;
}

/// The Agent's durable event state: each subject's accepted head, and the
/// attestation requests that have not yet been accepted by the Control Plane.
pub trait EventHeadStore: Send + Sync {
    /// Persists one attestation request before it is queued. Durable when it
    /// returns; the returned id orders the requests.
    fn push_pending(&self, record: &[u8]) -> Result<u64>;
    /// Persists the request for a workload stopped at its term's end and clears
    /// its mark, in one step (ADR-039 Amendment 7). `None`: there is no mark.
    fn push_term_end(&self, _workload_id: &str, _record: &[u8]) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Removes a request once the Control Plane has accepted its entry.
    fn remove_pending(&self, id: u64) -> Result<()>;
    /// Every pending request, oldest first.
    fn pending(&self) -> Result<Vec<(u64, Vec<u8>)>>;

    /// `None` when no entry has been accepted for the subject yet. An error
    /// (for example a corrupt stored value) must never read as `None`.
    fn head(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<(u64, [u8; 32])>>;
    /// Records a new head. Durable when it returns.
    fn advance(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> Result<()>;
    /// Sets the head to an entry the Control Plane holds, whose signature the
    /// caller has verified. Only for a missing or behind local head.
    fn adopt(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> Result<()>;
    /// Stores the signed entry that is not yet acknowledged, before it is sent.
    fn put_outbox(&self, subject_type: &str, subject_id: &[u8], record: &[u8]) -> Result<()>;
    /// The unacknowledged signed entry of a subject, if any.
    fn outbox(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<Vec<u8>>>;
    /// Clears the unacknowledged entry of a subject.
    fn clear_outbox(&self, subject_type: &str, subject_id: &[u8]) -> Result<()>;
    /// Records that a subject is stopped for good, with the reason. Durable.
    fn mark_refused(&self, subject_type: &str, subject_id: &[u8], reason: &str) -> Result<()>;
    /// The recorded stop of a subject, if any.
    fn refused(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<String>>;
}

impl EventHeadStore for LocalState {
    fn push_pending(&self, record: &[u8]) -> Result<u64> {
        Ok(self.push_pending_attestation(record)?)
    }

    fn push_term_end(&self, workload_id: &str, record: &[u8]) -> Result<Option<u64>> {
        Ok(self.queue_term_end(workload_id, record)?)
    }

    fn remove_pending(&self, id: u64) -> Result<()> {
        Ok(self.remove_pending_attestation(id)?)
    }

    fn pending(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        Ok(self.pending_attestations()?)
    }

    fn head(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<(u64, [u8; 32])>> {
        Ok(self.event_head(subject_type, subject_id)?)
    }

    fn advance(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> Result<()> {
        Ok(self.advance_event_head(subject_type, subject_id, sequence, event_id)?)
    }

    fn adopt(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> Result<()> {
        Ok(self.adopt_event_head(subject_type, subject_id, sequence, event_id)?)
    }

    fn put_outbox(&self, subject_type: &str, subject_id: &[u8], record: &[u8]) -> Result<()> {
        Ok(self.put_event_outbox(subject_type, subject_id, record)?)
    }

    fn outbox(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.event_outbox(subject_type, subject_id)?)
    }

    fn clear_outbox(&self, subject_type: &str, subject_id: &[u8]) -> Result<()> {
        Ok(self.clear_event_outbox(subject_type, subject_id)?)
    }

    fn mark_refused(&self, subject_type: &str, subject_id: &[u8], reason: &str) -> Result<()> {
        Ok(self.mark_event_refused(subject_type, subject_id, reason)?)
    }

    fn refused(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<String>> {
        Ok(self.event_refused(subject_type, subject_id)?)
    }
}

/// Produces the chain anchor for a lease (ADR-039 §5).
#[async_trait]
pub trait LeaseAnchorSource: Send + Sync {
    /// Fails when the lease is not on chain, or the chain cannot be read. The
    /// Agent then does not attest, because an anchor it cannot justify would
    /// be refused by the Control Plane.
    async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor>;

    /// The same for an entry that says the lease's term is over: the anchor's
    /// block is at or past the lease's end (ADR-039 Amendment 7, point 2).
    async fn anchor_past_term(&self, lease_id: u64) -> Result<ChainAnchor> {
        self.anchor_for_lease(lease_id).await
    }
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
            return Err(HealableRefusal(format!(
                "lease {lease_id} is not on chain at the finalized head"
            ))
            .into());
        }
        let head = self.verifier.finalized_head().await?;
        Ok(ChainAnchor {
            lease_id,
            block_hash: head.hash,
        })
    }

    async fn anchor_past_term(&self, lease_id: u64) -> Result<ChainAnchor> {
        let Some(lease) = self.verifier.read_lease(lease_id).await? else {
            return Err(HealableRefusal(format!(
                "lease {lease_id} is not on chain at the finalized head"
            ))
            .into());
        };
        // This is another read than the one that found the term over. A node
        // behind the first one answers an older head: the entry waits, since one
        // signed there would never pass a reader's check, and is never signed again.
        let head = self.verifier.finalized_head().await?;
        if head.number < u64::from(lease.end) {
            return Err(HealableRefusal(format!(
                "lease {lease_id} ends at block {} and the finalized head read is {}",
                lease.end, head.number
            ))
            .into());
        }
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
    /// Set by `attest`, which waits for the outcome. `record` leaves it unset.
    reply: Option<oneshot::Sender<std::result::Result<SignedEntry, String>>>,
}

/// Why one attempt at a job did not finish. A transient failure is retried
/// with the same signed bytes. A refusal means the subject cannot be signed
/// for in this run (its head disagrees with the Control Plane, or the proof
/// does not verify), so the subject waits for the next start.
enum Failure {
    Transient(anyhow::Error),
    /// The subject waits, and is retried slowly; others continue.
    Parked(anyhow::Error),
    Refused(anyhow::Error),
}

impl Failure {
    fn transient(error: impl Into<anyhow::Error>) -> Self {
        Failure::Transient(error.into())
    }

    fn refused(message: &str) -> Self {
        Failure::Refused(anyhow!("{message}"))
    }

    /// EA8: an answer that carries no evidence signed by this Agent parks the
    /// subject. One wrong answer (a lagging replica, a restored Control Plane,
    /// a bug) must not stop it for good.
    fn parked(message: &str) -> Self {
        Failure::Parked(anyhow!("{message}"))
    }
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
        reply: None,
    })
}

/// The outbox record: the job the entry was signed for, then the exact
/// envelope that was signed. A resend uses these bytes and nothing else.
fn outbox_record(job_id: u64, envelope: &sharedv1::EventEnvelope) -> Vec<u8> {
    let mut out = job_id.to_be_bytes().to_vec();
    out.extend_from_slice(&envelope.encode_to_vec());
    out
}

fn decode_outbox(record: &[u8]) -> Result<(u64, sharedv1::EventEnvelope)> {
    if record.len() < 8 {
        return Err(anyhow!("stored attestation record is truncated"));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&record[..8]);
    Ok((
        u64::from_be_bytes(id),
        sharedv1::EventEnvelope::decode(&record[8..])?,
    ))
}

/// The sequence and event_id an envelope claims for its position.
fn envelope_position(envelope: &sharedv1::EventEnvelope) -> Result<(u64, [u8; 32])> {
    let bytes = hex::decode(&envelope.event_id)?;
    let event_id: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("envelope event_id is not 32 bytes"))?;
    Ok((envelope.sequence, event_id))
}

/// The signed fields of an envelope, in the form `verify_entry` checks.
/// Whether the signature of an envelope verifies over its own fields.
async fn entry_verifies(
    identity: &dyn IdentityManager,
    envelope: &sharedv1::EventEnvelope,
    signed: &SignedEntry,
) -> Result<bool> {
    let (sequence, _) = envelope_position(envelope)?;
    let prev_event_hash: [u8; 32] = envelope
        .prev_event_hash
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("prev_event_hash is not 32 bytes"))?;
    let fields = EntryFields {
        subject_type: PROVIDER_ATTESTED,
        subject_id: &envelope.subject_id,
        sequence,
        prev_event_hash,
        event_type: &envelope.event_type,
        payload: &envelope.payload,
        chain_anchor: envelope_anchor(envelope)?,
    };
    Ok(verify_entry(identity, &fields, signed).await?)
}

/// The chain anchor an envelope carries, when it has one.
fn envelope_anchor(envelope: &sharedv1::EventEnvelope) -> Result<Option<ChainAnchor>> {
    envelope
        .chain_anchor
        .as_ref()
        .map(|anchor| -> Result<ChainAnchor> {
            Ok(ChainAnchor {
                lease_id: anchor.lease_id,
                block_hash: anchor
                    .block_hash
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("anchor block hash is not 32 bytes"))?,
            })
        })
        .transpose()
}

fn signed_from_envelope(envelope: &sharedv1::EventEnvelope) -> Result<SignedEntry> {
    let (_, event_id) = envelope_position(envelope)?;
    Ok(SignedEntry {
        event_id,
        payload_hash: envelope
            .payload_hash
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("envelope payload_hash is not 32 bytes"))?,
        signer_public_key: envelope
            .signer_public_key
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("envelope signer_public_key is not 32 bytes"))?,
        signature: envelope
            .signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("envelope signature_bytes is not 64 bytes"))?,
    })
}

/// The signing state. Only the worker calls into it, one job at a time, so
/// no two attestations for this Agent can read the same head.
struct Signer {
    identity: Arc<dyn IdentityManager>,
    provider_id: String,
    submitter: Arc<dyn EventSubmitter>,
    heads: Arc<dyn EventHeadStore>,
    anchors: Arc<dyn LeaseAnchorSource>,
    checker: Arc<dyn ProviderHeadSource>,
    /// Subjects whose head has been checked against the Control Plane in
    /// this run. Never held across an await.
    checked: StdMutex<HashSet<Vec<u8>>>,
    /// The snapshot cadence, or `None` when snapshots are not emitted.
    snapshot_policy: Option<agent_core::provider_snapshot::SnapshotPolicy>,
    /// Per subject: the sequence of its last snapshot (0 for none), and whether a
    /// snapshot job is already queued. In memory: a restart counts from 0, which
    /// at worst emits one extra snapshot.
    snapshot_state: StdMutex<HashMap<Vec<u8>, SnapshotState>>,
    /// Per subject: the anchor of its latest signed entry and that entry's
    /// sequence. A snapshot reuses it (SN1). In memory: after a restart no
    /// snapshot is made until the next entry is signed.
    signed_anchors: StdMutex<HashMap<Vec<u8>, (u64, ChainAnchor)>>,
}

/// Snapshot bookkeeping for one subject.
#[derive(Default, Clone, Copy)]
struct SnapshotState {
    last: u64,
    queued: bool,
}

/// ADR-039 Amendment 2: after an accepted entry, queues the subject's next
/// snapshot when one is due. Called on the normal and on the parked path, so a
/// snapshot that waited is accounted for like any other (SN11).
fn queue_next_snapshot(
    worker: &Signer,
    job: &Job,
    subject: &[u8],
    jobs: &mpsc::WeakUnboundedSender<Job>,
    queued: &AtomicUsize,
) {
    match worker.snapshot_after(job, subject) {
        Ok(true) => match encode_job(&job.workload_id, job.lease_id, SNAPSHOT_JOB, b"") {
            Ok(encoded) => match worker.heads.push_pending(&encoded) {
                Ok(id) => {
                    // SN3: queued is set only once the job is stored.
                    queued.fetch_add(1, Ordering::SeqCst);
                    worker.set_snapshot_queued(subject, true);
                    if let Some(queue_tx) = jobs.upgrade() {
                        let _ = queue_tx.send(Job {
                            id,
                            workload_id: job.workload_id.clone(),
                            lease_id: job.lease_id,
                            event_type: SNAPSHOT_JOB.to_string(),
                            payload: Vec::new(),
                            reply: None,
                        });
                    }
                }
                Err(e) => {
                    warn!(workload_id = %job.workload_id, error = %e, "snapshot could not be queued; the next entry tries again")
                }
            },
            Err(e) => {
                warn!(workload_id = %job.workload_id, error = %e, "snapshot could not be encoded")
            }
        },
        Ok(false) => {}
        Err(e) => warn!(workload_id = %job.workload_id, error = %e, "snapshot state unreadable"),
    }
}

/// SN4: the Control Plane's rules for a snapshot, run here before the entry is
/// written to the outbox, so an entry the Control Plane would refuse is never
/// signed and stored.
fn check_snapshot_locally(
    payload: &[u8],
    sequence: u64,
    prev_event_hash: &[u8; 32],
) -> std::result::Result<(), Failure> {
    let decoded =
        agent_core::provider_snapshot::decode_payload(payload).map_err(Failure::refused_from)?;
    if sequence < 2
        || decoded.covered_sequence != sequence - 1
        || decoded.anchor_sequence != decoded.covered_sequence
    {
        return Err(Failure::refused(
            "a snapshot does not cover the entry before it",
        ));
    }
    if decoded.covered_event_id != hex::encode(prev_event_hash) {
        return Err(Failure::refused("a snapshot does not name the head entry"));
    }
    Ok(())
}

/// The event type of a snapshot job. The job is queued after an entry, and its
/// payload is built when it is signed, from the head then.
const SNAPSHOT_JOB: &str = agent_core::provider_snapshot::PROVIDER_SNAPSHOT_EVENT_TYPE;

impl Signer {
    fn subject_id(&self, workload_id: &str) -> Vec<u8> {
        format!("{}:{}", self.provider_id, workload_id).into_bytes()
    }

    /// Whether this Agent's outbox holds the entry at this position.
    fn outbox_holds(
        &self,
        subject: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> std::result::Result<bool, Failure> {
        let Some(record) = self
            .heads
            .outbox(PROVIDER_ATTESTED, subject)
            .map_err(Failure::transient)?
        else {
            return Ok(false);
        };
        let (_, envelope) = decode_outbox(&record).map_err(Failure::refused_from)?;
        Ok(envelope_position(&envelope).map_err(Failure::refused_from)? == (sequence, event_id))
    }

    /// Whether a key is this Agent's: its current key, or one it held before a rotation.
    async fn is_own_key(&self, key: &[u8; 32]) -> std::result::Result<bool, Failure> {
        let own = decode_own_key(&self.identity)
            .await
            .map_err(Failure::transient)?;
        if *key == own {
            return Ok(true);
        }
        let retired = self
            .identity
            .retired_public_keys()
            .await
            .map_err(Failure::transient)?;
        Ok(retired.contains(key))
    }

    /// (#793): the Control Plane already holds this outbox entry: same sequence and id, with a valid
    /// signature under a key of this Agent. The entry is accepted (the head advances) and not sent again.
    async fn held_by_control_plane(
        &self,
        subject: &[u8],
        envelope: &sharedv1::EventEnvelope,
    ) -> std::result::Result<Option<SignedEntry>, Failure> {
        let stored = match self.checker.stored_head(subject).await {
            Ok(stored) => stored,
            Err(e)
                if e.downcast_ref::<HealableRefusal>().is_some()
                    || e.downcast_ref::<PermanentRefusal>().is_some() =>
            {
                return Err(Failure::Parked(e));
            }
            Err(e) => return Err(Failure::Transient(e)),
        };
        let Some(theirs) = stored else {
            return Ok(None);
        };
        if theirs.subject_type != PROVIDER_ATTESTED || theirs.subject_id != subject {
            return Ok(None);
        }
        // Only an entry that would be signed again needs this check. Under this Agent's own key, the plain
        // resend of the same bytes is the one that the Control Plane accepts as a duplicate.
        let own_signed = signed_from_envelope(envelope).map_err(Failure::refused_from)?;
        let own = decode_own_key(&self.identity)
            .await
            .map_err(Failure::transient)?;
        if own_signed.signer_public_key == own {
            return Ok(None);
        }
        let (sequence, event_id) = envelope_position(envelope).map_err(Failure::refused_from)?;
        if envelope_position(&theirs).map_err(Failure::Parked)? != (sequence, event_id) {
            return Ok(None);
        }
        let signed = signed_from_envelope(&theirs).map_err(Failure::Parked)?;
        if !self.is_own_key(&signed.signer_public_key).await? {
            return Ok(None);
        }
        let verified = entry_verifies(&*self.identity, &theirs, &signed)
            .await
            .map_err(Failure::transient)?;
        if !verified {
            return Ok(None);
        }
        self.advance_to_accepted(subject, sequence, event_id)?;
        Ok(Some(signed))
    }

    /// A fresh anchor for an entry, signed for the first time or again. The end
    /// of a term is anchored at or past the lease's end (ADR-039 Amendment 7).
    async fn anchor_of(&self, payload: &[u8], lease_id: u64) -> Result<ChainAnchor> {
        let ended =
            crate::attestation_payload::stopped(crate::attestation_payload::StopReason::LeaseEnded);
        if payload == ended {
            self.anchors.anchor_past_term(lease_id).await
        } else {
            self.anchors.anchor_for_lease(lease_id).await
        }
    }

    /// an entry signed by a key this Agent has since replaced, and not yet
    /// accepted, is signed again with the key in force before it is sent. Its id
    /// covers neither the signature nor the signer, so its sequence and its chain
    /// position stay as they are.
    async fn resign_outbox(
        &self,
        subject: &[u8],
        job_id: u64,
        envelope: sharedv1::EventEnvelope,
    ) -> std::result::Result<sharedv1::EventEnvelope, Failure> {
        let signed = signed_from_envelope(&envelope).map_err(Failure::refused_from)?;
        let own = decode_own_key(&self.identity)
            .await
            .map_err(Failure::transient)?;
        if signed.signer_public_key == own {
            return Ok(envelope);
        }
        if !self.is_own_key(&signed.signer_public_key).await? {
            return Err(Failure::parked("outbox entry is not signed by this Agent"));
        }
        let (sequence, event_id) = envelope_position(&envelope).map_err(Failure::refused_from)?;
        let prev_event_hash: [u8; 32] = envelope
            .prev_event_hash
            .as_slice()
            .try_into()
            .map_err(|_| Failure::refused("outbox entry prev_event_hash is not 32 bytes"))?;
        // (#793): the anchor must be one the key in force holds at its block; a snapshot keeps its own.
        let chain_anchor = match envelope_anchor(&envelope).map_err(Failure::refused_from)? {
            Some(anchor) if envelope.event_type != SNAPSHOT_JOB => Some(
                self.anchor_of(&envelope.payload, anchor.lease_id)
                    .await
                    .map_err(|e| {
                        if e.downcast_ref::<HealableRefusal>().is_some()
                            || e.downcast_ref::<PermanentRefusal>().is_some()
                        {
                            Failure::Parked(e)
                        } else {
                            Failure::Transient(e)
                        }
                    })?,
            ),
            other => other,
        };
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: subject,
            sequence,
            prev_event_hash,
            event_type: &envelope.event_type,
            payload: &envelope.payload,
            chain_anchor,
        };
        let resigned = sign_entry(&*self.identity, &fields)
            .await
            .map_err(Failure::transient)?;
        if resigned.event_id != event_id {
            return Err(Failure::refused("re-signing changed the entry's id"));
        }
        let envelope = envelope_for(&resigned, &fields, now_timestamp());
        self.heads
            .put_outbox(
                PROVIDER_ATTESTED,
                subject,
                &outbox_record(job_id, &envelope),
            )
            .map_err(Failure::transient)?;
        Ok(envelope)
    }

    /// One attempt at a job. Order of work:
    ///
    /// 1. A signed entry not yet acknowledged for this subject is sent again,
    ///    unchanged, before anything new is signed (ADR-039 Amendment 1).
    /// 2. Before the first signature for the subject in this run, and when
    ///    there is no local head, the Control Plane's head is read and must
    ///    agree with the local one. See `check_head`.
    /// 3. The next sequence is taken, the entry is signed, and the signed
    ///    bytes are written to the outbox. Nothing is sent before the write.
    /// 4. The stored bytes are sent. The head advances only on acceptance.
    async fn process(&self, job: &Job) -> std::result::Result<SignedEntry, Failure> {
        let subject = self.subject_id(&job.workload_id);

        if let Some(record) = self
            .heads
            .outbox(PROVIDER_ATTESTED, &subject)
            .map_err(Failure::transient)?
        {
            let (outbox_job, envelope) = decode_outbox(&record).map_err(Failure::refused_from)?;
            // (#793): an entry the Control Plane already holds, whose answer was lost, is accepted
            // without a second send. The head is read before anything is signed again.
            let signed = match self.held_by_control_plane(&subject, &envelope).await? {
                Some(signed) => signed,
                None => {
                    let envelope = self.resign_outbox(&subject, outbox_job, envelope).await?;
                    self.fork_check(&subject, &envelope).await?;
                    self.send_outbox(&subject, &envelope).await?
                }
            };
            if outbox_job == job.id {
                self.finish(job, &subject)?;
                return Ok(signed);
            }
            // The entry belongs to a job that already finished; only its
            // outbox record is left to clear.
            self.heads
                .clear_outbox(PROVIDER_ATTESTED, &subject)
                .map_err(Failure::transient)?;
        }

        let local = self
            .heads
            .head(PROVIDER_ATTESTED, &subject)
            .map_err(Failure::transient)?;
        let head = if local.is_none() || !self.is_checked(&subject) {
            self.check_head(&subject, local).await?
        } else {
            local
        };

        let (sequence, prev_event_hash) = match head {
            Some((sequence, event_id)) => (
                sequence
                    .checked_add(1)
                    .ok_or_else(|| Failure::refused("attestation sequence overflow"))?,
                event_id,
            ),
            None => (1, [0u8; 32]),
        };
        // A snapshot covers the entry just before it: its sequence and event id
        // are the current head, read here so a queued snapshot is never stale.
        let snapshot_payload;
        let payload: &[u8] = if job.event_type == SNAPSHOT_JOB {
            if sequence < 2 {
                return Err(Failure::refused("a snapshot has no entry to cover"));
            }
            snapshot_payload = agent_core::provider_snapshot::encode_payload(
                &agent_core::provider_snapshot::ProviderSnapshotPayload {
                    covered_sequence: sequence - 1,
                    covered_event_id: hex::encode(prev_event_hash),
                    anchor_sequence: sequence - 1,
                },
            )
            .map_err(Failure::refused_from)?;
            &snapshot_payload
        } else {
            &job.payload
        };
        // SN1: a snapshot carries the anchor of the entry it covers, which the
        // Control Plane holds for that entry. A fresh anchor would differ once
        // the finalized block has moved, and the snapshot would be refused.
        let anchor = if job.event_type == SNAPSHOT_JOB {
            self.covered_anchor(&subject, sequence - 1)?
        } else {
            let anchor = self.anchor_of(&job.payload, job.lease_id).await;
            match anchor {
                Ok(anchor) => anchor,
                Err(e) if e.downcast_ref::<PermanentRefusal>().is_some() => {
                    return Err(Failure::Refused(e))
                }
                Err(e) if e.downcast_ref::<HealableRefusal>().is_some() => {
                    return Err(Failure::Parked(e))
                }
                Err(e) => return Err(Failure::Transient(e)),
            }
        };
        if job.event_type == SNAPSHOT_JOB {
            check_snapshot_locally(payload, sequence, &prev_event_hash)?;
        }
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: &subject,
            sequence,
            prev_event_hash,
            event_type: &job.event_type,
            payload,
            chain_anchor: Some(anchor),
        };
        let signed = sign_entry(&*self.identity, &fields)
            .await
            .map_err(Failure::transient)?;
        self.signed_anchors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(subject.clone(), (sequence, anchor));
        let envelope = envelope_for(&signed, &fields, now_timestamp());
        self.heads
            .put_outbox(
                PROVIDER_ATTESTED,
                &subject,
                &outbox_record(job.id, &envelope),
            )
            .map_err(Failure::transient)?;

        let signed = self.send_outbox(&subject, &envelope).await?;
        self.finish(job, &subject)?;
        Ok(signed)
    }

    /// The anchor the Control Plane holds for the entry at `covered`, when this
    /// run signed that entry. Anything else is refused: a snapshot made from
    /// another anchor would be refused on the chain.
    fn covered_anchor(
        &self,
        subject: &[u8],
        covered: u64,
    ) -> std::result::Result<ChainAnchor, Failure> {
        let known = self
            .signed_anchors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(subject)
            .copied();
        match known {
            Some((sequence, anchor)) if sequence == covered => Ok(anchor),
            _ => Err(Failure::refused(
                "no anchor is known for the entry a snapshot covers",
            )),
        }
    }

    /// Whether this job's entry is signed and in the outbox. Once it is, it is
    /// an entry like any other: it is resent unchanged, and never dropped (SN4).
    fn snapshot_signed(&self, job: &Job, subject: &[u8]) -> bool {
        matches!(
            self.heads.outbox(PROVIDER_ATTESTED, subject),
            Ok(Some(record)) if matches!(decode_outbox(&record), Ok((id, _)) if id == job.id)
        )
    }

    /// Drops a snapshot job that is not signed yet. A snapshot is optional, so
    /// nothing about the subject changes: its pending record goes, and the next
    /// entry may queue a new one. A signed one is never dropped (SN4).
    fn drop_snapshot(&self, job: &Job, subject: &[u8]) {
        if self.snapshot_signed(job, subject) {
            warn!("a signed snapshot is not dropped; it is retried like an entry");
            return;
        }
        if let Err(e) = self.heads.remove_pending(job.id) {
            warn!(error = %e, "a dropped snapshot's pending record could not be removed");
        }
        self.set_snapshot_queued(subject, false);
    }

    fn set_snapshot_queued(&self, subject: &[u8], queued: bool) {
        self.snapshot_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(subject.to_vec())
            .or_default()
            .queued = queued;
    }

    /// After an entry is accepted: whether a snapshot job should now be queued
    /// for its subject. A finished snapshot is recorded as the subject's last.
    /// The caller sets `queued` only once the job is stored (SN3).
    fn snapshot_after(&self, job: &Job, subject: &[u8]) -> Result<bool> {
        let Some(policy) = self.snapshot_policy else {
            return Ok(false);
        };
        let Some((head, _)) = self.heads.head(PROVIDER_ATTESTED, subject)? else {
            return Ok(false);
        };
        let mut state = self
            .snapshot_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = state.entry(subject.to_vec()).or_default();
        if job.event_type == SNAPSHOT_JOB {
            entry.last = head;
            entry.queued = false;
            return Ok(false);
        }
        Ok(!entry.queued && policy.due(entry.last, head))
    }

    /// Sends the stored envelope, then advances the head to it. A send that
    /// fails leaves everything in place, so the next attempt sends the same
    /// bytes. A head advance that fails after acceptance is also retried: the
    /// Control Plane answers an identical resend with success.
    async fn send_outbox(
        &self,
        subject: &[u8],
        envelope: &sharedv1::EventEnvelope,
    ) -> std::result::Result<SignedEntry, Failure> {
        if let Err(e) = self.submitter.submit(envelope.clone()).await {
            // EA14: one reply does not stop a subject for good. A rejected
            // submit parks it; a durable stop needs the head read to show a
            // different entry at this sequence (checked when it is retried).
            return Err(
                if e.downcast_ref::<PermanentRefusal>().is_some()
                    || e.downcast_ref::<HealableRefusal>().is_some()
                {
                    Failure::Parked(e)
                } else {
                    Failure::Transient(e)
                },
            );
        }
        let (sequence, event_id) = envelope_position(envelope).map_err(Failure::refused_from)?;
        self.advance_to_accepted(subject, sequence, event_id)?;
        signed_from_envelope(envelope).map_err(Failure::refused_from)
    }

    /// Records that the Control Plane accepted the entry at this position: the local head advances to it.
    fn advance_to_accepted(
        &self,
        subject: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> std::result::Result<(), Failure> {
        match self
            .heads
            .head(PROVIDER_ATTESTED, subject)
            .map_err(Failure::transient)?
        {
            Some((head, head_id)) if head == sequence && head_id == event_id => {}
            Some((head, _)) if head >= sequence => {
                return Err(Failure::refused(
                    "local head is ahead of an acknowledged entry",
                ))
            }
            _ => self
                .heads
                .advance(PROVIDER_ATTESTED, subject, sequence, event_id)
                .map_err(Failure::transient)?,
        }
        Ok(())
    }

    /// Clears the job's pending record and its outbox, in that order. If a
    /// crash falls between the two, the job is found again with its outbox
    /// still present, and no new entry is signed for it.
    fn finish(&self, job: &Job, subject: &[u8]) -> std::result::Result<(), Failure> {
        self.heads
            .remove_pending(job.id)
            .map_err(Failure::transient)?;
        self.heads
            .clear_outbox(PROVIDER_ATTESTED, subject)
            .map_err(Failure::transient)?;
        Ok(())
    }

    /// EA14b: before a stored entry is resent, the Control Plane's head is
    /// read. A different entry at the stored entry's sequence, signed by this
    /// Agent and verifying, is a fork: the subject stops for good. Anything
    /// else the head shows lets the resend go on; a refused resend parks.
    async fn fork_check(
        &self,
        subject: &[u8],
        ours: &sharedv1::EventEnvelope,
    ) -> std::result::Result<(), Failure> {
        let stored = match self.checker.stored_head(subject).await {
            Ok(stored) => stored,
            Err(e)
                if e.downcast_ref::<HealableRefusal>().is_some()
                    || e.downcast_ref::<PermanentRefusal>().is_some() =>
            {
                return Err(Failure::Parked(e));
            }
            Err(e) => {
                return Err(Failure::Transient(e.context(
                    "control plane head not answered; the stored entry waits",
                )));
            }
        };
        let Some(theirs) = stored else {
            return Ok(());
        };
        if theirs.subject_type != PROVIDER_ATTESTED || theirs.subject_id != subject {
            return Err(Failure::parked("control plane head names another subject"));
        }
        let (sequence, event_id) = envelope_position(ours).map_err(Failure::refused_from)?;
        let (their_sequence, their_id) = envelope_position(&theirs).map_err(Failure::Parked)?;
        if their_sequence != sequence || their_id == event_id {
            return Ok(());
        }
        let signed = signed_from_envelope(&theirs).map_err(Failure::Parked)?;
        let own_key = decode_own_key(&self.identity)
            .await
            .map_err(Failure::transient)?;
        if signed.signer_public_key != own_key {
            return Err(Failure::parked(
                "control plane holds another entry at this sequence, not signed by this Agent",
            ));
        }
        let prev_event_hash: [u8; 32] =
            theirs.prev_event_hash.as_slice().try_into().map_err(|_| {
                Failure::parked("control plane head prev_event_hash is not 32 bytes")
            })?;
        let chain_anchor =
            match &theirs.chain_anchor {
                Some(anchor) => Some(ChainAnchor {
                    lease_id: anchor.lease_id,
                    block_hash: anchor.block_hash.as_slice().try_into().map_err(|_| {
                        Failure::parked("control plane head anchor is not 32 bytes")
                    })?,
                }),
                None => None,
            };
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: subject,
            sequence: their_sequence,
            prev_event_hash,
            event_type: &theirs.event_type,
            payload: &theirs.payload,
            chain_anchor,
        };
        let verified = verify_entry(&*self.identity, &fields, &signed)
            .await
            .map_err(Failure::transient)?;
        if !verified {
            return Err(Failure::parked(
                "control plane head signature does not verify",
            ));
        }
        Err(Failure::refused(
            "control plane holds a different entry at the stored sequence",
        ))
    }

    fn is_checked(&self, subject: &[u8]) -> bool {
        self.checked.lock().unwrap().contains(subject)
    }

    /// Reads the Control Plane's head for the subject and returns the head
    /// to sign after.
    ///
    /// - The Control Plane cannot answer: nothing is signed for the subject
    ///   until it does (EA4b). The read is retried.
    /// - It has no entry: fine when there is no local head; otherwise refused.
    /// - It has an entry: the Agent must have signed it itself, and the
    ///   signature must verify. A head ahead of the local one is adopted
    ///   (a restored disk); one behind or diverging is refused.
    async fn check_head(
        &self,
        subject: &[u8],
        local: Option<(u64, [u8; 32])>,
    ) -> std::result::Result<Option<(u64, [u8; 32])>, Failure> {
        // EA4b: nothing is signed for the subject until the Control Plane has
        // answered the head read. A failed read waits and is retried.
        let stored = match self.checker.stored_head(subject).await {
            Ok(stored) => stored,
            // EA10: a refused head read parks this subject only.
            Err(e)
                if e.downcast_ref::<HealableRefusal>().is_some()
                    || e.downcast_ref::<PermanentRefusal>().is_some() =>
            {
                return Err(Failure::Parked(e));
            }
            Err(e) => {
                return Err(Failure::Transient(e.context(
                    "control plane head not answered; the entry stays unsigned until it answers",
                )));
            }
        };
        let Some(envelope) = stored else {
            if local.is_some() {
                // EA8: parks. A wrong "no entry" never stops the subject for good.
                return Err(Failure::parked(
                    "control plane has no entry for a subject this Agent already signed",
                ));
            }
            self.checked.lock().unwrap().insert(subject.to_vec());
            return Ok(None);
        };

        if envelope.subject_type != PROVIDER_ATTESTED || envelope.subject_id != subject {
            return Err(Failure::parked("control plane head names another subject"));
        }
        let (sequence, event_id) = envelope_position(&envelope).map_err(Failure::Parked)?;
        let signed = signed_from_envelope(&envelope).map_err(Failure::Parked)?;
        // EA13: a failure to read this Agent's own key is local, so it retries.
        // a key this Agent held before a rotation is its own too. The signature is verified below.
        if !self.is_own_key(&signed.signer_public_key).await? {
            return Err(Failure::parked(
                "control plane head is not signed by this Agent",
            ));
        }
        let prev_event_hash: [u8; 32] = envelope
            .prev_event_hash
            .as_slice()
            .try_into()
            .map_err(|_| Failure::parked("control plane head prev_event_hash is not 32 bytes"))?;
        let chain_anchor =
            match &envelope.chain_anchor {
                Some(anchor) => Some(ChainAnchor {
                    lease_id: anchor.lease_id,
                    block_hash: anchor.block_hash.as_slice().try_into().map_err(|_| {
                        Failure::parked("control plane head anchor is not 32 bytes")
                    })?,
                }),
                None => None,
            };
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: subject,
            sequence,
            prev_event_hash,
            event_type: &envelope.event_type,
            payload: &envelope.payload,
            chain_anchor,
        };
        let verified = verify_entry(&*self.identity, &fields, &signed)
            .await
            .map_err(Failure::transient)?;
        if !verified {
            return Err(Failure::parked(
                "control plane head signature does not verify",
            ));
        }

        // (#793): a head signed by a replaced key is continued only when it is the local head or this
        // Agent's own outbox entry. Ahead of the local head, or with no local head, it parks: a stolen
        // replaced key must not make an entry this Agent never wrote the base of its next one.
        let own = decode_own_key(&self.identity)
            .await
            .map_err(Failure::transient)?;
        if signed.signer_public_key != own {
            let is_local = local == Some((sequence, event_id));
            if !is_local && !self.outbox_holds(subject, sequence, event_id)? {
                return Err(Failure::parked(
                    "control plane head is signed by a replaced key and is not an entry this Agent holds",
                ));
            }
        }

        let head = match local {
            Some((local_sequence, local_id))
                if local_sequence == sequence && local_id == event_id =>
            {
                Some((sequence, event_id))
            }
            Some((local_sequence, _)) if sequence > local_sequence => {
                warn!(
                    sequence,
                    "adopting the control plane head, which is ahead of local state"
                );
                self.heads
                    .adopt(PROVIDER_ATTESTED, subject, sequence, event_id)
                    .map_err(Failure::transient)?;
                Some((sequence, event_id))
            }
            // EA8: an Agent-signed entry at the local sequence that is not the
            // local entry is a fork, and stops the subject for good.
            Some((local_sequence, _)) if local_sequence == sequence => {
                return Err(Failure::refused(
                    "control plane holds a different entry at the local sequence",
                ))
            }
            // Behind the local head: parks, since a lagging replica answers so.
            Some(_) => {
                return Err(Failure::parked(
                    "control plane head is behind the local head",
                ))
            }
            None => {
                self.heads
                    .adopt(PROVIDER_ATTESTED, subject, sequence, event_id)
                    .map_err(Failure::transient)?;
                Some((sequence, event_id))
            }
        };
        self.checked.lock().unwrap().insert(subject.to_vec());
        Ok(head)
    }
}

async fn decode_own_key(identity: &Arc<dyn IdentityManager>) -> Result<[u8; 32]> {
    let hex_key = identity.get_public_key().await?;
    hex::decode(hex_key)?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("identity public key is not 32 bytes"))
}

impl Failure {
    fn refused_from(error: impl Into<anyhow::Error>) -> Self {
        Failure::Refused(error.into())
    }
}

/// Tuning for the emitter. The defaults are the production values.
#[derive(Clone)]
pub struct EmitterSettings {
    /// Snapshot cadence for provider-attested SNAPSHOT entries (ADR-039
    /// Amendment 2). `None`, the default, emits none.
    pub snapshot_policy: Option<agent_core::provider_snapshot::SnapshotPolicy>,
    /// Delays between retries of one entry. The last delay repeats until the
    /// entry is accepted; an empty list means a 30 second cap.
    pub retry_delays: Vec<Duration>,
    /// Delays between slow retries of a parked subject (healable refusal).
    pub park_delays: Vec<Duration>,
    /// Most requests that may be pending at once. Past it, new requests are
    /// refused and logged; nothing already pending is dropped.
    pub queue_limit: usize,
}

impl Default for EmitterSettings {
    fn default() -> Self {
        Self {
            retry_delays: DEFAULT_RETRY_DELAYS.to_vec(),
            park_delays: DEFAULT_PARK_DELAYS.to_vec(),
            queue_limit: DEFAULT_QUEUE_LIMIT,
            snapshot_policy: None,
        }
    }
}

/// One worker's queue, and how many requests are pending in it.
#[derive(Clone)]
struct Lane {
    jobs: mpsc::UnboundedSender<Job>,
    queued: Arc<AtomicUsize>,
}

/// The workers: one for each Portal that entries go to (ADR-064 Amendment 2),
/// and one when there is a single Control Plane. A worker waits for its own
/// Portal only, so one that answers late holds back nobody else's entries.
struct Lanes {
    signer: Arc<Signer>,
    runtime: tokio::runtime::Handle,
    stopped: Arc<AtomicBool>,
    retry_delays: Vec<Duration>,
    park_delays: Vec<Duration>,
    open: StdMutex<HashMap<Option<[u8; 32]>, Lane>>,
    /// The lane each subject went to first. It never changes, so two workers
    /// never read and advance one subject's head.
    of_subject: StdMutex<HashMap<Vec<u8>, Option<[u8; 32]>>>,
}

impl Lanes {
    /// The subject's lane. Its worker starts at the first use.
    fn of(&self, subject: &[u8]) -> Lane {
        let key = *self
            .of_subject
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(subject.to_vec())
            .or_insert_with(|| self.signer.submitter.lane(subject));
        self.open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(key)
            .or_insert_with(|| {
                let (jobs, queue) = mpsc::unbounded_channel::<Job>();
                let queued = Arc::new(AtomicUsize::new(0));
                // A weak handle: the worker must not keep its own queue open,
                // or it never stops when the emitter is dropped.
                self.runtime.spawn(drain(
                    Arc::clone(&self.signer),
                    queue,
                    jobs.downgrade(),
                    Arc::clone(&queued),
                    Arc::clone(&self.stopped),
                    self.retry_delays.clone(),
                    self.park_delays.clone(),
                ));
                Lane { jobs, queued }
            })
            .clone()
    }
}

/// One lane's worker: its queue is drained in order until the emitter is dropped.
async fn drain(
    worker: Arc<Signer>,
    mut queue: mpsc::UnboundedReceiver<Job>,
    snapshot_jobs: mpsc::WeakUnboundedSender<Job>,
    worker_queued: Arc<AtomicUsize>,
    worker_stopped: Arc<AtomicBool>,
    retry_delays: Vec<Duration>,
    park_delays: Vec<Duration>,
) {
    let mut parked: HashMap<Vec<u8>, Parked> = HashMap::new();
    loop {
        let next_due = parked.values().map(|p| p.due).min();
        tokio::select! {
            next = queue.recv() => {
                let Some(job) = next else { break };
                let subject = worker.subject_id(&job.workload_id);
                // SN2: a snapshot is optional. It never waits behind a parked
                // subject, and it never parks one.
                if job.event_type == SNAPSHOT_JOB && parked.contains_key(&subject) {
                    worker.drop_snapshot(&job, &subject);
                    worker_queued.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                // A subject parked for a healable refusal keeps its
                // order: later requests queue behind the parked one.
                if let Some(entry) = parked.get_mut(&subject) {
                    // EA9: a per-subject cap keeps one subject from
                    // filling the shared queue.
                    if entry.jobs.len() >= PER_SUBJECT_CAP {
                        error!(
                            workload_id = %job.workload_id,
                            cap = PER_SUBJECT_CAP,
                            "attestation dropped: this workload already has the maximum number of waiting requests"
                        );
                        worker_queued.fetch_sub(1, Ordering::SeqCst);
                        if let Some(reply) = job.reply {
                            let _ = reply.send(Err("this workload has too many attestations waiting".into()));
                        }
                    } else {
                        entry.jobs.push_back(job);
                    }
                    continue;
                }
                let stop = match worker.heads.refused(PROVIDER_ATTESTED, &subject) {
                    Ok(Some(reason)) => Some(format!("this workload is stopped: {reason}")),
                    Ok(None) => None,
                    Err(e) => Some(format!("stop record unreadable: {e}")),
                };
                if let Some(message) = stop {
                    // EA9: a stopped subject's request does not keep its
                    // place in the shared queue.
                    worker_queued.fetch_sub(1, Ordering::SeqCst);
                    if job.event_type == SNAPSHOT_JOB {
                        worker.drop_snapshot(&job, &subject);
                    }
                    if let Some(reply) = job.reply {
                        let _ = reply.send(Err(message));
                    }
                    continue;
                }
                // One entry, retried in place on the clock. Only a
                // permanent refusal stops; a healable one parks.
                let mut attempt = 0usize;
                let outcome = loop {
                    match worker.process(&job).await {
                        Ok(signed) => break Step::Done(Ok(signed)),
                        Err(Failure::Refused(e)) => break Step::Done(Err(e)),
                        Err(Failure::Parked(e)) => break Step::Park(e),
                        Err(Failure::Transient(e)) => {
                            let delay = retry_delays
                                .get(attempt)
                                .or(retry_delays.last())
                                .copied()
                                .unwrap_or(Duration::from_secs(30));
                            attempt = attempt.saturating_add(1);
                            warn!(
                                workload_id = %job.workload_id,
                                attempt,
                                error = %e,
                                "attestation not accepted yet; retrying the same entry"
                            );
                            if worker_stopped.load(Ordering::SeqCst) {
                                return;
                            }
                            tokio::time::sleep(delay).await;
                        }
                    }
                };
                match outcome {
                    Step::Done(Ok(signed)) => {
                        worker_queued.fetch_sub(1, Ordering::SeqCst);
                        queue_next_snapshot(&worker, &job, &subject, &snapshot_jobs, &worker_queued);
                        if let Some(reply) = job.reply {
                            let _ = reply.send(Ok(signed));
                        }
                    }
                    Step::Done(Err(e))
                        if job.event_type == SNAPSHOT_JOB
                            && !worker.snapshot_signed(&job, &subject) =>
                    {
                        // SN2: a refused snapshot is dropped. The subject is
                        // not stopped, and its entries go on.
                        warn!(
                            workload_id = %job.workload_id,
                            error = %e,
                            "snapshot refused; it is dropped and the workload's entries continue"
                        );
                        worker.drop_snapshot(&job, &subject);
                        worker_queued.fetch_sub(1, Ordering::SeqCst);
                    }
                    Step::Park(e)
                        if job.event_type == SNAPSHOT_JOB
                            && !worker.snapshot_signed(&job, &subject) =>
                    {
                        // SN2: a snapshot never parks its subject.
                        warn!(
                            workload_id = %job.workload_id,
                            error = %e,
                            "snapshot deferred; it is dropped and the workload's entries continue"
                        );
                        worker.drop_snapshot(&job, &subject);
                        worker_queued.fetch_sub(1, Ordering::SeqCst);
                    }
                    Step::Done(Err(e)) => {
                        error!(
                            workload_id = %job.workload_id,
                            event_type = %job.event_type,
                            error = %e,
                            "attestation refused; this workload is stopped until an operator clears it"
                        );
                        if let Err(record) = worker.heads.mark_refused(
                            PROVIDER_ATTESTED,
                            &subject,
                            &e.to_string(),
                        ) {
                            error!(error = %record, "the stop could not be recorded; it holds for this run only");
                        }
                        worker_queued.fetch_sub(1, Ordering::SeqCst);
                        if let Some(reply) = job.reply {
                            let _ = reply.send(Err(e.to_string()));
                        }
                    }
                    Step::Park(e) => {
                        warn!(
                            workload_id = %job.workload_id,
                            error = %e,
                            "attestation parked; this workload is retried slowly, other workloads continue"
                        );
                        parked.insert(
                            subject,
                            Parked {
                                due: tokio::time::Instant::now() + park_delay(&park_delays, 0),
                                attempt: 0,
                                jobs: VecDeque::from([job]),
                            },
                        );
                    }
                }
            }
            _ = tokio::time::sleep_until(next_due.unwrap_or_else(tokio::time::Instant::now)), if next_due.is_some() => {
                let now = tokio::time::Instant::now();
                let due: Vec<Vec<u8>> = parked
                    .iter()
                    .filter(|(_, p)| p.due <= now)
                    .map(|(subject, _)| subject.clone())
                    .collect();
                for subject in due {
                    let Some(mut entry) = parked.remove(&subject) else { continue };
                    let mut still_parked = false;
                    while let Some(job) = entry.jobs.front() {
                        match worker.process(job).await {
                            Ok(signed) => {
                                let job = entry.jobs.pop_front().expect("front exists");
                                worker_queued.fetch_sub(1, Ordering::SeqCst);
                                // SN11: a snapshot that waited is finished here too.
                                queue_next_snapshot(&worker, &job, &subject, &snapshot_jobs, &worker_queued);
                                if let Some(reply) = job.reply {
                                    let _ = reply.send(Ok(signed));
                                }
                            }
                            Err(Failure::Refused(e)) => {
                                error!(error = %e, "parked attestation refused; this workload is stopped until an operator clears it");
                                if let Err(record) = worker.heads.mark_refused(PROVIDER_ATTESTED, &subject, &e.to_string()) {
                                    error!(error = %record, "the stop could not be recorded; it holds for this run only");
                                }
                                for job in entry.jobs.drain(..) {
                                    worker_queued.fetch_sub(1, Ordering::SeqCst);
                                    if let Some(reply) = job.reply {
                                        let _ = reply.send(Err(e.to_string()));
                                    }
                                }
                                break;
                            }
                            Err(Failure::Parked(e)) | Err(Failure::Transient(e)) => {
                                entry.attempt = entry.attempt.saturating_add(1);
                                warn!(attempt = entry.attempt, error = %e, "parked attestation not accepted yet; retried later");
                                entry.due = tokio::time::Instant::now() + park_delay(&park_delays, entry.attempt as usize);
                                still_parked = true;
                                break;
                            }
                        }
                    }
                    if still_parked {
                        parked.insert(subject, entry);
                    }
                }
            }
        }
    }
}

/// Signs and sends this Agent's attestations, one chain per workload.
///
/// `record` queues an attestation and returns at once, so a deploy or stop
/// never waits on the chain or the Control Plane. One worker drains the queue
/// in order. For each subject the worker signs nothing new until the entry
/// before it is acknowledged, so a subject's entries are sent in the order
/// they were produced, with no gap.
pub struct ProviderEventEmitter {
    lanes: Lanes,
    /// Most pending requests of one lane: a Portal whose entries pile up does
    /// not fill the others' places.
    queue_limit: usize,
    signer: Arc<Signer>,
    /// Set on drop. The worker then stops retrying; what is pending stays
    /// pending for the next start.
    stopped: Arc<AtomicBool>,
}

impl Drop for ProviderEventEmitter {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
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
        checker: Arc<dyn ProviderHeadSource>,
    ) -> Self {
        Self::with_settings(
            identity,
            provider_id,
            submitter,
            heads,
            anchors,
            checker,
            EmitterSettings::default(),
        )
    }

    pub fn with_settings(
        identity: Arc<dyn IdentityManager>,
        provider_id: String,
        submitter: Arc<dyn EventSubmitter>,
        heads: Arc<dyn EventHeadStore>,
        anchors: Arc<dyn LeaseAnchorSource>,
        checker: Arc<dyn ProviderHeadSource>,
        settings: EmitterSettings,
    ) -> Self {
        let signer = Arc::new(Signer {
            identity,
            provider_id,
            submitter,
            heads,
            anchors,
            checker,
            checked: StdMutex::new(HashSet::new()),
            snapshot_policy: settings.snapshot_policy,
            snapshot_state: StdMutex::new(HashMap::new()),
            signed_anchors: StdMutex::new(HashMap::new()),
        });
        let stopped = Arc::new(AtomicBool::new(false));
        let lanes = Lanes {
            signer: Arc::clone(&signer),
            runtime: tokio::runtime::Handle::current(),
            stopped: Arc::clone(&stopped),
            retry_delays: settings.retry_delays,
            park_delays: settings.park_delays,
            open: StdMutex::new(HashMap::new()),
            of_subject: StdMutex::new(HashMap::new()),
        };
        match signer.heads.pending() {
            Ok(items) => {
                for (id, bytes) in items {
                    match decode_job(id, &bytes) {
                        Ok(job) => {
                            let lane = lanes.of(&signer.subject_id(&job.workload_id));
                            lane.queued.fetch_add(1, Ordering::SeqCst);
                            let _ = lane.jobs.send(job);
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
        Self {
            lanes,
            queue_limit: settings.queue_limit,
            signer,
            stopped,
        }
    }

    /// The subject_id this Agent uses for one workload.
    pub fn subject_id(&self, workload_id: &str) -> Vec<u8> {
        self.signer.subject_id(workload_id)
    }

    /// Reserves one place in the pending queue of the workload's lane, or
    /// refuses when it is full.
    fn admit(&self, workload_id: &str) -> Option<Lane> {
        let lane = self.lanes.of(&self.signer.subject_id(workload_id));
        lane.queued
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.queue_limit).then_some(n + 1)
            })
            .is_ok()
            .then_some(lane)
    }

    /// Persists an attestation request, then queues it. Returns at once. A
    /// request that cannot be persisted, or does not fit the queue, is logged
    /// as an error and not recorded; the workload itself is unaffected.
    pub fn record(&self, workload_id: &str, lease_id: u64, event_type: &str, payload: Vec<u8>) {
        let encoded = match encode_job(workload_id, lease_id, event_type, &payload) {
            Ok(encoded) => encoded,
            Err(e) => {
                error!(workload_id, error = %e, "attestation not recorded");
                return;
            }
        };
        let Some(lane) = self.admit(workload_id) else {
            error!(
                workload_id,
                event_type, "attestation queue is full; not recorded"
            );
            return;
        };
        let id = match self.signer.heads.push_pending(&encoded) {
            Ok(id) => id,
            Err(e) => {
                lane.queued.fetch_sub(1, Ordering::SeqCst);
                error!(workload_id, error = %e, "attestation could not be persisted; not recorded");
                return;
            }
        };
        send(&lane, id, workload_id, lease_id, event_type, payload);
    }

    /// Queues one attestation and waits for its outcome. Used by tests and
    /// tools; the Agent's own deploy and stop paths use `record`.
    pub async fn attest(
        &self,
        workload_id: &str,
        lease_id: u64,
        event_type: &str,
        payload: &[u8],
    ) -> Result<SignedEntry> {
        let encoded = encode_job(workload_id, lease_id, event_type, payload)?;
        let Some(lane) = self.admit(workload_id) else {
            return Err(anyhow!("attestation queue is full"));
        };
        let id = match self.signer.heads.push_pending(&encoded) {
            Ok(id) => id,
            Err(e) => {
                lane.queued.fetch_sub(1, Ordering::SeqCst);
                return Err(e);
            }
        };
        let (reply, outcome) = oneshot::channel();
        lane.jobs
            .send(Job {
                id,
                workload_id: workload_id.to_string(),
                lease_id,
                event_type: event_type.to_string(),
                payload: payload.to_vec(),
                reply: Some(reply),
            })
            .map_err(|_| anyhow!("attestation worker has stopped"))?;
        outcome
            .await
            .map_err(|_| anyhow!("attestation worker has stopped"))?
            .map_err(|e| anyhow!(e))
    }
}

/// Hands a persisted request to its lane's worker.
fn send(
    lane: &Lane,
    id: u64,
    workload_id: &str,
    lease_id: u64,
    event_type: &str,
    payload: Vec<u8>,
) {
    let job = Job {
        id,
        workload_id: workload_id.to_string(),
        lease_id,
        event_type: event_type.to_string(),
        payload,
        reply: None,
    };
    if lane.jobs.send(job).is_err() {
        error!(
            workload_id,
            "attestation worker has stopped; it stays pending until the next start"
        );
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

impl crate::specdelivery::RunningAttestor for ProviderEventEmitter {
    fn record_running(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
        self.record(workload_id, lease_id, "RUNNING", payload);
    }

    fn record_notice(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
        self.record(workload_id, lease_id, "NOTICE", payload);
    }
}

impl crate::termend::TermEndSink for ProviderEventEmitter {
    fn term_ended(&self, workload_id: &str, lease_id: u64) -> Result<()> {
        let payload =
            crate::attestation_payload::stopped(crate::attestation_payload::StopReason::LeaseEnded);
        let encoded = encode_job(workload_id, lease_id, "STOPPED", &payload)?;
        let Some(lane) = self.admit(workload_id) else {
            return Err(anyhow!("attestation queue is full"));
        };
        match self.signer.heads.push_term_end(workload_id, &encoded) {
            Ok(Some(id)) => {
                send(&lane, id, workload_id, lease_id, "STOPPED", payload);
                Ok(())
            }
            outcome => {
                lane.queued.fetch_sub(1, Ordering::SeqCst);
                outcome.map(|_no_mark| ())
            }
        }
    }
}

impl agent_chain::abandon::AbandonedSink for ProviderEventEmitter {
    /// ADR-039 Amendment 6: the lease did not start in time, so its subject is
    /// the scheduling record's commitment, written as `0x` and lowercase hex.
    /// The observer finds it from the tenant's spec (attestobserve.AbandonedSubject).
    fn abandoned(&self, lease_id: u64, workload_id_hash: [u8; 32]) {
        let subject = format!("0x{}", hex::encode(workload_id_hash));
        self.record(
            &subject,
            lease_id,
            "STOPPED",
            crate::attestation_payload::stopped(crate::attestation_payload::StopReason::Abandoned),
        );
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
        /// The next N submissions are stored by the Control Plane, but their
        /// answers are lost, so the Agent sees a failure.
        lose_answers: Mutex<usize>,
        /// Refuses permanently every entry of this subject, as the Control Plane would.
        refuse_subject: Mutex<Option<Vec<u8>>>,
        /// Refuses this subject for now (healable), as a lease not finalized yet would.
        park_subject: Mutex<Option<Vec<u8>>>,
        /// Refuses every entry of this event type, as a Control Plane that
        /// rejects a snapshot would.
        refuse_event_type: Mutex<Option<String>>,
        /// Refuses the next N submissions as healable, then accepts.
        park_next: Mutex<usize>,
        head_fail: Mutex<bool>,
        attempts: Mutex<usize>,
    }

    #[async_trait]
    impl ProviderHeadSource for RecordingSubmitter {
        async fn stored_head(&self, subject_id: &[u8]) -> Result<Option<sharedv1::EventEnvelope>> {
            if *self.head_fail.lock().unwrap() {
                anyhow::bail!("control plane unreachable");
            }
            Ok(self
                .sent
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|envelope| envelope.subject_id == subject_id)
                .cloned())
        }
    }

    #[async_trait]
    impl EventSubmitter for RecordingSubmitter {
        async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()> {
            *self.attempts.lock().unwrap() += 1;
            if *self.fail.lock().unwrap() {
                anyhow::bail!("control plane unreachable");
            }
            if self.refuse_subject.lock().unwrap().as_deref()
                == Some(envelope.subject_id.as_slice())
            {
                return Err(PermanentRefusal("sequence taken by another entry".into()).into());
            }
            if self.refuse_event_type.lock().unwrap().as_deref()
                == Some(envelope.event_type.as_str())
            {
                return Err(PermanentRefusal("event type refused".into()).into());
            }
            if self.park_subject.lock().unwrap().as_deref() == Some(envelope.subject_id.as_slice())
            {
                return Err(HealableRefusal("lease not finalized yet".into()).into());
            }
            {
                let mut next = self.park_next.lock().unwrap();
                if *next > 0 {
                    *next -= 1;
                    return Err(HealableRefusal("refused once".into()).into());
                }
            }
            self.sent.lock().unwrap().push(envelope);
            let mut lose = self.lose_answers.lock().unwrap();
            if *lose > 0 {
                *lose -= 1;
                anyhow::bail!("answer lost");
            }
            Ok(())
        }
    }

    type HeadMap = HashMap<(String, Vec<u8>), (u64, [u8; 32])>;
    type OutboxMap = HashMap<(String, Vec<u8>), Vec<u8>>;

    /// Keeps heads in memory. Can be told to fail reads.
    #[derive(Default)]
    struct MemoryHeads {
        heads: Mutex<HeadMap>,
        unreadable: Mutex<bool>,
        pending: Mutex<Vec<(u64, Vec<u8>)>>,
        outbox: Mutex<OutboxMap>,
        refused: Mutex<HashMap<(String, Vec<u8>), String>>,
        /// The next N head advances fail, as a crash or a full disk would.
        fail_advances: Mutex<usize>,
    }

    impl EventHeadStore for MemoryHeads {
        fn head(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<(u64, [u8; 32])>> {
            if *self.unreadable.lock().unwrap() {
                anyhow::bail!("stored head is corrupt");
            }
            Ok(self
                .heads
                .lock()
                .unwrap()
                .get(&(subject_type.to_string(), subject_id.to_vec()))
                .copied())
        }
        fn advance(
            &self,
            subject_type: &str,
            subject_id: &[u8],
            sequence: u64,
            event_id: [u8; 32],
        ) -> Result<()> {
            {
                let mut fail = self.fail_advances.lock().unwrap();
                if *fail > 0 {
                    *fail -= 1;
                    anyhow::bail!("head write failed");
                }
            }
            self.heads.lock().unwrap().insert(
                (subject_type.to_string(), subject_id.to_vec()),
                (sequence, event_id),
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
        fn adopt(
            &self,
            subject_type: &str,
            subject_id: &[u8],
            sequence: u64,
            event_id: [u8; 32],
        ) -> Result<()> {
            self.heads.lock().unwrap().insert(
                (subject_type.to_string(), subject_id.to_vec()),
                (sequence, event_id),
            );
            Ok(())
        }
        fn put_outbox(&self, subject_type: &str, subject_id: &[u8], record: &[u8]) -> Result<()> {
            self.outbox.lock().unwrap().insert(
                (subject_type.to_string(), subject_id.to_vec()),
                record.to_vec(),
            );
            Ok(())
        }
        fn outbox(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self
                .outbox
                .lock()
                .unwrap()
                .get(&(subject_type.to_string(), subject_id.to_vec()))
                .cloned())
        }
        fn clear_outbox(&self, subject_type: &str, subject_id: &[u8]) -> Result<()> {
            self.outbox
                .lock()
                .unwrap()
                .remove(&(subject_type.to_string(), subject_id.to_vec()));
            Ok(())
        }
        fn mark_refused(&self, subject_type: &str, subject_id: &[u8], reason: &str) -> Result<()> {
            self.refused.lock().unwrap().insert(
                (subject_type.to_string(), subject_id.to_vec()),
                reason.to_string(),
            );
            Ok(())
        }
        fn refused(&self, subject_type: &str, subject_id: &[u8]) -> Result<Option<String>> {
            Ok(self
                .refused
                .lock()
                .unwrap()
                .get(&(subject_type.to_string(), subject_id.to_vec()))
                .cloned())
        }
    }

    /// Anchors every lease at one fixed block, or refuses when told to.
    struct FixedAnchors {
        refuse: bool,
    }

    /// Anchors every lease except one, which is not on chain.
    struct OneLeaseMissing(u64);

    #[async_trait]
    impl LeaseAnchorSource for OneLeaseMissing {
        async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor> {
            if lease_id == self.0 {
                return Err(HealableRefusal("lease is not on chain yet".into()).into());
            }
            Ok(ChainAnchor {
                lease_id,
                block_hash: [7u8; 32],
            })
        }
    }

    #[async_trait]
    impl LeaseAnchorSource for FixedAnchors {
        async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor> {
            if self.refuse {
                return Err(HealableRefusal("lease not on chain".into()).into());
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
        emitter_signed_by(0x42, submitter, heads, anchors)
    }

    /// Starts one attestation in the background, so a test can watch it
    /// while the Control Plane is failing.
    fn spawn_attest(
        emitter: &Arc<ProviderEventEmitter>,
        event_type: &'static str,
    ) -> tokio::task::JoinHandle<Result<SignedEntry>> {
        spawn_attest_for(emitter, "w1", event_type)
    }

    fn spawn_attest_for(
        emitter: &Arc<ProviderEventEmitter>,
        workload: &'static str,
        event_type: &'static str,
    ) -> tokio::task::JoinHandle<Result<SignedEntry>> {
        let emitter = Arc::clone(emitter);
        tokio::spawn(async move { emitter.attest(workload, 9, event_type, b"{}").await })
    }

    fn emitter_signed_by(
        seed: u8,
        submitter: Arc<RecordingSubmitter>,
        heads: Arc<dyn EventHeadStore>,
        anchors: Arc<dyn LeaseAnchorSource>,
    ) -> ProviderEventEmitter {
        ProviderEventEmitter::with_settings(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[seed; 32]))),
            "provider-a".to_string(),
            submitter.clone(),
            heads,
            anchors,
            submitter,
            fast_settings(),
        )
    }

    /// Retries fast, so a test that exhausts its retries finishes at once.
    fn fast_settings() -> EmitterSettings {
        EmitterSettings {
            park_delays: vec![Duration::from_millis(5)],
            retry_delays: vec![Duration::from_millis(1); 3],
            queue_limit: DEFAULT_QUEUE_LIMIT,
            snapshot_policy: None,
        }
    }

    fn emitter(submitter: Arc<RecordingSubmitter>) -> ProviderEventEmitter {
        emitter_with(
            submitter,
            Arc::new(MemoryHeads::default()),
            Arc::new(FixedAnchors { refuse: false }),
        )
    }

    fn emitter_with_snapshots(
        submitter: Arc<RecordingSubmitter>,
        policy: Option<agent_core::provider_snapshot::SnapshotPolicy>,
    ) -> ProviderEventEmitter {
        emitter_with_snapshots_on(
            submitter,
            Arc::new(MemoryHeads::default()),
            Arc::new(FixedAnchors { refuse: false }),
            policy,
        )
    }

    fn emitter_with_snapshots_on(
        submitter: Arc<RecordingSubmitter>,
        heads: Arc<dyn EventHeadStore>,
        anchors: Arc<dyn LeaseAnchorSource>,
        policy: Option<agent_core::provider_snapshot::SnapshotPolicy>,
    ) -> ProviderEventEmitter {
        ProviderEventEmitter::with_settings(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42; 32]))),
            "provider-a".to_string(),
            submitter.clone(),
            heads,
            anchors,
            submitter,
            EmitterSettings {
                snapshot_policy: policy,
                ..fast_settings()
            },
        )
    }

    /// Moves on every call, as the finalized head does between two entries.
    #[derive(Default)]
    struct MovingAnchors {
        calls: Mutex<u8>,
    }

    #[async_trait]
    impl LeaseAnchorSource for MovingAnchors {
        async fn anchor_for_lease(&self, lease_id: u64) -> Result<ChainAnchor> {
            let mut calls = self.calls.lock().unwrap();
            *calls = calls.wrapping_add(1);
            Ok(ChainAnchor {
                lease_id,
                block_hash: [*calls; 32],
            })
        }
    }

    /// SN1: a snapshot carries the anchor the Control Plane holds for the entry
    /// it covers, even when the finalized anchor has moved since.
    #[tokio::test]
    async fn a_snapshot_reuses_the_anchor_of_the_entry_it_covers() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let policy = agent_core::provider_snapshot::SnapshotPolicy::new(2).unwrap();
        let emitter = Arc::new(emitter_with_snapshots_on(
            submitter.clone(),
            Arc::new(MemoryHeads::default()),
            Arc::new(MovingAnchors::default()),
            Some(policy),
        ));
        spawn_attest(&emitter, "RUNNING").await.unwrap().unwrap();
        spawn_attest(&emitter, "STOPPED").await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while submitter.sent.lock().unwrap().len() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the snapshot was sent");
        let sent = submitter.sent.lock().unwrap().clone();
        assert_ne!(
            sent[0].chain_anchor, sent[1].chain_anchor,
            "the test anchors must move between entries"
        );
        assert_eq!(sent[2].event_type, "SNAPSHOT");
        assert_eq!(sent[2].chain_anchor, sent[1].chain_anchor);
    }

    /// SN4: a snapshot refused after it was signed is an entry like any other:
    /// it is kept in the outbox and resent unchanged. The next entry never takes
    /// its sequence.
    #[tokio::test]
    async fn a_snapshot_refused_after_signing_keeps_its_sequence() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.refuse_event_type.lock().unwrap() = Some("SNAPSHOT".to_string());
        let heads = Arc::new(MemoryHeads::default());
        let policy = agent_core::provider_snapshot::SnapshotPolicy::new(2).unwrap();
        let emitter = Arc::new(emitter_with_snapshots_on(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
            Some(policy),
        ));
        spawn_attest(&emitter, "RUNNING").await.unwrap().unwrap();
        spawn_attest(&emitter, "STOPPED").await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while *submitter.attempts.lock().unwrap() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the snapshot was attempted");
        assert!(
            heads
                .outbox(PROVIDER_ATTESTED, b"provider-a:w1")
                .unwrap()
                .is_some(),
            "the signed snapshot stays in the outbox"
        );

        // The Control Plane accepts it now: the same bytes go, and the next
        // entry takes the sequence after the snapshot.
        *submitter.refuse_event_type.lock().unwrap() = None;
        tokio::time::timeout(Duration::from_secs(5), spawn_attest(&emitter, "RUNNING"))
            .await
            .expect("the parked workload is retried and lands")
            .unwrap()
            .unwrap();

        let sent = submitter.sent.lock().unwrap().clone();
        let at_three: Vec<&str> = sent
            .iter()
            .filter(|e| e.sequence == 3)
            .map(|e| e.event_type.as_str())
            .collect();
        assert_eq!(
            at_three,
            vec!["SNAPSHOT"],
            "one entry at sequence 3, the snapshot"
        );
        assert_eq!(sent.last().unwrap().sequence, 4);
        assert_eq!(sent.last().unwrap().event_type, "RUNNING");
    }

    /// SN2: a snapshot with no known anchor for the entry it covers is dropped
    /// before it is signed. The workload is not stopped, and its next entry goes on.
    #[tokio::test]
    async fn an_unsigned_snapshot_is_dropped_and_the_workload_goes_on() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let first = emitter_with_snapshots_on(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
            None,
        );
        first.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        // A restarted emitter knows no anchor for the entry at sequence 1.
        let restarted = emitter_with_snapshots_on(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
            None,
        );
        restarted.record("w1", 9, "SNAPSHOT", Vec::new());
        let next = restarted.attest("w1", 9, "STOPPED", b"{}").await.unwrap();

        let _ = next;
        assert!(heads
            .refused(PROVIDER_ATTESTED, b"provider-a:w1")
            .unwrap()
            .is_none());
        assert!(
            heads.pending().unwrap().is_empty(),
            "the dropped snapshot leaves no record"
        );
        let sent = submitter.sent.lock().unwrap();
        assert!(sent.iter().all(|e| e.event_type != "SNAPSHOT"));
        let last = sent.last().expect("the next entry was sent");
        assert_eq!((last.event_type.as_str(), last.sequence), ("STOPPED", 2));
    }

    /// SN13: the snapshot payloads the Control Plane's fixture holds decode and
    /// encode back to the same bytes. The fixture is the Agent's own output, so a
    /// change of encoding here fails this test, not only a Go test on a stale file.
    #[test]
    fn the_control_plane_fixture_payloads_round_trip_through_the_agent_encoding() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../control-plane/internal/eventlog/testdata/agent_snapshot_chain.json"
        );
        let raw = std::fs::read_to_string(path).expect("the Control Plane fixture is present");
        let entries: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        let mut snapshots = 0;
        for entry in &entries {
            if entry["event_type"] != "SNAPSHOT" {
                continue;
            }
            snapshots += 1;
            let payload = hex::decode(entry["payload"].as_str().unwrap()).unwrap();
            let decoded = agent_core::provider_snapshot::decode_payload(&payload).unwrap();
            let encoded = agent_core::provider_snapshot::encode_payload(&decoded).unwrap();
            assert_eq!(
                encoded, payload,
                "the payload must re-encode to the same bytes"
            );
        }
        assert!(snapshots >= 1, "the fixture holds a snapshot");
    }

    /// Writes the Agent's own signed chain, a RUNNING, a STOPPED and the snapshot
    /// after them, to the file named by OPENINFRA_WRITE_SNAPSHOT_FIXTURE. The
    /// Control Plane's test reads that file and checks these exact bytes, so a
    /// Go/Rust disagreement on the snapshot fails there. Not run by default:
    /// regenerate with
    /// `OPENINFRA_WRITE_SNAPSHOT_FIXTURE=<control-plane>/internal/eventlog/testdata/agent_snapshot_chain.json cargo test -p agent-api write_snapshot_fixture`.
    #[tokio::test]
    async fn write_snapshot_fixture() {
        let Some(path) = std::env::var_os("OPENINFRA_WRITE_SNAPSHOT_FIXTURE") else {
            return;
        };
        let submitter = Arc::new(RecordingSubmitter::default());
        let policy = agent_core::provider_snapshot::SnapshotPolicy::new(2).unwrap();
        let emitter = Arc::new(emitter_with_snapshots_on(
            submitter.clone(),
            Arc::new(MemoryHeads::default()),
            Arc::new(MovingAnchors::default()),
            Some(policy),
        ));
        spawn_attest(&emitter, "RUNNING").await.unwrap().unwrap();
        spawn_attest(&emitter, "STOPPED").await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while submitter.sent.lock().unwrap().len() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the snapshot was sent");
        let entries: Vec<serde_json::Value> = submitter
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|e| {
                serde_json::json!({
                    "event_id": e.event_id,
                    "subject_type": e.subject_type,
                    "subject_id": hex::encode(&e.subject_id),
                    "sequence": e.sequence,
                    "event_type": e.event_type,
                    "prev_event_hash": hex::encode(&e.prev_event_hash),
                    "payload": hex::encode(&e.payload),
                    "payload_hash": hex::encode(&e.payload_hash),
                    "chain_anchor": e.chain_anchor.as_ref().map(|a| serde_json::json!({
                        "lease_id": a.lease_id,
                        "block_hash": hex::encode(&a.block_hash),
                    })),
                    "signer_public_key": hex::encode(&e.signer_public_key),
                    "signature": hex::encode(&e.signature_bytes),
                })
            })
            .collect();
        std::fs::write(path, serde_json::to_string_pretty(&entries).unwrap() + "\n").unwrap();
    }

    /// SN11: a snapshot that was parked and then accepted finishes like any
    /// other entry, so the next snapshot is queued when its interval is due.
    #[tokio::test]
    async fn a_parked_snapshot_that_lands_lets_the_next_one_be_queued() {
        let submitter = Arc::new(RecordingSubmitter::default());
        // The Control Plane refuses snapshots, so the first one parks. It is set
        // before any entry, so the snapshot is refused on its first attempt, not
        // after it has already landed (SN12).
        *submitter.refuse_event_type.lock().unwrap() = Some("SNAPSHOT".to_string());
        let policy = agent_core::provider_snapshot::SnapshotPolicy::new(2).unwrap();
        let emitter = Arc::new(emitter_with_snapshots(submitter.clone(), Some(policy)));
        spawn_attest(&emitter, "RUNNING").await.unwrap().unwrap();
        spawn_attest(&emitter, "STOPPED").await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while *submitter.attempts.lock().unwrap() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the snapshot was attempted and parked");
        // The Control Plane accepts snapshots now: the parked one lands.
        *submitter.refuse_event_type.lock().unwrap() = None;
        tokio::time::timeout(Duration::from_secs(5), async {
            while submitter.sent.lock().unwrap().len() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the parked snapshot landed");
        spawn_attest(&emitter, "RUNNING").await.unwrap().unwrap();
        spawn_attest(&emitter, "STOPPED").await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while submitter.sent.lock().unwrap().len() < 6 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the next snapshot was queued after the parked one landed");
        let sent = submitter.sent.lock().unwrap().clone();
        assert_eq!(sent[5].event_type, "SNAPSHOT");
        assert_eq!(sent[5].sequence, 6);
    }

    /// ADR-039 Amendment 2: with snapshots on, one is queued once the interval
    /// of entries has been accepted, and it covers the entry just before it.
    #[tokio::test]
    async fn a_snapshot_follows_each_interval_when_emission_is_on() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let policy = agent_core::provider_snapshot::SnapshotPolicy::new(2).unwrap();
        let emitter = Arc::new(emitter_with_snapshots(submitter.clone(), Some(policy)));
        spawn_attest(&emitter, "RUNNING").await.unwrap().unwrap();
        spawn_attest(&emitter, "STOPPED").await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while submitter.sent.lock().unwrap().len() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the snapshot was sent");
        let sent = submitter.sent.lock().unwrap().clone();
        assert_eq!(sent[2].event_type, "SNAPSHOT");
        assert_eq!(sent[2].sequence, 3);
        let payload = agent_core::provider_snapshot::decode_payload(&sent[2].payload).unwrap();
        assert_eq!(payload.covered_sequence, 2);
        assert_eq!(payload.anchor_sequence, 2);
        assert_eq!(payload.covered_event_id, sent[1].event_id);
    }

    /// With emission off (the default), the same entries send no snapshot.
    #[tokio::test]
    async fn no_snapshot_is_sent_when_emission_is_off() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let emitter = Arc::new(emitter_with_snapshots(submitter.clone(), None));
        spawn_attest(&emitter, "RUNNING").await.unwrap().unwrap();
        spawn_attest(&emitter, "STOPPED").await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().all(|e| e.event_type != "SNAPSHOT"));
    }

    /// EA8: one refusal from the Control Plane parks the subject and retries it
    /// by itself, after a delay. It never stops the subject for good.
    #[tokio::test]
    async fn a_parked_subject_retries_by_itself_and_lands() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.park_next.lock().unwrap() = 1;
        let emitter = Arc::new(emitter(submitter.clone()));
        let entry = tokio::time::timeout(
            Duration::from_secs(5),
            emitter.attest("w1", 9, "RUNNING", b"{}"),
        )
        .await
        .expect("the parked subject retried in time")
        .expect("the retry is accepted");
        assert_eq!(submitter.sent.lock().unwrap().len(), 1);
        let _ = entry;
    }

    /// EA9b: past the per-subject cap a request is refused at once, and the
    /// others of that subject keep their place. 70 requests for a parked
    /// subject: 64 wait, 6 are refused.
    #[tokio::test]
    async fn a_parked_subject_refuses_requests_past_its_cap() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.park_subject.lock().unwrap() = Some(b"provider-a:w1".to_vec());
        let emitter = Arc::new(emitter(submitter.clone()));
        let handles: Vec<_> = (0..70)
            .map(|_| {
                let emitter = Arc::clone(&emitter);
                tokio::spawn(async move { emitter.attest("w1", 9, "RUNNING", b"{}").await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let refused = handles.iter().filter(|h| h.is_finished()).count();
        assert_eq!(
            refused,
            70 - PER_SUBJECT_CAP,
            "requests past the cap are refused at once"
        );
        for h in handles.iter().filter(|h| h.is_finished()) {
            assert!(h.is_finished());
        }
        for h in handles {
            h.abort();
        }
    }

    /// EA14: one rejected submit parks the subject. It is not a durable stop.
    #[tokio::test]
    async fn one_rejected_submit_parks_the_subject_and_does_not_stop_it() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.refuse_subject.lock().unwrap() = Some(b"provider-a:w1".to_vec());
        let heads = Arc::new(MemoryHeads::default());
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let job = spawn_attest(&emitter, "RUNNING");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !job.is_finished(),
            "the subject waits; it is not answered as stopped"
        );
        assert!(
            heads
                .refused(PROVIDER_ATTESTED, b"provider-a:w1")
                .unwrap()
                .is_none(),
            "no durable stop from one submit answer"
        );
        job.abort();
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
        let heads = Arc::new(MemoryHeads::default());
        *submitter.fail.lock().unwrap() = true;
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let first = spawn_attest(&emitter, "RUNNING");
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Nothing was accepted, so the head did not move.
        assert_eq!(
            heads.head(PROVIDER_ATTESTED, b"provider-a:w1").unwrap(),
            None
        );
        assert!(submitter.sent.lock().unwrap().is_empty());

        // The outage ends. The same entry at sequence 1 is accepted, then the next at 2.
        *submitter.fail.lock().unwrap() = false;
        first.await.unwrap().unwrap();
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent[0].sequence, 1);
        assert_eq!(sent[1].sequence, 2);
    }
    #[tokio::test]
    async fn outage_between_deploy_and_stop_sends_neither_out_of_order() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        *submitter.fail.lock().unwrap() = true;
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let deploy = spawn_attest(&emitter, "RUNNING");
        let stop = spawn_attest(&emitter, "STOPPED");
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Nothing is accepted, and the stop is not signed ahead of the deploy.
        assert!(submitter.sent.lock().unwrap().is_empty());
        assert_eq!(
            heads.head(PROVIDER_ATTESTED, b"provider-a:w1").unwrap(),
            None
        );
        assert_eq!(heads.pending.lock().unwrap().len(), 2);

        *submitter.fail.lock().unwrap() = false;
        deploy.await.unwrap().unwrap();
        stop.await.unwrap().unwrap();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(
            (sent[0].sequence, sent[0].event_type.as_str()),
            (1, "RUNNING")
        );
        assert_eq!(
            (sent[1].sequence, sent[1].event_type.as_str()),
            (2, "STOPPED")
        );
    }
    #[tokio::test]
    async fn a_lost_answer_is_resent_with_the_same_bytes() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.lose_answers.lock().unwrap() = 1;
        let emitter = emitter(submitter.clone());
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        emitter.attest("w1", 9, "STOPPED", b"{}").await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        // The Control Plane stored the first envelope, and the Agent sent the
        // same bytes again, so the Control Plane sees an identical duplicate.
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0], sent[1]);
        assert_eq!(sent[2].sequence, 2);
    }

    #[tokio::test]
    async fn a_crash_after_acceptance_resends_and_advances_once() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        *heads.fail_advances.lock().unwrap() = 1;
        let emitter = emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        emitter.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        emitter.attest("w1", 9, "STOPPED", b"{}").await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(
            sent[0], sent[1],
            "the accepted entry was sent again unchanged"
        );
        assert_eq!(sent[2].sequence, 2);
        assert_eq!(
            heads
                .head(PROVIDER_ATTESTED, b"provider-a:w1")
                .unwrap()
                .unwrap()
                .0,
            2
        );
    }

    #[tokio::test]
    async fn a_restored_disk_adopts_the_control_plane_head_and_continues() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let anchors = Arc::new(FixedAnchors { refuse: false });
        let before = emitter_with(
            submitter.clone(),
            Arc::new(MemoryHeads::default()),
            anchors.clone(),
        );
        before.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        before.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        before.attest("w1", 9, "STOPPED", b"{}").await.unwrap();

        // The disk is restored with no head at all.
        let heads = Arc::new(MemoryHeads::default());
        let restored = emitter_with(submitter.clone(), heads.clone(), anchors);
        restored.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(
            sent.last().unwrap().sequence,
            4,
            "continues after the stored head"
        );
        assert_eq!(
            heads
                .head(PROVIDER_ATTESTED, b"provider-a:w1")
                .unwrap()
                .unwrap()
                .0,
            4
        );
    }

    /// The identity after a rotation: the key in force, and the keys it replaced.
    struct Rotated {
        current: SeedIdentity,
        retired: Vec<[u8; 32]>,
    }

    #[async_trait]
    impl IdentityManager for Rotated {
        async fn get_public_key(&self) -> Result<String, IdentityError> {
            self.current.get_public_key().await
        }
        async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
            self.current.sign(message).await
        }
        async fn verify(
            &self,
            message: &[u8],
            signature: &[u8],
            public_key: &[u8],
        ) -> Result<bool, IdentityError> {
            self.current.verify(message, signature, public_key).await
        }
        async fn retired_public_keys(&self) -> Result<Vec<[u8; 32]>, IdentityError> {
            Ok(self.retired.clone())
        }
    }

    fn public_key_of(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    fn emitter_rotated(
        old: u8,
        new: u8,
        submitter: Arc<RecordingSubmitter>,
        heads: Arc<dyn EventHeadStore>,
        anchors: Arc<dyn LeaseAnchorSource>,
    ) -> ProviderEventEmitter {
        ProviderEventEmitter::with_settings(
            Arc::new(Rotated {
                current: SeedIdentity(SigningKey::from_bytes(&[new; 32])),
                retired: vec![public_key_of(old)],
            }),
            "provider-a".to_string(),
            submitter.clone(),
            heads,
            anchors,
            submitter,
            fast_settings(),
        )
    }

    /// (#793): the Control Plane holds an entry signed by the key this Agent replaced. The next
    /// entry is continued from it, and signed by the key in force.
    #[tokio::test]
    async fn an_entry_signed_by_a_replaced_key_is_continued_by_the_key_in_force() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let anchors = Arc::new(FixedAnchors { refuse: false });
        // The rotated Agent keeps the local store it had: an empty one would park the head.
        let heads = Arc::new(MemoryHeads::default());
        let before = emitter_signed_by(0x61, submitter.clone(), heads.clone(), anchors.clone());
        before.attest("w1", 9, "RUNNING", b"{}").await.unwrap();

        let after = Arc::new(emitter_rotated(
            0x61,
            0x62,
            submitter.clone(),
            heads,
            anchors,
        ));
        let job = spawn_attest(&after, "STOPPED");
        tokio::time::sleep(Duration::from_millis(150)).await;
        job.abort();

        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 2, "the next entry is sent");
        assert_eq!(sent[1].sequence, 2);
        assert_eq!(
            signed_from_envelope(&sent[1]).unwrap().signer_public_key,
            public_key_of(0x62),
            "signed by the key in force"
        );
    }

    /// (#793): an entry that was signed by a replaced key and not yet accepted is signed again by the
    /// key in force before it is sent. Its id, sequence and chain position stay the same.
    #[tokio::test]
    async fn an_unaccepted_entry_of_a_replaced_key_is_signed_again_before_it_is_sent() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let subject = b"provider-a:w1".to_vec();
        // The state a rotation leaves behind: the job is pending, and its outbox entry is signed by the
        // key that was replaced. The Control Plane has not accepted it.
        let job_id = heads
            .push_pending(&encode_job("w1", 9, "RUNNING", b"{}").unwrap())
            .unwrap();
        let replaced = SeedIdentity(SigningKey::from_bytes(&[0x71; 32]));
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: &subject,
            sequence: 1,
            prev_event_hash: [0; 32],
            event_type: "RUNNING",
            payload: b"{}",
            chain_anchor: None,
        };
        let signed = sign_entry(&replaced, &fields).await.unwrap();
        let envelope = envelope_for(&signed, &fields, now_timestamp());
        heads
            .put_outbox(
                PROVIDER_ATTESTED,
                &subject,
                &outbox_record(job_id, &envelope),
            )
            .unwrap();

        let _after = emitter_rotated(
            0x71,
            0x72,
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;

        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "the pending entry is sent at the next start");
        assert_eq!(sent[0].sequence, 1);
        assert_eq!(sent[0].event_id, envelope.event_id, "same entry, same id");
        assert_eq!(
            signed_from_envelope(&sent[0]).unwrap().signer_public_key,
            public_key_of(0x72),
            "re-signed by the key in force"
        );
    }

    /// (#793): the Control Plane already holds an outbox entry, its answer having been lost. After a
    /// rotation the entry is accepted and is not sent again.
    #[tokio::test]
    async fn an_entry_the_control_plane_holds_is_not_sent_again_after_a_rotation() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let anchors = Arc::new(FixedAnchors { refuse: false });
        let before = emitter_signed_by(
            0x91,
            submitter.clone(),
            Arc::new(MemoryHeads::default()),
            anchors.clone(),
        );
        before.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        drop(before);
        let held = submitter.sent.lock().unwrap()[0].clone();

        let heads = Arc::new(MemoryHeads::default());
        let subject = b"provider-a:w1".to_vec();
        let job_id = heads
            .push_pending(&encode_job("w1", 9, "RUNNING", b"{}").unwrap())
            .unwrap();
        heads
            .put_outbox(PROVIDER_ATTESTED, &subject, &outbox_record(job_id, &held))
            .unwrap();
        let _after = emitter_rotated(0x91, 0x92, submitter.clone(), heads.clone(), anchors);
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(submitter.sent.lock().unwrap().len(), 1, "not sent again");
        assert_eq!(
            heads.head(PROVIDER_ATTESTED, &subject).unwrap(),
            Some((1, envelope_position(&held).unwrap().1)),
            "the head advances to the entry the Control Plane holds"
        );
    }

    /// (#793): a replaced key, stolen, signs entry 2 on the Control Plane. The rotated Agent, whose
    /// local head is 1, does not continue from it.
    #[tokio::test]
    async fn a_head_of_a_replaced_key_ahead_of_the_local_head_is_not_continued() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let anchors = Arc::new(FixedAnchors { refuse: false });
        let agent_heads = Arc::new(MemoryHeads::default());
        let agent = emitter_signed_by(
            0xa1,
            submitter.clone(),
            agent_heads.clone(),
            anchors.clone(),
        );
        agent.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        drop(agent);
        let (_, first_id) = envelope_position(&submitter.sent.lock().unwrap()[0]).unwrap();

        let thief_heads = Arc::new(MemoryHeads::default());
        thief_heads
            .adopt(PROVIDER_ATTESTED, b"provider-a:w1", 1, first_id)
            .unwrap();
        let thief = emitter_signed_by(0xa1, submitter.clone(), thief_heads, anchors.clone());
        thief.attest("w1", 9, "STOPPED", b"{}").await.unwrap();
        drop(thief);
        assert_eq!(submitter.sent.lock().unwrap().len(), 2);

        let after = Arc::new(emitter_rotated(
            0xa1,
            0xa2,
            submitter.clone(),
            agent_heads,
            anchors,
        ));
        let job = spawn_attest(&after, "NEXT");
        tokio::time::sleep(Duration::from_millis(150)).await;
        job.abort();
        assert_eq!(
            submitter.sent.lock().unwrap().len(),
            2,
            "nothing is signed on top of the entry of the replaced key"
        );
    }

    /// (#793): an entry signed again takes a fresh anchor, not the one of before the rotation.
    #[tokio::test]
    async fn an_entry_signed_again_takes_a_fresh_anchor() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let subject = b"provider-a:w1".to_vec();
        let job_id = heads
            .push_pending(&encode_job("w1", 9, "RUNNING", b"{}").unwrap())
            .unwrap();
        let replaced = SeedIdentity(SigningKey::from_bytes(&[0xb1; 32]));
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: &subject,
            sequence: 1,
            prev_event_hash: [0; 32],
            event_type: "RUNNING",
            payload: b"{}",
            chain_anchor: Some(ChainAnchor {
                lease_id: 9,
                block_hash: [1; 32],
            }),
        };
        let signed = sign_entry(&replaced, &fields).await.unwrap();
        let envelope = envelope_for(&signed, &fields, now_timestamp());
        heads
            .put_outbox(
                PROVIDER_ATTESTED,
                &subject,
                &outbox_record(job_id, &envelope),
            )
            .unwrap();

        let _after = emitter_rotated(
            0xb1,
            0xb2,
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;

        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let anchor = sent[0].chain_anchor.as_ref().expect("an anchor");
        assert_eq!(
            anchor.block_hash.as_slice(),
            &[7u8; 32][..],
            "a fresh anchor"
        );
        assert_eq!(
            signed_from_envelope(&sent[0]).unwrap().signer_public_key,
            public_key_of(0xb2)
        );
    }

    #[tokio::test]
    async fn a_head_this_agent_did_not_sign_is_never_continued() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let anchors = Arc::new(FixedAnchors { refuse: false });
        let other = emitter_signed_by(
            0x43,
            submitter.clone(),
            Arc::new(MemoryHeads::default()),
            anchors.clone(),
        );
        other.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        let sent_before = submitter.sent.lock().unwrap().len();

        let heads = Arc::new(MemoryHeads::default());
        let emitter = Arc::new(emitter_with(submitter.clone(), heads.clone(), anchors));
        // EA8: a head this Agent did not sign parks the subject. It is not a
        // durable stop, and it is not answered until it is continued properly.
        let job = spawn_attest(&emitter, "RUNNING");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            submitter.sent.lock().unwrap().len(),
            sent_before,
            "nothing new is sent"
        );
        assert_eq!(
            heads.head(PROVIDER_ATTESTED, b"provider-a:w1").unwrap(),
            None
        );
        assert!(
            heads
                .refused(PROVIDER_ATTESTED, b"provider-a:w1")
                .unwrap()
                .is_none(),
            "a parked subject is not stopped for good"
        );
        job.abort();
    }

    #[tokio::test]
    async fn with_no_local_head_an_unreachable_control_plane_leaves_the_entry_unsigned() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.head_fail.lock().unwrap() = true;
        let heads = Arc::new(MemoryHeads::default());
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let job = spawn_attest(&emitter, "RUNNING");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(heads
            .outbox(PROVIDER_ATTESTED, b"provider-a:w1")
            .unwrap()
            .is_none());
        assert!(submitter.sent.lock().unwrap().is_empty());

        *submitter.head_fail.lock().unwrap() = false;
        job.await.unwrap().unwrap();
        assert_eq!(submitter.sent.lock().unwrap()[0].sequence, 1);
    }
    #[tokio::test]
    async fn with_a_local_head_an_unreachable_control_plane_waits_before_signing() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let first = emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        first.attest("w1", 9, "RUNNING", b"{}").await.unwrap();
        drop(first);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A restart has a local head but has not read the Control Plane's head
        // in this run. Until that read answers, nothing new is signed.
        *submitter.head_fail.lock().unwrap() = true;
        let restarted = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let next = spawn_attest(&restarted, "STOPPED");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!next.is_finished());
        assert_eq!(submitter.sent.lock().unwrap().len(), 1);

        *submitter.head_fail.lock().unwrap() = false;
        next.await.unwrap().unwrap();
        assert_eq!(submitter.sent.lock().unwrap()[1].sequence, 2);
    }

    #[tokio::test]
    async fn a_full_queue_refuses_new_requests_and_keeps_the_pending_ones() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.fail.lock().unwrap() = true;
        let heads = Arc::new(MemoryHeads::default());
        let emitter = ProviderEventEmitter::with_settings(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
            "provider-a".to_string(),
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
            submitter.clone(),
            EmitterSettings {
                park_delays: vec![],
                retry_delays: vec![],
                queue_limit: 2,
                snapshot_policy: None,
            },
        );
        emitter.record("w1", 9, "RUNNING", b"{}".to_vec());
        emitter.record("w2", 9, "RUNNING", b"{}".to_vec());
        emitter.record("w3", 9, "RUNNING", b"{}".to_vec());
        assert_eq!(heads.pending.lock().unwrap().len(), 2);
    }

    /// Two Portals: the workloads named `b-` are Portal B's, which takes its
    /// entries and never answers.
    struct SilentSecondPortal(Arc<RecordingSubmitter>);

    #[async_trait]
    impl EventSubmitter for SilentSecondPortal {
        async fn submit(&self, envelope: sharedv1::EventEnvelope) -> Result<()> {
            if self.lane(&envelope.subject_id) == Some([2u8; 32]) {
                std::future::pending::<()>().await;
            }
            self.0.submit(envelope).await
        }

        fn lane(&self, subject_id: &[u8]) -> Option<[u8; 32]> {
            let second = subject_id.starts_with(b"provider-a:b-");
            Some(if second { [2u8; 32] } else { [1u8; 32] })
        }
    }

    /// ADR-064 Amendment 2: a Portal that holds its own entries holds nobody
    /// else's, neither in the worker nor in the pending queue.
    #[tokio::test]
    async fn a_portal_that_does_not_answer_holds_its_own_entries_only() {
        let recorded = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let emitter = ProviderEventEmitter::with_settings(
            Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
            "provider-a".to_string(),
            Arc::new(SilentSecondPortal(recorded.clone())),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
            recorded.clone(),
            EmitterSettings {
                park_delays: vec![],
                retry_delays: vec![],
                queue_limit: 2,
                snapshot_policy: None,
            },
        );
        for workload in ["b-1", "b-2", "b-3"] {
            emitter.record(workload, 9, "RUNNING", b"{}".to_vec());
        }
        assert_eq!(
            heads.pending.lock().unwrap().len(),
            2,
            "B's places are full"
        );
        for workload in ["a-1", "a-2", "a-3"] {
            tokio::time::timeout(
                Duration::from_secs(5),
                emitter.attest(workload, 9, "RUNNING", b"{}"),
            )
            .await
            .expect("Portal A's entry does not wait for Portal B")
            .unwrap();
        }
        assert_eq!(recorded.sent.lock().unwrap().len(), 3);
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
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: true }),
        ));
        // A lease not on chain yet is a healable refusal (EA7): nothing is
        // signed or sent, the subject parks, and no stop is recorded.
        let attempt = spawn_attest(&emitter, "RUNNING");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!attempt.is_finished());
        assert!(submitter.sent.lock().unwrap().is_empty());
        assert!(heads.heads.lock().unwrap().is_empty());
        assert!(heads.outbox.lock().unwrap().is_empty());
        assert!(heads
            .refused(PROVIDER_ATTESTED, b"provider-a:w1")
            .unwrap()
            .is_none());
        attempt.abort();
    }

    #[tokio::test]
    async fn a_rejected_submit_parks_its_subject_and_not_the_others() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.refuse_subject.lock().unwrap() = Some(b"provider-a:w1".to_vec());
        let heads = Arc::new(MemoryHeads::default());
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        // EA14: one rejected answer parks w1. It is not answered as a stop.
        let parked = spawn_attest(&emitter, "RUNNING");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !parked.is_finished(),
            "w1 waits; one answer does not stop it"
        );
        assert!(heads
            .refused(PROVIDER_ATTESTED, b"provider-a:w1")
            .unwrap()
            .is_none());
        // Another workload of the same Agent is not held back.
        emitter.attest("w2", 9, "RUNNING", b"{}").await.unwrap();
        assert_eq!(
            submitter.sent.lock().unwrap().last().unwrap().subject_id,
            b"provider-a:w2".to_vec()
        );
        parked.abort();
    }

    /// EA14: a rejected submit survives a restart as a parked, retried entry,
    /// not as a stop. Once the Control Plane accepts, the next request lands.
    #[tokio::test]
    async fn a_rejected_submit_survives_a_restart_and_is_retried() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.refuse_subject.lock().unwrap() = Some(b"provider-a:w1".to_vec());
        let heads = Arc::new(MemoryHeads::default());
        let first = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let job = spawn_attest(&first, "RUNNING");
        tokio::time::sleep(Duration::from_millis(50)).await;
        job.abort();
        drop(first);
        tokio::time::sleep(Duration::from_millis(50)).await;

        *submitter.refuse_subject.lock().unwrap() = None;
        let restarted = emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        restarted
            .attest("w1", 9, "STOPPED", b"{}")
            .await
            .expect("the Control Plane accepts after the restart: the subject is not stopped");
    }

    /// EA14b: a stored entry whose send was lost meets, on the resend, a
    /// different entry this Agent signed at the same sequence. The resend
    /// must not go out; the subject stops for good.
    #[tokio::test]
    async fn a_resend_that_meets_a_fork_stops_the_subject() {
        let subject = b"provider-a:w1".to_vec();
        let heads = Arc::new(MemoryHeads::default());
        let lost = Arc::new(RecordingSubmitter::default());
        *lost.fail.lock().unwrap() = true;
        let first = Arc::new(emitter_with(
            lost.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let job = spawn_attest(&first, "RUNNING");
        tokio::time::sleep(Duration::from_millis(50)).await;
        job.abort();
        drop(first);

        let cp = Arc::new(RecordingSubmitter::default());
        let other = emitter_with(
            cp.clone(),
            Arc::new(MemoryHeads::default()),
            Arc::new(FixedAnchors { refuse: false }),
        );
        other.attest("w1", 9, "STOPPED", b"{}").await.unwrap();

        let restarted = emitter_with(
            cp.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        );
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            restarted.attest("w1", 9, "RUNNING", b"{}"),
        )
        .await
        .expect("the resend meets the fork in time");
        assert!(result.is_err(), "a fork at the stored sequence must refuse");
        assert!(
            heads
                .refused(PROVIDER_ATTESTED, &subject)
                .unwrap()
                .is_some(),
            "the fork stops the subject for good"
        );
        let sent = cp.sent.lock().unwrap();
        assert!(
            sent.iter().all(|e| e.event_type != "RUNNING"),
            "the stored resend must not reach the Control Plane"
        );
    }

    #[tokio::test]
    async fn a_healable_refusal_parks_its_subject_and_heals_in_order() {
        let submitter = Arc::new(RecordingSubmitter::default());
        *submitter.park_subject.lock().unwrap() = Some(b"provider-a:w1".to_vec());
        let heads = Arc::new(MemoryHeads::default());
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        let first = spawn_attest_for(&emitter, "w1", "RUNNING");
        let second = spawn_attest_for(&emitter, "w1", "STOPPED");
        emitter.attest("w2", 9, "RUNNING", b"{}").await.unwrap();
        assert!(
            heads
                .refused(PROVIDER_ATTESTED, b"provider-a:w1")
                .unwrap()
                .is_none(),
            "parked, not stopped"
        );

        *submitter.park_subject.lock().unwrap() = None;
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        let sent = submitter.sent.lock().unwrap();
        let w1: Vec<_> = sent
            .iter()
            .filter(|e| e.subject_id == b"provider-a:w1".to_vec())
            .collect();
        assert_eq!((w1[0].sequence, w1[0].event_type.as_str()), (1, "RUNNING"));
        assert_eq!((w1[1].sequence, w1[1].event_type.as_str()), (2, "STOPPED"));
    }

    #[tokio::test]
    async fn one_lease_without_an_anchor_parks_only_its_own_subject() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(OneLeaseMissing(9)),
        ));
        let parked = spawn_attest(&emitter, "RUNNING");
        emitter.attest("w2", 10, "RUNNING", b"{}").await.unwrap();
        parked.abort();
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].subject_id, b"provider-a:w2".to_vec());
    }

    #[tokio::test]
    async fn an_unreadable_head_refuses_to_sign() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        *heads.unreadable.lock().unwrap() = true;
        let emitter = Arc::new(emitter_with(
            submitter.clone(),
            heads.clone(),
            Arc::new(FixedAnchors { refuse: false }),
        ));
        // An unreadable head means nothing is signed; the entry waits.
        let attempt = spawn_attest(&emitter, "RUNNING");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!attempt.is_finished());
        assert!(submitter.sent.lock().unwrap().is_empty());
        assert!(heads.outbox.lock().unwrap().is_empty());
        attempt.abort();
    }

    /// The worker releases its handle once the emitter is dropped, which
    /// happens asynchronously: the open waits for it on another thread.
    async fn reopen(path: &std::path::Path) -> LocalState {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || LocalState::open(path).expect("reopen state"))
            .await
            .expect("the opening thread")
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
            let emitter = ProviderEventEmitter::with_settings(
                Arc::new(SeedIdentity(SigningKey::from_bytes(&[0x42u8; 32]))),
                "provider-a".to_string(),
                failing.clone(),
                state.clone(),
                Arc::new(FixedAnchors { refuse: false }),
                failing.clone(),
                fast_settings(),
            );
            emitter.record("w1", 9, "STOPPED", br#"{"state":"STOPPED"}"#.to_vec());
            wait_for_attempts(&failing, 3).await;
            assert_eq!(
                state.pending_attestations().unwrap().len(),
                1,
                "kept, not dropped"
            );
        }
        // Dropping the emitter stops its retries; the request stays pending.
        tokio::time::sleep(Duration::from_millis(50)).await;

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

    /// ADR-039 Amendment 7: a node behind the one that showed the term over must
    /// not anchor the entry below the lease's end (the fake head is block 42).
    #[tokio::test]
    async fn an_end_of_term_entry_is_never_anchored_before_the_leases_end() {
        for (end, anchored) in [(42, true), (43, false)] {
            let anchors = ChainLeaseAnchors::new(Arc::new(FakeChain {
                lease: Some(agent_chain::codec::Lease { end, ..a_lease() }),
                rpc_fails: false,
                calls: Mutex::new(Vec::new()),
            }));
            match anchors.anchor_past_term(7).await {
                Ok(anchor) => assert!(anchored && anchor.block_hash == [9u8; 32]),
                Err(error) => {
                    assert!(!anchored, "end {end}: {error}");
                    assert!(error.downcast_ref::<HealableRefusal>().is_some());
                }
            }
            assert!(anchors.anchor_for_lease(7).await.is_ok(), "others go on");
        }
    }

    /// Its first read is behind the lease's end.
    struct BehindOnce(Mutex<usize>);

    #[async_trait]
    impl LeaseAnchorSource for BehindOnce {
        async fn anchor_for_lease(&self, _lease_id: u64) -> Result<ChainAnchor> {
            unimplemented!("an end of term entry asks for an anchor past the term")
        }

        async fn anchor_past_term(&self, lease_id: u64) -> Result<ChainAnchor> {
            let mut reads = self.0.lock().unwrap();
            *reads += 1;
            if *reads == 1 {
                return Err(HealableRefusal("behind".into()).into());
            }
            Ok(ChainAnchor {
                lease_id,
                block_hash: [8u8; 32],
            })
        }
    }

    #[tokio::test]
    async fn a_term_end_mark_is_signed_once_and_only_past_the_end() {
        use crate::termend::TermEndSink;
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(LocalState::open(dir.path()).unwrap());
        state.enable_term_end_marks();
        state.note_term_over("w1", 9).unwrap();
        state
            .mark_term_end(&crate::tests::workload_record(
                "w1",
                "9",
                agent_core::local_state::WorkloadPhase::Running,
            ))
            .unwrap();
        let submitter = Arc::new(RecordingSubmitter::default());
        let anchors = Arc::new(BehindOnce(Mutex::new(0)));
        let emitter = emitter_with(submitter.clone(), state.clone(), anchors.clone());
        emitter.term_ended("w1", 9).unwrap();
        emitter.term_ended("w1", 9).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !state.pending_attestations().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the entry is accepted");
        let sent = submitter.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "one entry for two asks");
        assert_eq!(sent[0].event_type, "STOPPED");
        assert_eq!(
            sent[0].payload,
            br#"{"layout":2,"state":"STOPPED","stop_reason":"LEASE_ENDED"}"#
        );
        assert_eq!(*anchors.0.lock().unwrap(), 2);
        assert!(state.term_ends().unwrap().is_empty());
    }

    /// An end of term signed again after a key rotation is anchored past the end too.
    #[tokio::test]
    async fn a_term_end_signed_again_is_anchored_past_the_end() {
        let submitter = Arc::new(RecordingSubmitter::default());
        let heads = Arc::new(MemoryHeads::default());
        let subject = b"provider-a:w1".to_vec();
        let payload =
            crate::attestation_payload::stopped(crate::attestation_payload::StopReason::LeaseEnded);
        let job_id = heads
            .push_pending(&encode_job("w1", 9, "STOPPED", &payload).unwrap())
            .unwrap();
        let fields = EntryFields {
            subject_type: PROVIDER_ATTESTED,
            subject_id: &subject,
            sequence: 1,
            prev_event_hash: [0; 32],
            event_type: "STOPPED",
            payload: &payload,
            chain_anchor: Some(ChainAnchor {
                lease_id: 9,
                block_hash: [1; 32],
            }),
        };
        let replaced = SeedIdentity(SigningKey::from_bytes(&[0xc1; 32]));
        let signed = sign_entry(&replaced, &fields).await.unwrap();
        let envelope = envelope_for(&signed, &fields, now_timestamp());
        heads
            .put_outbox(
                PROVIDER_ATTESTED,
                &subject,
                &outbox_record(job_id, &envelope),
            )
            .unwrap();

        let anchors = Arc::new(BehindOnce(Mutex::new(0)));
        let _after = emitter_rotated(0xc1, 0xc2, submitter.clone(), heads, anchors.clone());
        tokio::time::timeout(Duration::from_secs(5), async {
            while submitter.sent.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the entry is sent");
        let sent = submitter.sent.lock().unwrap();
        let anchor = sent[0].chain_anchor.as_ref().expect("an anchor");
        assert_eq!(anchor.block_hash.as_slice(), &[8u8; 32][..]);
        assert_eq!(
            *anchors.0.lock().unwrap(),
            2,
            "nothing signed below the end"
        );
    }
}
