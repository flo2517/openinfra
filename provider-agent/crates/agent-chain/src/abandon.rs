//! Phase B's fail-closed failure report (ADR-044 §2's write-set row 2 and
//! §4's "undeliverable specs fail closed"; issue #228): when a finalized
//! lease naming this Agent gets no spec by ADR-038's `DeploymentTimeout`,
//! the Agent releases the lease's on-chain committed capacity ITSELF -- no
//! Control Plane has to notice.
//!
//! **Reuse, not a new extrinsic** (the constraint that shaped this module):
//! ADR-044 §2 names the Phase B failure report as one that "may reuse
//! `abandon_unstarted_lease`'s release path", and ADR-044's open question 4
//! -- explicitly left to the implementation -- offers exactly two shapes: a
//! new provider-signed failure call, or reuse of the permissionless
//! `abandon_unstarted_lease` after timeout only. This module takes the
//! second. `pallet_scheduling::abandon_unstarted_lease` (call_index 1) is
//! merged on main, and its semantics -- read from the pallet source, not
//! assumed -- fit the pull path exactly:
//!
//! - **Who signs**: `ensure_signed` -- the call is PERMISSIONLESS. Any
//!   existing account may submit it; the signer is NOT required to be the
//!   lease's scheduled provider (unlike `confirm_deployed_by_provider`,
//!   which checks `caller == ScheduledLeases[lease_id].provider`). The
//!   Agent signs with its own provider key anyway -- the only key it holds
//!   (ADR-044 §1.2) -- and its provider account exists on chain (activation
//!   is bond-gated, ADR-036 §1), so it is a valid signer. ADR-044 §7's
//!   domain-binding rule holds: the extrinsic signing payload is
//!   genesis- and runtime-version-bound, distinct from the Agent's
//!   `openinfra-…-v1\0` messages.
//! - **What the runtime checks** (the watcher's own pre-checks mirror these
//!   to avoid wasting submissions, but the runtime's checks are the
//!   authority): a `ScheduledLeases[lease_id]` record exists (`UnknownLease`
//!   otherwise -- so off-chain-path leases, which have no record and hold no
//!   on-chain capacity, have no abandon target here; their lifecycle belongs
//!   to the Control Plane's own ledger); `DeployConfirmations[lease_id]` is
//!   zero (`AlreadyDeployConfirmed` otherwise); and the current block is at
//!   `scheduled_at + DeploymentTimeout` (`DeploymentTimeoutNotElapsed`
//!   otherwise).
//! - **What it does**: releases exactly the reserved capacity to the
//!   record's provider -- this Agent, because the watcher only ever
//!   abandons leases naming its own account -- removes the `ScheduledLeases`
//!   record, and emits `LeaseAbandoned`. The lease ends with it: a `Created`
//!   one can no longer be activated, and an `Active` one is `Completed`
//!   (ADR-045 Amendment 13: only its provider, this Agent, may do that). The
//!   capacity is released once in both cases. The watcher never
//!   abandons a terminal or disputed lease (its state guard lives in
//!   `pull.rs`), so the two release paths cannot double-dip.
//!
//! The submission machinery is the confirmation flow's (submit.rs's
//! [`sign_and_submit`](crate::submit) helper): the same single-flight queue
//! shape (one abandonment in flight per lease), the same sequential nonces,
//! the same source channel (light_client: smoldot-light's transactions
//! service gossips over p2p; operator_node: JSON-RPC to the operator's own
//! node), the same bounded attempts, and the same evidence rule -- the
//! effect is proven by re-reading finalized state (the record's absence),
//! never by the relay's acknowledgement.
//!
//! ADR-044 §7's fee constraint applies unchanged: the runtime is feeless
//! today, so this is acceptable on the local testnet, and **pull dispatch
//! must not be enabled on a public network before #230 decides fees and
//! anti-spam** -- this module adds one permissionless-shaped extrinsic per
//! undeliverable lease, bounded by the leases the Agent holds.

use std::sync::{Arc, Mutex};

use agent_core::identity::IdentityManager;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::submit::{sign_and_submit, SubmitTiming, SCHEDULING_PALLET_INDEX};
use crate::verifier::{ChainError, ChainVerifier};

/// `abandon_unstarted_lease`'s `call_index` in `pallet-scheduling` (merged
/// on main; the pallet's call ordering: schedule_workload 0,
/// abandon_unstarted_lease 1, confirm_deployed 2, set_on_chain_scheduling
/// 3, confirm_deployed_by_provider 4). Pinned by the same exact-match
/// runtime-version gate that pins the confirmation's call index: a runtime
/// upgrade that reorders calls changes `spec_version` and is refused before
/// any call is ever encoded against it.
pub const ABANDON_UNSTARTED_LEASE_CALL_INDEX: u8 = 1;

/// Builds the `abandon_unstarted_lease(lease_id)` call bytes: pallet index
/// ++ call index ++ `lease_id` as the fixed 8-byte little-endian u64 the
/// pallet declares (a plain `u64` argument -- NO compact encoding, the same
/// shape the confirmation's golden vector pins for its sibling call).
pub fn abandon_unstarted_lease_call(lease_id: u64) -> Vec<u8> {
    let mut call = Vec::with_capacity(10);
    call.push(SCHEDULING_PALLET_INDEX);
    call.push(ABANDON_UNSTARTED_LEASE_CALL_INDEX);
    call.extend_from_slice(&lease_id.to_le_bytes());
    call
}

/// Why a queued abandonment left the queue.
#[derive(Debug)]
enum Outcome {
    /// The `ScheduledLeases` record is gone at the verified finalized head:
    /// the runtime removed it (the capacity release is the runtime's own
    /// effect; the Agent's observable is the record's absence).
    Abandoned,
    /// The record was already gone before this Agent sent anything: a
    /// tenant's cancel landed at the same moment, or an earlier process
    /// abandoned the lease. This Agent did not abandon it, so it attests
    /// nothing (AB2).
    AlreadyGone,
    /// A deploy confirmation landed for this lease between discovery and
    /// submission (the marker reads non-zero): there is nothing to abandon
    /// -- the runtime would refuse with `AlreadyDeployConfirmed` -- and a
    /// confirmed lease is a deployed one, which the push path's own flow
    /// owns. Stop; log the class.
    ConfirmedInstead(u32),
    /// Bounded attempts exhausted without the effect appearing. The record
    /// stays on chain; the watcher's next cycle (or a restart's
    /// re-discovery) resumes it -- the same recovery shape the confirmation
    /// flow's restart rescan gives.
    Pending(Option<ChainError>),
}

/// Where an abandonment the Agent has seen land is written: the provider's
/// signed event log (ADR-039 Amendment 6). The emitter implements it in
/// agent-api, which depends on this crate; tests record into a Vec.
pub trait AbandonedSink: Send + Sync {
    /// The lease `lease_id` was abandoned. `workload_id_hash` is the
    /// commitment its scheduling record carried. The Agent knows only that the
    /// lease did not start in time, and the fault may be its own; the hash is
    /// the only name it has for the lease.
    fn abandoned(&self, lease_id: u64, workload_id_hash: [u8; 32]);
}

/// The single-flight provider-signed abandonment queue (Phase B's fail-closed
/// release path). Shaped exactly like [`ConfirmationSubmitter`](crate::submit::ConfirmationSubmitter):
/// constructed from the configured [`ChainVerifier`] (reads AND the write
/// channel), the Agent's [`IdentityManager`], and its 32-byte chain account;
/// spawns one sequential worker for the process's lifetime; `enqueue` is
/// non-blocking.
///
/// Must be constructed from within a Tokio runtime context (it spawns the
/// worker task).
pub struct AbandonSubmitter {
    tx: mpsc::UnboundedSender<u64>,
    /// The single-flight dedupe set: one abandonment queued or in flight per
    /// lease (the same discipline the confirmation queue uses -- one
    /// extrinsic in flight per account at a time, sequential nonces).
    in_flight: Arc<Mutex<std::collections::HashSet<u64>>>,
}

impl AbandonSubmitter {
    /// Builds the submitter with [`SubmitTiming::default`] and spawns the
    /// worker.
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        identity: Arc<dyn IdentityManager>,
        account: [u8; 32],
    ) -> Self {
        Self::with_timing(verifier, identity, account, SubmitTiming::default())
    }

    /// Builds the submitter with explicit timing (tests; production uses the
    /// defaults).
    pub fn with_timing(
        verifier: Arc<dyn ChainVerifier>,
        identity: Arc<dyn IdentityManager>,
        account: [u8; 32],
        timing: SubmitTiming,
    ) -> Self {
        Self::with_timing_and_sink(verifier, identity, account, timing, None)
    }

    /// Builds the submitter with explicit timing and, when attestation is on,
    /// the sink that writes each abandonment the Agent sees land (ADR-039
    /// Amendment 6).
    pub fn with_timing_and_sink(
        verifier: Arc<dyn ChainVerifier>,
        identity: Arc<dyn IdentityManager>,
        account: [u8; 32],
        timing: SubmitTiming,
        sink: Option<Arc<dyn AbandonedSink>>,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let in_flight = Arc::new(Mutex::new(std::collections::HashSet::new()));
        let worker = AbandonWorker {
            verifier: Arc::clone(&verifier),
            identity: Arc::clone(&identity),
            account,
            timing,
            in_flight: Arc::clone(&in_flight),
            sink,
        };
        tokio::spawn(async move {
            worker.run(rx).await;
        });
        Self { tx, in_flight }
    }

    /// Queues the abandonment for `lease_id`. Returns `false` when the lease
    /// is already queued or in flight -- the single-flight dedupe: one
    /// abandonment in flight per lease, so a watcher re-discovering the same
    /// undeliverable lease never produces a second extrinsic for it.
    pub fn enqueue(&self, lease_id: u64) -> bool {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !in_flight.insert(lease_id) {
            return false;
        }
        if self.tx.send(lease_id).is_err() {
            // The worker task is gone (process shutdown): drop the dedupe
            // entry so the state stays honest -- a restart's re-discovery
            // picks the lease up from the chain, not from a stale local flag.
            in_flight.remove(&lease_id);
            return false;
        }
        true
    }

    /// Abandonments queued or in flight (the dedupe set's size) --
    /// diagnostics and tests.
    pub fn pending(&self) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

/// The sequential worker behind [`AbandonSubmitter`]: one abandonment
/// processed at a time (sequential nonces by construction), bounded attempts
/// per lease, loud logging on every outcome.
struct AbandonWorker {
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    timing: SubmitTiming,
    in_flight: Arc<Mutex<std::collections::HashSet<u64>>>,
    sink: Option<Arc<dyn AbandonedSink>>,
}

impl AbandonWorker {
    /// The commitment the scheduling record carries, read before the
    /// abandonment removes the record. `None` when the record is already gone
    /// (an earlier process abandoned the lease) or the read fails: no entry
    /// is written then, because the Agent cannot name the lease's hash.
    async fn scheduled_hash(&self, lease_id: u64) -> Option<[u8; 32]> {
        match self.verifier.read_scheduled(lease_id).await {
            Ok(Some(record)) => Some(record.workload_id_hash),
            _ => None,
        }
    }

    async fn run(self, mut rx: mpsc::UnboundedReceiver<u64>) {
        while let Some(lease_id) = rx.recv().await {
            let scheduled_hash = self.scheduled_hash(lease_id).await;
            let outcome = self.process(lease_id).await;
            match outcome {
                Outcome::Abandoned => {
                    info!(
                        lease_id,
                        "lease abandoned on chain: capacity released, ScheduledLeases record removed \
                         (abandon_unstarted_lease -- the permissionless release path reused per ADR-044 §2)"
                    );
                    if let (Some(sink), Some(hash)) = (self.sink.as_ref(), scheduled_hash) {
                        sink.abandoned(lease_id, hash);
                    }
                }
                Outcome::AlreadyGone => {
                    info!(
                        lease_id,
                        "lease record already gone before this Agent sent its abandonment: \
                         not this Agent's abandonment, so nothing is attested"
                    );
                }
                Outcome::ConfirmedInstead(block) => {
                    warn!(
                        lease_id,
                        confirmation_block = block,
                        "abandonment skipped: a deploy confirmation landed for this lease first \
                         -- nothing to abandon (the runtime would refuse AlreadyDeployConfirmed)"
                    );
                }
                Outcome::Pending(last_error) => {
                    warn!(
                        lease_id,
                        error = ?last_error,
                        attempts = self.timing.max_attempts,
                        "abandonment still pending after bounded attempts; the watcher's next \
                         cycle (or a restart's re-discovery) resumes it -- the lease stays \
                         unconfirmed and its capacity stays reserved until one lands"
                    );
                }
            }
            self.in_flight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&lease_id);
        }
    }

    /// Bounded attempts for one lease; returns as soon as the effect is read
    /// (the record gone, or a confirmation appeared -- either stops the loop
    /// without a further extrinsic).
    async fn process(&self, lease_id: u64) -> Outcome {
        let mut last_error = None;
        for attempt in 1..=self.timing.max_attempts.max(1) {
            match self.attempt(lease_id).await {
                Ok(
                    outcome @ (Outcome::Abandoned
                    | Outcome::AlreadyGone
                    | Outcome::ConfirmedInstead(_)),
                ) => {
                    return outcome;
                }
                Ok(Outcome::Pending(_)) => {
                    // Submitted and relayed, but the effect did not appear
                    // within the bounded wait: back off and try again (the
                    // runtime's own preconditions make every retry safe).
                    last_error = None;
                }
                Err(error) => {
                    last_error = Some(error);
                }
            }
            if attempt < self.timing.max_attempts.max(1) {
                tokio::time::sleep(self.timing.retry_backoff).await;
            }
        }
        Outcome::Pending(last_error)
    }

    /// One attempt: re-read the effect first (idempotence), then sign and
    /// submit `abandon_unstarted_lease(lease_id)` through the shared
    /// provider-signed path, and wait for the effect in verified finalized
    /// state.
    async fn attempt(&self, lease_id: u64) -> Result<Outcome, ChainError> {
        // Idempotence first: an earlier attempt may have landed -- the
        // record's absence is the success observable, and a confirmation
        // that appeared meanwhile stops the loop.
        if let Some(outcome) = self.effect(lease_id).await? {
            // Gone before this attempt sent anything: not this Agent's
            // abandonment, so it is not attested (AB2).
            return Ok(match outcome {
                Outcome::Abandoned => Outcome::AlreadyGone,
                other => other,
            });
        }

        sign_and_submit(
            &*self.verifier,
            &*self.identity,
            &self.account,
            &abandon_unstarted_lease_call(lease_id),
        )
        .await?;

        // The evidence is the re-read effect from verified finalized state,
        // never the relay's acknowledgement (design §4.4's rule, unchanged).
        let deadline = tokio::time::Instant::now() + self.timing.finality_wait;
        loop {
            if let Some(outcome) = self.effect(lease_id).await? {
                return Ok(outcome);
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(Outcome::Pending(None));
            }
            tokio::time::sleep(self.timing.poll_interval).await;
        }
    }

    /// Reads the abandonment's effect once: `Some(Abandoned)` when the
    /// `ScheduledLeases` record is gone, `Some(ConfirmedInstead(block))`
    /// when a confirmation marker appeared, `None` while neither holds. A
    /// read failure propagates (a verification that cannot complete is
    /// never a pass).
    async fn effect(&self, lease_id: u64) -> Result<Option<Outcome>, ChainError> {
        if self.verifier.read_scheduled(lease_id).await?.is_none() {
            return Ok(Some(Outcome::Abandoned));
        }
        let confirmation = self.verifier.read_confirmation(lease_id).await?;
        Ok((confirmation != 0).then_some(Outcome::ConfirmedInstead(confirmation)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec;
    use crate::testutil::TestChain;
    use std::time::Duration;

    /// A fixed-seed identity (the same fixture idiom submit.rs's tests use).
    fn test_identity(seed_byte: u8) -> (Arc<dyn IdentityManager>, [u8; 32], tempfile::TempDir) {
        use agent_core::identity::Ed25519IdentityManager;
        let seed = [seed_byte; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity from seed");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let account = signing_key.verifying_key().to_bytes();
        (Arc::new(identity), account, dir)
    }

    fn fast_timing() -> SubmitTiming {
        SubmitTiming {
            finality_wait: Duration::from_millis(300),
            poll_interval: Duration::from_millis(10),
            max_attempts: 3,
            retry_backoff: Duration::from_millis(5),
        }
    }

    async fn wait_drained(submitter: &AbandonSubmitter) {
        for _ in 0..500 {
            if submitter.pending() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the abandonment worker did not drain the queue in time");
    }

    #[test]
    fn abandon_call_is_pallet_19_call_index_1_with_a_fixed_u64_lease_id() {
        // The same call shape the confirmation's golden vector pins for its
        // sibling: [19, call_index, lease_id as 8-byte LE]. NO compact
        // encoding -- the pallet declares a plain u64.
        assert_eq!(
            abandon_unstarted_lease_call(1),
            vec![19u8, 1u8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            abandon_unstarted_lease_call(1 << 32)[2..],
            (1u64 << 32).to_le_bytes(),
            "the on-chain scheduling path's lease-id space decodes too"
        );
    }

    #[tokio::test]
    async fn an_abandonment_lands_and_is_signed_by_the_agents_own_account() {
        let (identity, account, _dir) = test_identity(0x11);
        let chain = Arc::new(TestChain::new());
        // The lease exists (a ScheduledLeases record + a live lease) and is
        // unconfirmed: the runtime's preconditions hold.
        chain.with_lease(7, &chain.lease(account, codec::LeaseState::Active));
        chain.with_scheduled(7, &chain.scheduled_record(account, 90));

        let submitter = AbandonSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        // Simulate the runtime accepting the transaction: the record
        // disappears once the submission is relayed.
        let chain_for_effect = Arc::clone(&chain);
        tokio::spawn(async move {
            // Give the worker a moment to submit, then land the effect.
            for _ in 0..200 {
                if chain_for_effect.submission_count() > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            chain_for_effect.abandon_lands(7);
        });

        assert!(submitter.enqueue(7));
        wait_drained(&submitter).await;

        assert_eq!(chain.submission_count(), 1, "exactly one extrinsic");
        let calls = chain.submitted_calls();
        assert_eq!(calls[0], abandon_unstarted_lease_call(7));

        // The envelope: FROM the Agent's own account, signed by its key over
        // the genesis-bound payload (the same construction the confirmation
        // path's test verifies byte-for-byte).
        let extrinsic = chain.submissions.lock().unwrap()[0].clone();
        let (body_len, consumed) = crate::codec::compact_decode(&extrinsic).expect("length prefix");
        assert_eq!(consumed + body_len as usize, extrinsic.len());
        let body = &extrinsic[consumed..];
        assert_eq!(body[0], 0x80 | crate::codec::RUNTIME_EXTRINSIC_VERSION);
        assert_eq!(&body[2..34], &account[..], "from the Agent's own account");
        let signature: [u8; 64] = body[35..99].try_into().expect("64-byte signature");
        let call = &body[body.len() - 10..];
        let extra = &body[99..body.len() - 10];
        let payload = crate::codec::extrinsic_signing_payload(
            call,
            extra,
            // The signing path uses the CHAIN-REPORTED version (testutil's
            // self-consistent mock pair, 12/5), not the build constants --
            // main's established practice (#297's comment): the pair moves
            // together or not at all.
            &crate::codec::RuntimeVersionPair {
                spec_version: 12,
                transaction_version: 5,
            },
            &[0xaa; 32],
            // The mortal era's implicit: the finalized head's hash the
            // test double reports (ADR-046/#230).
            &[7u8; 32],
        );
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        VerifyingKey::from_bytes(&account)
            .expect("account")
            .verify(&payload, &Signature::from_bytes(&signature))
            .expect("the abandonment signature verifies against the Agent's key");
    }

    /// Records each abandonment the sink is told of: (lease, scheduling hash).
    #[derive(Default)]
    struct RecordingSink(Mutex<Vec<(u64, [u8; 32])>>);

    impl super::AbandonedSink for RecordingSink {
        fn abandoned(&self, lease_id: u64, workload_id_hash: [u8; 32]) {
            self.0.lock().unwrap().push((lease_id, workload_id_hash));
        }
    }

    /// ADR-039 Amendment 6: an abandonment that lands is written once, under the
    /// hash its scheduling record carried: the lease did not start in time,
    /// and that hash is the only name the Agent has for it.
    #[tokio::test]
    async fn an_abandonment_is_reported_once_under_the_scheduling_records_hash() {
        let (identity, account, _dir) = test_identity(0x12);
        let chain = Arc::new(TestChain::new());
        chain.with_lease(7, &chain.lease(account, codec::LeaseState::Active));
        let scheduled = chain.scheduled_record(account, 90);
        let hash = scheduled.workload_id_hash;
        chain.with_scheduled(7, &scheduled);
        let sink = Arc::new(RecordingSink::default());

        let submitter = AbandonSubmitter::with_timing_and_sink(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
            Some(Arc::clone(&sink) as Arc<dyn super::AbandonedSink>),
        );
        let chain_for_effect = Arc::clone(&chain);
        tokio::spawn(async move {
            for _ in 0..200 {
                if chain_for_effect.submission_count() > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            chain_for_effect.abandon_lands(7);
        });

        assert!(submitter.enqueue(7));
        wait_drained(&submitter).await;

        assert_eq!(
            *sink.0.lock().unwrap(),
            vec![(7, hash)],
            "one entry, for the lease, under the scheduling record's hash"
        );
    }

    #[tokio::test]
    async fn a_record_gone_before_this_agents_call_is_not_attested() {
        // AB2: a tenant's cancel removed the record at the same moment. This
        // Agent sent no abandonment, so the sink must hear nothing.
        let (identity, account, _dir) = test_identity(0x33);
        let chain = Arc::new(TestChain::new());
        let sink = Arc::new(RecordingSink::default());
        let worker = AbandonWorker {
            verifier: Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            timing: fast_timing(),
            in_flight: Arc::new(Mutex::new(std::collections::HashSet::new())),
            sink: Some(Arc::clone(&sink) as Arc<dyn super::AbandonedSink>),
        };
        let outcome = worker.process(7).await;
        assert!(
            matches!(outcome, Outcome::AlreadyGone),
            "a record gone before our call is AlreadyGone, got {outcome:?}"
        );
        assert_eq!(chain.submission_count(), 0, "no abandonment was sent");
        assert!(sink.0.lock().unwrap().is_empty(), "nothing is attested");
    }

    #[tokio::test]
    async fn a_record_already_gone_stops_without_a_second_extrinsic() {
        // Idempotence: the effect re-read precedes every submission. A lease
        // whose record is already absent (an earlier attempt landed, or the
        // watcher double-enqueued across cycles) produces NO extrinsic.
        let (identity, account, _dir) = test_identity(0x22);
        let chain = Arc::new(TestChain::new());
        let submitter = AbandonSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(7));
        wait_drained(&submitter).await;
        assert_eq!(
            chain.submission_count(),
            0,
            "no record -> nothing to abandon"
        );
    }

    #[tokio::test]
    async fn a_confirmation_that_landed_first_stops_the_abandonment() {
        // The runtime would refuse AlreadyDeployConfirmed; the worker's
        // effect re-read stops the loop without submitting at all.
        let (identity, account, _dir) = test_identity(0x33);
        let chain = Arc::new(TestChain::new());
        chain.with_lease(7, &chain.lease(account, codec::LeaseState::Active));
        chain.with_scheduled(7, &chain.scheduled_record(account, 90));
        chain.with_confirmation(7, 95);

        let submitter = AbandonSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(7));
        wait_drained(&submitter).await;
        assert_eq!(
            chain.submission_count(),
            0,
            "a confirmed lease is never abandoned (the runtime would refuse)"
        );
    }

    #[tokio::test]
    async fn bounded_retries_then_pending_when_the_effect_never_appears() {
        let (identity, account, _dir) = test_identity(0x44);
        let chain = Arc::new(TestChain::new());
        chain.with_lease(7, &chain.lease(account, codec::LeaseState::Active));
        chain.with_scheduled(7, &chain.scheduled_record(account, 90));

        let submitter = AbandonSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            SubmitTiming {
                max_attempts: 3,
                ..fast_timing()
            },
        );
        submitter.enqueue(7);
        wait_drained(&submitter).await;

        assert_eq!(
            chain.submission_count(),
            3,
            "exactly max_attempts submissions, then the queue empties (Pending)"
        );
        assert_eq!(submitter.pending(), 0, "the dedupe entry is released");
        // The nonce advanced per attempt: sequential nonces.
        assert_eq!(chain.nonce.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn single_flight_dedupes_one_abandonment_per_lease() {
        let (identity, account, _dir) = test_identity(0x55);
        let chain = Arc::new(TestChain::new());
        chain.with_lease(7, &chain.lease(account, codec::LeaseState::Active));
        chain.with_scheduled(7, &chain.scheduled_record(account, 90));
        chain.with_lease(8, &chain.lease(account, codec::LeaseState::Active));
        chain.with_scheduled(8, &chain.scheduled_record(account, 90));

        let submitter = AbandonSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(7), "first enqueue queues");
        assert!(
            !submitter.enqueue(7),
            "a second enqueue for the same lease is deduped"
        );
        assert!(submitter.enqueue(8), "a different lease queues");
        wait_drained(&submitter).await;
        // The mock never lands the effect, so each lease burns its bounded
        // attempts (3): the dedupe's proof is per-lease bounding -- lease 7
        // got exactly max_attempts submissions (not 6), and both leases'
        // calls are the abandon call.
        let calls = chain.submitted_calls();
        assert_eq!(calls.len(), 6, "two leases × max_attempts submissions");
        let lease7_calls = calls
            .iter()
            .filter(|call| **call == abandon_unstarted_lease_call(7))
            .count();
        let lease8_calls = calls
            .iter()
            .filter(|call| **call == abandon_unstarted_lease_call(8))
            .count();
        assert_eq!(lease7_calls, 3, "lease 7 is bounded to max_attempts");
        assert_eq!(lease8_calls, 3, "lease 8 is bounded to max_attempts");
    }
}
