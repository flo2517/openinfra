//! The provider-signed deploy-confirmation flow (issue #228 Phase A slice 2;
//! design §4, ADR-044 §3/§6).
//!
//! After the executor confirms a workload RUNNING locally (and the durable
//! `lease_id -> container` record is persisted before `deploy` returns), the
//! Agent submits `confirm_deployed_by_provider(lease_id)` itself, signed with
//! its own provider key (ADR-044 §1.2: the identity key IS the chain account).
//! This module owns that path:
//!
//! - **single-flight queue** (design §4.2): one confirmation in flight per
//!   lease (enqueue dedupes by `lease_id`), and the worker processes the
//!   queue strictly sequentially -- one extrinsic in flight per account at a
//!   time, so nonces are sequential by construction. The Phase A write set
//!   is one extrinsic per lease (ADR-044 §2), so the queue is tiny by
//!   construction: the Agent is not a spam vector.
//! - **submission through the configured source's channel** (design §4.2):
//!   NO separate RPC client exists on any path. The `light_client` source
//!   hands the signed extrinsic to smoldot-light's transactions service,
//!   which gossips it to the chain spec's boot peers over p2p -- the same
//!   trust anchor as its reads; the `operator_node` source relays it over
//!   JSON-RPC `author_submitExtrinsic` to the operator's own node. Both are
//!   [`ChainVerifier::submit_extrinsic`].
//! - **finality wait** (design §4.3 concept 2, §4.4): after submitting, the
//!   worker waits a bounded time for ITS OWN extrinsic's marker to appear in
//!   [`ChainVerifier::read_confirmation`] -- read from the source's verified
//!   finalized state. The relay's acknowledgement (p2p gossip acceptance or
//!   the node's JSON-RPC reply) is NEVER the evidence: a relay peer can drop
//!   or delay a transaction, never forge its effect. A slow finality is a
//!   retry parameter, never a refusal gate -- it never converts a successful
//!   deploy into a failure (design J4).
//! - **idempotence** (design §4.4, ADR-044 §6): the extrinsic is an Ok
//!   no-op for an already-confirmed lease keeping the first confirmation's
//!   block (pallet-scheduling's replay check precedes OQ6's terminal-lease
//!   gate on purpose), so every retry here is safe: a re-read finds the
//!   marker and stops; a re-submission after a lost response double-writes
//!   nothing.
//! - **restart rescan** (design §4.4, ADR-044 required test 7):
//!   [`ConfirmationSubmitter::rescan`] scans the Agent's durable
//!   `WorkloadRecord`s for running/capacity-consuming leases whose
//!   `DeployConfirmations` marker is still `0` at the finalized head and
//!   re-enqueues them -- the chain, not a local flag, is the source of truth
//!   (design J5: no new sled state). An Agent killed between local RUNNING
//!   and the extrinsic therefore confirms exactly once after restart.
//!
//! **Named residuals (honest, bounded):**
//!
//! - A confirmation whose bounded attempts are exhausted stays pending until
//!   the NEXT restart's rescan (design §4.4 names the restart rescan as the
//!   recovery path); the worker logs the exhaustion loudly when it happens.
//!   A periodic in-process rescan is a tuning decision for a later slice,
//!   not a correctness gap: the marker is the chain's job to record, and the
//!   pallet is idempotent.
//! - The light-client source's command channel is sequential (one smoldot
//!   request in flight per command); an abandoned "announced best block"
//!   query (source_light's bounded `ANNOUNCED_QUERY_TIMEOUT`) occupies the
//!   smoldot task until smoldot's own response or its RPC timeout, delaying
//!   queued submissions by that bound. smoldot-light exposes no request
//!   cancellation, so the queue tolerates the head-of-line delay:
//!   confirmations are a background flow (design J4) -- a delayed submission
//!   delays the marker, never a running workload, and the rescan backstop
//!   covers a process restart.
//! - OQ6's gate (pallet-scheduling refuses to confirm a terminal/expired
//!   lease) means a confirmation submitted after the lease terminalized is
//!   refused BY THE RUNTIME at dispatch. The relay still accepts the
//!   extrinsic (pool admission is not dispatch), the marker never appears,
//!   and the bounded attempts expire into the named residual above -- the
//!   lease is terminal, there is nothing left to confirm. The Agent's own
//!   rescan skips non-Active leases for the same reason.
//! - `confirm_deployed_by_provider` is keyed on `ScheduledLeases[lease_id]`
//!   (`UnknownLease` otherwise), a record only on-chain scheduling writes. A
//!   lease created by the off-chain `create_lease` path has none, so the
//!   worker reads the record first and, when it is absent, logs the cause
//!   and submits nothing (a failed dispatch keeps its fee and no retry can
//!   succeed). Such a lease stays unconfirmed; that is the dev stack's
//!   default until `OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_core::{identity::IdentityManager, local_state::LocalState};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::codec::LeaseState;
use crate::codec::{
    build_signed_extrinsic, extrinsic_extra, extrinsic_signing_payload, RuntimeVersionPair,
    RUNTIME_EXTRINSIC_VERSION,
};
use crate::verifier::{ChainError, ChainVerifier};

/// `pallet-scheduling`'s index in the runtime's `construct_runtime!`
/// ordering (blockchain/runtime/src/lib.rs: System 0, Timestamp 1, Sudo 2,
/// Balances 3, Aura 4, Grandpa 5, ProviderRegistry 10, ResourceMarket 11,
/// Lease 12, Reputation 13, Rewards 14, Availability 15, NetworkValidator
/// 16, Escrow 17, ProviderSlashing 18, Scheduling 19). Pinned by the codec's
/// golden vectors (generated from the Go bridge's `signCall` over this exact
/// call encoding) and guarded by check 0's runtime-version exact-match gate:
/// a runtime upgrade that reorders pallets changes `spec_version` and is
/// refused before any call is ever encoded against it.
pub const SCHEDULING_PALLET_INDEX: u8 = 19;

/// `confirm_deployed_by_provider`'s `call_index` (pallet-scheduling; the A1
/// extrinsic merged on main).
pub const CONFIRM_DEPLOYED_BY_PROVIDER_CALL_INDEX: u8 = 4;

/// Builds the `confirm_deployed_by_provider(lease_id)` call bytes: pallet
/// index ++ call index ++ `lease_id` as the fixed 8-byte little-endian u64
/// the pallet declares (a plain `u64` argument -- NO compact encoding; the
/// codec's golden vector pins this exact call shape, correcting design §4.2's
/// "compact(lease_id)" wording).
pub fn confirm_deployed_call(lease_id: u64) -> Vec<u8> {
    let mut call = Vec::with_capacity(10);
    call.push(SCHEDULING_PALLET_INDEX);
    call.push(CONFIRM_DEPLOYED_BY_PROVIDER_CALL_INDEX);
    call.extend_from_slice(&lease_id.to_le_bytes());
    call
}

/// Timing and bound knobs for the confirmation worker (design §4.2/§4.3).
/// Defaults derive from the configured chain settings' wall-clock bound
/// (design §4.3 concept 2: the finality wait starts at the same 20-block
/// constant as `MaxFinalityLag` -- 20 blocks × the testnet's 3 s block time
/// = 60 s, which is exactly `max_finality_stale_secs`'s default).
#[derive(Debug, Clone)]
pub struct SubmitTiming {
    /// How long one attempt waits for its own extrinsic's marker to appear
    /// in verified finalized state. A retry parameter, never a refusal gate.
    pub finality_wait: Duration,
    /// Poll cadence inside the finality wait (the testnet's block time is
    /// 3 s -- worker.go:197 -- so polling faster only burns reads).
    pub poll_interval: Duration,
    /// Attempts per queued confirmation before giving up (bounded retries;
    /// the restart rescan is the designed recovery path).
    pub max_attempts: u32,
    /// Backoff between attempts.
    pub retry_backoff: Duration,
}

impl Default for SubmitTiming {
    fn default() -> Self {
        Self {
            finality_wait: Duration::from_secs(60),
            poll_interval: Duration::from_secs(3),
            max_attempts: 3,
            retry_backoff: Duration::from_secs(5),
        }
    }
}

/// Why a queued confirmation left the queue without a landed marker.
#[derive(Debug)]
enum Outcome {
    /// The marker was read non-zero from verified finalized state: the
    /// confirmation landed (this attempt's submission or an earlier one --
    /// the pallet is first-write-wins idempotent).
    Confirmed(u32),
    /// Bounded attempts exhausted without the marker appearing. The lease
    /// stays unconfirmed on chain; the restart rescan resumes it. Carries
    /// the last error, when the final attempt failed rather than merely
    /// timing out.
    Pending(Option<ChainError>),
    /// The lease has no `ScheduledLeases` record at the finalized head: it
    /// was created by the off-chain `create_lease` path, and
    /// `confirm_deployed_by_provider` can only fail `UnknownLease` for it
    /// (the pallet keys the confirmation on that record). Nothing is
    /// submitted: a failed dispatch keeps its fee (ADR-046 §2) and no retry
    /// can change the outcome.
    NotScheduledOnChain,
}

/// The single-flight provider-signed confirmation queue (design §4).
///
/// Constructed from the configured [`ChainVerifier`] (reads AND the write
/// channel -- no separate RPC client), the Agent's [`IdentityManager`] (the
/// signing key; ADR-044 §1.2) and the Agent's 32-byte chain account. Spawns
/// one sequential worker task for the process's lifetime; `enqueue` is
/// non-blocking (design J4: the gRPC push path's latency and success
/// semantics never depend on chain finality).
///
/// Must be constructed from within a Tokio runtime context (it spawns the
/// worker task).
pub struct ConfirmationSubmitter {
    verifier: Arc<dyn ChainVerifier>,
    tx: mpsc::UnboundedSender<u64>,
    /// The single-flight dedupe set: one confirmation queued or in flight
    /// per lease (design §4.2).
    in_flight: Arc<Mutex<HashSet<u64>>>,
}

impl ConfirmationSubmitter {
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
    /// defaults, which derive from the chain settings' wall-clock bound).
    pub fn with_timing(
        verifier: Arc<dyn ChainVerifier>,
        identity: Arc<dyn IdentityManager>,
        account: [u8; 32],
        timing: SubmitTiming,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let in_flight = Arc::new(Mutex::new(HashSet::new()));
        let worker = ConfirmationWorker {
            verifier: Arc::clone(&verifier),
            identity: Arc::clone(&identity),
            account,
            timing,
            in_flight: Arc::clone(&in_flight),
        };
        tokio::spawn(async move {
            worker.run(rx).await;
        });
        Self {
            verifier,
            tx,
            in_flight,
        }
    }

    /// Queues the confirmation for `lease_id` (design §4.1: called on deploy
    /// success, asynchronously). Returns `false` when the lease is already
    /// queued or in flight -- the single-flight dedupe: one confirmation in
    /// flight per lease, so a retried deploy or a concurrent enqueue never
    /// produces a second extrinsic for the same lease.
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
            // entry so the state stays honest -- a restart's rescan picks
            // the lease up from the chain, not from a stale local flag.
            in_flight.remove(&lease_id);
            return false;
        }
        true
    }

    /// Confirmations queued or in flight (the dedupe set's size) --
    /// diagnostics and tests.
    pub fn pending(&self) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// The restart rescan (design §4.4, ADR-044 §6 / required test 7): for
    /// every durable `WorkloadRecord` in a running/capacity-consuming phase,
    /// read `DeployConfirmations[lease_id]` at the finalized head --
    ///
    /// - non-zero: already confirmed on chain, nothing to do (the chain --
    ///   not a local flag -- is the source of truth);
    /// - zero with the lease still `Active`: the confirmation was never
    ///   recorded (an Agent kill between local RUNNING and submission):
    ///   re-enqueue it. The pallet's idempotence makes the resubmission
    ///   exactly-once even if an earlier attempt's extrinsic was still in
    ///   flight when the Agent died;
    /// - zero with the lease absent or not `Active` (OQ6's gate refuses a
    ///   terminal lease at dispatch anyway, and a `Created` lease was never
    ///   deployed-authorized), or an unparseable local `lease_id`: skipped
    ///   with a log -- there is nothing confirmable.
    ///
    /// Returns the number of confirmations enqueued. Chain-read failures
    /// propagate: the caller (agent-cli's boot task) retries -- a
    /// not-yet-synced light client refuses with `NotSynced` until it can
    /// answer, which is an explicit refusal, never a silent pass.
    pub async fn rescan(&self, local_state: &LocalState) -> Result<usize, RescanError> {
        let records = local_state.workloads()?;
        let mut enqueued = 0;
        for record in records {
            if !record.phase.consumes_capacity() {
                continue;
            }
            let lease_id: u64 = match record.lease_id.parse() {
                Ok(lease_id) => lease_id,
                Err(_) => {
                    // A record whose lease_id is not the decimal u64 of an
                    // on-chain lease can never be confirmed; loud, not
                    // fatal (one corrupt record must not block the others).
                    warn!(
                        workload_id = %record.workload_id,
                        lease_id = %record.lease_id,
                        "restart rescan skipping a workload record whose lease_id is not a u64"
                    );
                    continue;
                }
            };
            if self.verifier.read_confirmation(lease_id).await? != 0 {
                continue;
            }
            match self.verifier.read_lease(lease_id).await? {
                None => {
                    warn!(
                        lease_id,
                        workload_id = %record.workload_id,
                        "restart rescan: lease absent at the finalized head; nothing to confirm"
                    );
                }
                Some(lease) if lease.state != LeaseState::Active => {
                    // Terminal or not-yet-active leases are not confirmable
                    // (OQ6's gate refuses terminal/expired at dispatch; a
                    // Created lease was never deployed-authorized).
                    info!(
                        lease_id,
                        state = ?lease.state,
                        "restart rescan: lease is not Active; confirmation not resumed"
                    );
                }
                Some(_) => {
                    if self.enqueue(lease_id) {
                        enqueued += 1;
                    }
                }
            }
        }
        Ok(enqueued)
    }
}

/// What [`ConfirmationSubmitter::rescan`] can fail with: a local-state read
/// or a chain read. Both propagate to the caller for a bounded retry.
#[derive(Debug, thiserror::Error)]
pub enum RescanError {
    #[error("local state read failed: {0}")]
    LocalState(#[from] agent_core::local_state::LocalStateError),
    #[error("chain read failed: {0}")]
    Chain(#[from] ChainError),
}

/// Signs and submits ONE provider-signed extrinsic (ADR-044 §1.2/§7, design
/// §4.2): nonce from the source, genesis + runtime-version binding, the
/// mortal era anchored at the verified finalized head (ADR-046/#230), the
/// Agent's own identity key, through the source's OWN channel. Shared by the
/// confirmation worker below and Phase B's failure-report submitter
/// ([`crate::abandon`]) -- both are provider-signed writes to
/// pallet-scheduling and both must ride the same sequential-nonce,
/// single-flight discipline (one extrinsic in flight per account at a time).
pub(crate) async fn sign_and_submit(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    call: &[u8],
) -> Result<(), ChainError> {
    // One extrinsic in flight per account (the rule stated above): when the
    // source keeps a ledger, it is held from the nonce read through the
    // submission, so two loops of this Agent (publication, bond, activation,
    // offer, the confirmation worker) never sign the same nonce. Released
    // before any caller waits for finality -- the wait is each caller's own.
    let mut ledger = match verifier.submit_ledger() {
        Some(ledger) => Some(ledger.0.lock().await),
        None => None,
    };
    let chain_nonce = verifier.account_nonce(account).await?;
    let last_submitted = ledger.as_ref().and_then(|map| map.get(account).copied());
    let nonce = select_nonce(chain_nonce, last_submitted, Instant::now());
    let genesis = verifier.signing_genesis_hash().await?;
    let version = verifier.runtime_version().await?;
    // ADR-046/#230 (the #277 review note): the mortal era, anchored at
    // the VERIFIED FINALIZED HEAD -- the same head the nonce was read
    // from, so the era window and the nonce describe the same finalized
    // state. The era is valid for inclusion at [H, H+64) and dead
    // afterwards; the runtime refuses Immortal eras outright
    // (CheckMortalEra), which is what closes the note's replay threat
    // (a reaped-then-recreated account's nonce reset can no longer
    // replay an old extrinsic: its window expired).
    let head = verifier.finalized_head().await?;
    // Mortal era (2 bytes, anchored at the head's number) ++
    // compact(nonce) ++ compact(tip = 0): the tip path stays a no-op
    // placeholder (design §4.2) -- ADR-046's duty refund makes the
    // first confirmation free for the provider that records it, and a
    // tip would only be burned priority.
    let extra = extrinsic_extra(nonce, 0, head.number);
    let payload = extrinsic_signing_payload(
        call,
        &extra,
        &RuntimeVersionPair {
            spec_version: version.spec_version,
            transaction_version: version.transaction_version,
        },
        &genesis,
        // The CheckMortality implicit: the hash of the era's birth
        // block. Anchored at H, the birth block IS H for every
        // validation block in the window -- so the payload binds the
        // finalized head's own hash.
        &head.hash,
    );
    // Signed with the Agent's OWN identity key (ADR-044 §1.2): the same
    // Ed25519 key the bridge registered the provider under. The payload
    // is bound to genesis + runtime versions + the era anchor, so it can
    // never collide with the Agent's openinfra-domain-signed messages
    // (ADR-044 §7).
    let signature = identity.sign(&payload).await.map_err(|error| {
        ChainError::Source(format!(
            "identity signing failed for the extrinsic: {error}"
        ))
    })?;
    let signature: [u8; 64] = signature.as_slice().try_into().map_err(|_| {
        ChainError::Source(format!(
            "identity signature is {} bytes, expected 64",
            signature.len()
        ))
    })?;
    let extrinsic =
        build_signed_extrinsic(account, call, &extra, &signature, RUNTIME_EXTRINSIC_VERSION);
    // Through the configured source's OWN channel: light_client gossips
    // via smoldot-light's transactions service (p2p to the boot peers);
    // operator_node relays over JSON-RPC to the operator's own node. No
    // separate RPC client exists on either path (design §4.2).
    verifier.submit_extrinsic(&extrinsic).await?;
    if let Some(map) = ledger.as_mut() {
        map.insert(*account, (nonce, Instant::now()));
    }
    Ok(())
}

/// How long a submitted nonce shadows the chain's view of the account's
/// nonce. The mortal era lives 64 finalized-head blocks (about 3.5 minutes
/// at the testnet's 3 s blocks), so past this window the extrinsic is dead
/// whether or not it was ever included.
const SUBMITTED_NONCE_TTL: Duration = Duration::from_secs(240);

/// Per-source record of the last nonce this process submitted for each
/// account, and when. Each real source owns one (see
/// [`ChainVerifier::submit_ledger`](crate::verifier::ChainVerifier::submit_ledger)),
/// so the Agent's loops, which share one source and one account, see each
/// other's submissions. The chain's nonce read cannot see a submission that
/// has not landed yet, so without this two loops reading it together would
/// sign the same nonce.
#[derive(Default)]
pub struct SubmitLedger(tokio::sync::Mutex<HashMap<[u8; 32], (u64, Instant)>>);

/// The nonce to sign with. The chain's view is the floor; while this
/// process's last submission is inside [`SUBMITTED_NONCE_TTL`], the next
/// free nonce is one past it, because that submission may not be visible
/// in the chain's read yet.
pub(crate) fn select_nonce(
    chain_nonce: u64,
    last_submitted: Option<(u64, Instant)>,
    now: Instant,
) -> u64 {
    match last_submitted {
        Some((submitted, at)) if now.saturating_duration_since(at) < SUBMITTED_NONCE_TTL => {
            chain_nonce.max(submitted + 1)
        }
        _ => chain_nonce,
    }
}

/// The sequential worker behind [`ConfirmationSubmitter`]: one confirmation
/// processed at a time (sequential nonces by construction), bounded attempts
/// per confirmation, loud logging on every outcome.
struct ConfirmationWorker {
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    timing: SubmitTiming,
    in_flight: Arc<Mutex<HashSet<u64>>>,
}

impl ConfirmationWorker {
    async fn run(self, mut rx: mpsc::UnboundedReceiver<u64>) {
        while let Some(lease_id) = rx.recv().await {
            let outcome = self.process(lease_id).await;
            match outcome {
                Outcome::Confirmed(block) => {
                    info!(
                        lease_id,
                        confirmation_block = block,
                        "deploy confirmation landed on chain (DeployConfirmations re-read from verified finalized state)"
                    );
                }
                Outcome::NotScheduledOnChain => {
                    warn!(
                        lease_id,
                        "deploy confirmation skipped: the lease has no ScheduledLeases record \
                         at the finalized head (it was created by the off-chain create_lease \
                         path, not by on-chain scheduling), so confirm_deployed_by_provider \
                         would fail UnknownLease and keep its fee. The workload keeps running; \
                         only an on-chain-scheduled lease (Control Plane started with \
                         OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true and the chain \
                         flag on) can be confirmed"
                    );
                }
                Outcome::Pending(last_error) => {
                    warn!(
                        lease_id,
                        error = ?last_error,
                        attempts = self.timing.max_attempts,
                        "deploy confirmation still pending after bounded attempts; \
                         the restart rescan resumes it (the workload keeps running -- \
                         a slow finality never fails a deploy, design J4)"
                    );
                }
            }
            self.in_flight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&lease_id);
        }
    }

    /// Bounded attempts for one lease; returns as soon as the marker is read
    /// non-zero (from any attempt -- an earlier one may have landed).
    async fn process(&self, lease_id: u64) -> Outcome {
        let mut last_error = None;
        for attempt in 1..=self.timing.max_attempts.max(1) {
            match self.attempt(lease_id).await {
                Ok(Outcome::Confirmed(block)) => return Outcome::Confirmed(block),
                // Final: no retry can create the record the pallet keys on.
                Ok(Outcome::NotScheduledOnChain) => return Outcome::NotScheduledOnChain,
                Ok(Outcome::Pending(_)) => {
                    // Submitted and relayed, but the marker did not appear
                    // within the bounded wait: back off and try again (the
                    // pallet's idempotence makes every retry safe).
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

    /// One attempt: re-read the marker (idempotence first), then sign and
    /// submit `confirm_deployed_by_provider(lease_id)` through the shared
    /// provider-signed path, and wait for the marker in verified finalized
    /// state.
    async fn attempt(&self, lease_id: u64) -> Result<Outcome, ChainError> {
        // Idempotence first (design §4.4): a previous attempt may have
        // landed -- the re-read is always safe and stops the loop without a
        // second extrinsic.
        if let Some(block) = self.confirmed_block(lease_id).await? {
            return Ok(Outcome::Confirmed(block));
        }

        // `confirm_deployed_by_provider` requires `ScheduledLeases[lease_id]`
        // (UnknownLease otherwise, fee kept). Only the on-chain scheduling
        // path writes it, in the same dispatch that creates the lease, so a
        // finalized lease without the record never gets one. Refuse to burn
        // the bounded attempts (and fees) on an extrinsic that cannot succeed.
        if self.verifier.read_scheduled(lease_id).await?.is_none() {
            return Ok(Outcome::NotScheduledOnChain);
        }

        sign_and_submit(
            &*self.verifier,
            &*self.identity,
            &self.account,
            &confirm_deployed_call(lease_id),
        )
        .await?;

        // The evidence is the re-read marker from verified finalized state,
        // never the relay's acknowledgement (design §4.4).
        match self.wait_for_confirmation(lease_id).await {
            Some(block) => Ok(Outcome::Confirmed(block)),
            None => Ok(Outcome::Pending(None)),
        }
    }

    /// Reads the marker once; `Some(block)` when confirmed, `None` when the
    /// key reads 0/absent. A read failure propagates (a verification that
    /// cannot complete is never a pass).
    async fn confirmed_block(&self, lease_id: u64) -> Result<Option<u32>, ChainError> {
        let block = self.verifier.read_confirmation(lease_id).await?;
        Ok((block != 0).then_some(block))
    }

    /// Polls the marker until it appears or the bounded wait expires
    /// (design §4.3 concept 2). Read failures during the wait are logged and
    /// polled through: a transient chain hiccup must not abandon a submitted
    /// extrinsic -- the bound is the wall clock, not the first error.
    async fn wait_for_confirmation(&self, lease_id: u64) -> Option<u32> {
        let deadline = Instant::now() + self.timing.finality_wait;
        loop {
            match self.verifier.read_confirmation(lease_id).await {
                Ok(0) => {}
                Ok(block) => return Some(block),
                Err(error) => {
                    warn!(
                        lease_id,
                        %error,
                        "confirmation finality wait: marker read failed; polling on"
                    );
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(self.timing.poll_interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec;
    use agent_core::identity::Ed25519IdentityManager;
    use std::collections::HashMap;

    /// A fixed-seed identity: the seed doubles as the test's expected
    /// SigningKey, so tests can re-derive the account and verify signatures
    /// byte-for-byte (the same fixture idiom codec.rs's golden vectors use).
    fn test_identity(seed_byte: u8) -> (Arc<dyn IdentityManager>, [u8; 32], tempfile::TempDir) {
        let seed = [seed_byte; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        std::fs::write(&key_path, seed).expect("write seed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity from seed");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let account = signing_key.verifying_key().to_bytes();
        (Arc::new(identity), account, dir)
    }

    /// In-memory [`ChainVerifier`] double: storage backed by the codec's REAL
    /// key derivations and decoders (so `read_confirmation`/`read_lease`
    /// exercise the production read path), a recording submission channel, a
    /// monotonically increasing nonce, and a configurable "inclusion"
    /// behaviour (a submission flips the lease's marker, simulating a
    /// finalized block containing it).
    struct MockChain {
        storage: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        nonce: std::sync::atomic::AtomicU64,
        submissions: Mutex<Vec<Vec<u8>>>,
        unscheduled: Mutex<std::collections::HashSet<u64>>,
        confirm_on_submit: bool,
        fail_reads: bool,
        finalized_number: u64,
    }

    impl MockChain {
        fn new() -> Self {
            Self {
                storage: Mutex::new(HashMap::new()),
                nonce: std::sync::atomic::AtomicU64::new(0),
                submissions: Mutex::new(Vec::new()),
                unscheduled: Mutex::new(std::collections::HashSet::new()),
                confirm_on_submit: true,
                fail_reads: false,
                finalized_number: 100,
            }
        }

        fn with_lease(&self, lease_id: u64, lease: &codec::Lease) -> &Self {
            self.storage
                .lock()
                .unwrap()
                .insert(codec::leases_storage_key(lease_id), lease.encode());
            self
        }

        /// Turns the lease into an off-chain `create_lease` one: no
        /// `ScheduledLeases` record. Every other lease reads as on-chain
        /// scheduled (the pallet keys the confirmation on that record).
        fn without_schedule_record(&self, lease_id: u64) -> &Self {
            self.unscheduled.lock().unwrap().insert(lease_id);
            self
        }

        fn with_confirmation(&self, lease_id: u64, block: u32) -> &Self {
            self.storage.lock().unwrap().insert(
                codec::deploy_confirmations_storage_key(lease_id),
                block.to_le_bytes().to_vec(),
            );
            self
        }

        fn confirmation(&self, lease_id: u64) -> u32 {
            match self
                .storage
                .lock()
                .unwrap()
                .get(&codec::deploy_confirmations_storage_key(lease_id))
            {
                Some(bytes) => {
                    u32::from_le_bytes(bytes.as_slice().try_into().expect("4-byte marker"))
                }
                None => 0,
            }
        }

        fn submission_count(&self) -> usize {
            self.submissions.lock().unwrap().len()
        }

        fn active_lease(&self, provider: [u8; 32], resource_hash: [u8; 32]) -> codec::Lease {
            codec::Lease {
                provider,
                consumer: [0x22; 32],
                resource_hash,
                start: 90,
                end: 200,
                state: codec::LeaseState::Active,
            }
        }
    }

    #[async_trait::async_trait]
    impl ChainVerifier for MockChain {
        fn source_name(&self) -> &'static str {
            "mock"
        }

        async fn finalized_head(&self) -> Result<crate::verifier::FinalizedHead, ChainError> {
            Ok(crate::verifier::FinalizedHead {
                hash: [7u8; 32],
                number: self.finalized_number,
            })
        }

        async fn runtime_version(&self) -> Result<crate::verifier::RuntimeVersionInfo, ChainError> {
            Ok(crate::verifier::RuntimeVersionInfo {
                spec_version: 14,
                transaction_version: 7,
            })
        }

        async fn lag_status(&self) -> Result<crate::verifier::LagStatus, ChainError> {
            Ok(crate::verifier::LagStatus {
                finalized: crate::verifier::FinalizedHead {
                    hash: [7u8; 32],
                    number: self.finalized_number,
                },
                announced: None,
                finalized_head_stale: None,
            })
        }

        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            if self.fail_reads {
                return Err(ChainError::NotSynced("mock: reads disabled".into()));
            }
            if let Some(stored) = self.storage.lock().unwrap().get(key) {
                return Ok(Some(stored.clone()));
            }
            if key.starts_with(&codec::scheduled_leases_map_prefix()) {
                let lease_id =
                    u64::from_le_bytes(key[key.len() - 8..].try_into().expect("8-byte key"));
                if !self.unscheduled.lock().unwrap().contains(&lease_id) {
                    return Ok(Some(
                        codec::SchedulingRecord {
                            workload_id_hash: [0x11; 32],
                            provider: [0x22; 32],
                            cpu: 100,
                            ram: 64,
                            storage: 1,
                            scheduled_at: 90,
                        }
                        .encode(),
                    ));
                }
            }
            Ok(None)
        }

        async fn read_storage_keys_paged(
            &self,
            prefix: &[u8],
            count: u32,
            start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            if self.fail_reads {
                return Err(ChainError::NotSynced("mock: reads disabled".into()));
            }
            let mut keys: Vec<Vec<u8>> = self
                .storage
                .lock()
                .unwrap()
                .keys()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect();
            keys.sort();
            if let Some(start) = start_key {
                // Substrate's state_getKeysPaged resumes AFTER start_key; the
                // filter keeps the mock's pagination semantics identical
                // regardless of the caller's inclusive/exclusive assumption.
                keys.retain(|key| key.as_slice() > start);
            }
            keys.truncate(count as usize);
            Ok(keys)
        }

        fn genesis_hash(&self) -> Option<[u8; 32]> {
            Some([0xaa; 32])
        }

        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([0xaa; 32])
        }

        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(self.nonce.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
        }

        async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError> {
            self.submissions.lock().unwrap().push(extrinsic.to_vec());
            if self.confirm_on_submit {
                // Simulate inclusion: the call is the extrinsic's tail --
                // pallet index ++ call index ++ lease_id (8-byte LE u64).
                let call = &extrinsic[extrinsic.len() - 10..];
                if call[..2]
                    == [
                        SCHEDULING_PALLET_INDEX,
                        CONFIRM_DEPLOYED_BY_PROVIDER_CALL_INDEX,
                    ]
                {
                    let mut lease_id = [0u8; 8];
                    lease_id.copy_from_slice(&call[2..]);
                    let lease_id = u64::from_le_bytes(lease_id);
                    self.storage.lock().unwrap().insert(
                        codec::deploy_confirmations_storage_key(lease_id),
                        (self.finalized_number as u32).to_le_bytes().to_vec(),
                    );
                }
            }
            Ok(())
        }

        fn expected_runtime_version(&self) -> crate::verifier::ExpectedRuntimeVersion {
            crate::verifier::ExpectedRuntimeVersion {
                spec_version: 14,
                transaction_version: 7,
            }
        }

        fn max_finality_lag(&self) -> u64 {
            20
        }

        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(60)
        }
    }

    fn fast_timing() -> SubmitTiming {
        SubmitTiming {
            finality_wait: Duration::from_millis(300),
            poll_interval: Duration::from_millis(10),
            max_attempts: 3,
            retry_backoff: Duration::from_millis(5),
        }
    }

    /// Waits (bounded) for the queue to drain -- the worker's dedupe set
    /// emptying is the observable "processing finished" signal.
    async fn wait_drained(submitter: &ConfirmationSubmitter) {
        for _ in 0..500 {
            if submitter.pending() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the confirmation worker did not drain the queue in time");
    }

    fn test_record(
        workload_id: &str,
        lease_id: &str,
        phase: agent_core::local_state::WorkloadPhase,
    ) -> agent_core::local_state::WorkloadRecord {
        agent_core::local_state::WorkloadRecord {
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image: "busybox:1.36".to_string(),
            spec_hash: [0x42; 32],
            container_id: Some(format!("container-{workload_id}")),
            vm_handle: None,
            runtime: agent_core::local_state::WorkloadRuntime::Container,
            phase,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(17_000_003_600),
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
        }
    }

    // --- the call encoding (pinned against the codec's golden vector) -----

    #[test]
    fn confirm_deployed_call_is_pallet_19_call_index_4_with_a_fixed_u64_lease_id() {
        // The codec's golden vector (generated from the Go bridge's signCall)
        // pins the same call bytes as the signed extrinsic's tail:
        // [19, 4, lease_id as 8-byte LE]. NO compact encoding -- the pallet
        // declares a plain u64.
        assert_eq!(
            confirm_deployed_call(1),
            vec![19u8, 4u8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            confirm_deployed_call(1)[2..],
            1u64.to_le_bytes(),
            "the lease_id is the fixed 8-byte LE u64"
        );
    }

    // --- the signing + submission path (test 3's Agent-side half) ---------

    #[tokio::test]
    async fn the_submitted_extrinsic_is_signed_by_the_agents_own_account_and_verifies() {
        let (identity, account, _dir) = test_identity(0x11);
        let chain = Arc::new(MockChain::new());
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(7));
        wait_drained(&submitter).await;

        assert_eq!(chain.submission_count(), 1, "exactly one extrinsic");
        let extrinsic = chain.submissions.lock().unwrap()[0].clone();

        // Parse the envelope (codec.rs's build_signed_extrinsic layout):
        // compact(length) ++ [0x84, MultiAddress::Id 0x00, account(32),
        // 0x00 (Ed25519), signature(64), extra, call].
        let (body_len, consumed) = codec::compact_decode(&extrinsic).expect("length prefix");
        assert_eq!(consumed + body_len as usize, extrinsic.len());
        let body = &extrinsic[consumed..];
        assert_eq!(body[0], 0x80 | codec::RUNTIME_EXTRINSIC_VERSION);
        assert_eq!(body[1], 0x00, "MultiAddress::Id variant");
        assert_eq!(
            &body[2..34],
            &account[..],
            "the extrinsic is FROM the Agent's own chain account (ADR-044 §1.2)"
        );
        assert_eq!(body[34], 0x00, "Ed25519 signature type");
        let signature: [u8; 64] = body[35..99].try_into().expect("64-byte signature");
        let call = &body[body.len() - 10..];
        assert_eq!(call, &confirm_deployed_call(7));
        // extra = MORTAL era (2 bytes, anchored at the mock's finalized
        // head number 100 -- ADR-046/#230) ++ compact(nonce = 0, the
        // mock's first) ++ compact(tip = 0).
        let extra = &body[99..body.len() - 10];
        assert_eq!(extra, &codec::extrinsic_extra(0, 0, 100));
        assert_eq!(
            &extra[..2],
            &codec::encode_mortal_era(100),
            "the era is mortal, anchored at the finalized head"
        );

        // The signature verifies against the Agent's public key over the
        // canonical signing payload (genesis-bound, runtime-version-bound,
        // era-anchor-bound): the same construction the Go bridge's
        // signCall produces.
        let payload = codec::extrinsic_signing_payload(
            call,
            extra,
            &codec::RuntimeVersionPair {
                spec_version: 14,
                transaction_version: 7,
            },
            &[0xaa; 32],
            &[7u8; 32],
        );
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let verifying = VerifyingKey::from_bytes(&account).expect("account public key");
        verifying
            .verify(&payload, &Signature::from_bytes(&signature))
            .expect("the confirmation signature must verify against the Agent's key");

        // confirm_on_submit: the marker landed and the worker stopped.
        assert_eq!(chain.confirmation(7), 100);
        assert_eq!(submitter.pending(), 0);
    }

    // --- single-flight dedupe (design §4.2) --------------------------------

    #[tokio::test]
    async fn single_flight_dedupes_one_confirmation_per_lease() {
        let (identity, account, _dir) = test_identity(0x22);
        let chain = Arc::new(MockChain::new());
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(7), "first enqueue queues");
        assert!(
            !submitter.enqueue(7),
            "a second enqueue for the same lease is deduped (one confirmation in flight per lease)"
        );
        assert!(submitter.enqueue(8), "a different lease queues");
        wait_drained(&submitter).await;

        assert_eq!(chain.submission_count(), 2, "one extrinsic per lease");
        assert_eq!(chain.confirmation(7), 100);
        assert_eq!(chain.confirmation(8), 100);
        // After draining, the same lease can be enqueued again (the dedupe
        // entry is released): a later rescan/retry is not permanently locked.
        // The re-enqueued confirmation re-reads the marker FIRST (idempotence
        // before submission): already confirmed -> no second extrinsic, and
        // the pallet's first-write-wins marker is unchanged.
        assert!(submitter.enqueue(7));
        wait_drained(&submitter).await;
        assert_eq!(
            chain.submission_count(),
            2,
            "the re-enqueue stops at the marker re-read: no second extrinsic for a confirmed lease"
        );
        assert_eq!(
            chain.confirmation(7),
            100,
            "first-write-wins: the marker is unchanged"
        );
    }

    // --- bounded retries (design §4.2) -------------------------------------

    #[tokio::test]
    async fn bounded_retries_then_pending_when_the_marker_never_lands() {
        let (identity, account, _dir) = test_identity(0x33);
        let chain = Arc::new(MockChain {
            confirm_on_submit: false,
            ..MockChain::new()
        });
        let timing = SubmitTiming {
            max_attempts: 3,
            ..fast_timing()
        };
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            timing,
        );
        submitter.enqueue(7);
        wait_drained(&submitter).await;

        assert_eq!(
            chain.submission_count(),
            3,
            "exactly max_attempts submissions, then the queue empties (Pending)"
        );
        assert_eq!(chain.confirmation(7), 0, "the marker never landed");
        assert_eq!(submitter.pending(), 0, "the dedupe entry is released");
        // The nonce advanced per attempt: sequential nonces, one extrinsic in
        // flight per account at a time (design §4.2).
        assert_eq!(chain.nonce.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    // --- restart rescan (ADR-044 required test 7) --------------------------

    #[tokio::test]
    async fn rescan_resumes_unconfirmed_running_records_exactly_once() {
        let (identity, account, _dir) = test_identity(0x44);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        // The durable record an Agent killed between local RUNNING and the
        // extrinsic would have left behind (the executor persists
        // lease_id -> container BEFORE deploy returns, ADR-044 §6).
        local_state
            .reserve_workload(
                &test_record(
                    "workload-7",
                    "7",
                    agent_core::local_state::WorkloadPhase::Running,
                ),
                8,
            )
            .expect("reserve");

        let chain = Arc::new(MockChain::new());
        let lease = chain.active_lease(account, [0x33; 32]);
        chain.with_lease(7, &lease);
        // confirmation(7) == 0: never recorded on chain.

        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        let enqueued = submitter.rescan(&local_state).await.expect("rescan");
        assert_eq!(enqueued, 1, "the unconfirmed Running record is resumed");
        wait_drained(&submitter).await;
        assert_eq!(chain.submission_count(), 1, "confirmed exactly once");
        assert_eq!(chain.confirmation(7), 100, "the marker landed");

        // A second rescan (the chain now says confirmed): nothing to do --
        // exactly once across restarts.
        let enqueued = submitter.rescan(&local_state).await.expect("rescan");
        assert_eq!(enqueued, 0);
        assert_eq!(chain.submission_count(), 1, "no second extrinsic");
    }

    #[tokio::test]
    async fn a_lease_without_a_scheduling_record_is_never_submitted() {
        // The off-chain create_lease path leaves no ScheduledLeases record;
        // confirm_deployed_by_provider would fail UnknownLease and keep its
        // fee, so the worker submits nothing and does not burn its attempts.
        let (identity, account, _dir) = test_identity(0x56);
        let chain = Arc::new(MockChain::new());
        let lease = chain.active_lease(account, [0x33; 32]);
        chain.with_lease(12, &lease).without_schedule_record(12);

        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(12));
        wait_drained(&submitter).await;
        assert_eq!(chain.submission_count(), 0, "no doomed extrinsic is signed");
        assert_eq!(chain.confirmation(12), 0);
    }

    #[tokio::test]
    async fn rescan_skips_terminal_absent_unparseable_and_stopped_records() {
        let (identity, account, _dir) = test_identity(0x55);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        use agent_core::local_state::WorkloadPhase;
        // lease 8: absent at the finalized head.
        // lease 9: terminal (Expired).
        // lease "not-a-u64": unparseable local lease_id.
        // lease 10: Active but the record is Stopped (not capacity-consuming).
        // lease 11: already confirmed on chain.
        local_state
            .reserve_workload(&test_record("w8", "8", WorkloadPhase::Running), 8)
            .expect("reserve 8");
        local_state
            .reserve_workload(&test_record("w9", "9", WorkloadPhase::Running), 8)
            .expect("reserve 9");
        local_state
            .reserve_workload(&test_record("w10", "not-a-u64", WorkloadPhase::Running), 8)
            .expect("reserve 10");
        local_state
            .reserve_workload(&test_record("w11", "10", WorkloadPhase::Stopped), 8)
            .expect("reserve 11");
        local_state
            .reserve_workload(&test_record("w12", "11", WorkloadPhase::Running), 8)
            .expect("reserve 12");

        let chain = Arc::new(MockChain::new());
        let mut expired = chain.active_lease(account, [0x33; 32]);
        expired.state = codec::LeaseState::Expired;
        chain.with_lease(9, &expired);
        chain.with_lease(10, &chain.active_lease(account, [0x33; 32]));
        chain.with_lease(11, &chain.active_lease(account, [0x33; 32]));
        chain.with_confirmation(11, 42);

        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        let enqueued = submitter.rescan(&local_state).await.expect("rescan");
        assert_eq!(enqueued, 0, "nothing is confirmable in this set");
        wait_drained(&submitter).await;
        assert_eq!(chain.submission_count(), 0, "no extrinsic submitted");
    }

    #[tokio::test]
    async fn rescan_propagates_chain_failures_for_the_callers_retry() {
        let (identity, account, _dir) = test_identity(0x66);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        local_state
            .reserve_workload(
                &test_record("w7", "7", agent_core::local_state::WorkloadPhase::Running),
                8,
            )
            .expect("reserve");
        let chain = Arc::new(MockChain {
            fail_reads: true,
            ..MockChain::new()
        });
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        let error = submitter
            .rescan(&local_state)
            .await
            .expect_err("a not-synced chain must refuse, never silently pass");
        assert!(
            matches!(error, RescanError::Chain(ChainError::NotSynced(_))),
            "the chain failure propagates: {error}"
        );
    }

    // --- the operator-node write channel over a fake loopback node ---------

    /// The submission path end-to-end through the REAL
    /// [`crate::source_operator::OperatorNodeSource`] write channel against a
    /// fake JSON-RPC node on loopback (the slice-1 R2/D1 fake-node idiom):
    /// nonce fetch, genesis binding, signing, `author_submitExtrinsic` --
    /// no separate RPC client, no testnet required.
    #[tokio::test]
    async fn operator_source_submits_the_signed_confirmation_over_loopback() {
        use crate::source_operator::OperatorNodeSource;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (identity, account, _dir) = test_identity(0x77);
        let genesis = [0xbb; 32];

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake operator node");
        let addr = listener.local_addr().expect("fake node addr");
        let submitted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let submitted_sink = Arc::clone(&submitted);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 16384];
                let Ok(read) = socket.read(&mut buf).await else {
                    break;
                };
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                let body = if request.contains("chain_getBlockHash") {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                        hex::encode(genesis)
                    )
                } else if request.contains("chain_getFinalizedHead") {
                    r#"{"jsonrpc":"2.0","id":6,"result":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#
                        .to_string()
                } else if request.contains("chain_getHeader") {
                    r#"{"jsonrpc":"2.0","id":7,"result":{"number":"0x64","hash":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","parentHash":"0x00","stateRoot":"0x00","extrinsicsRoot":"0x00"}}"#
                        .to_string()
                } else if request.contains("system_accountNextIndex") {
                    r#"{"jsonrpc":"2.0","id":2,"result":3}"#.to_string()
                } else if request.contains("state_getRuntimeVersion") {
                    // The fake node models the chain this test's payloads
                    // are bound to: sign_and_submit binds the signing
                    // payload to the CHAIN-REPORTED version, and the test
                    // recomputes the payload with the same pair below --
                    // a self-consistent pair that does not move with the
                    // build constants (#297's documented practice; the
                    // constants' own drift guard is
                    // expected_spec_version_matches_the_runtime_source,
                    // and the readiness gate that exact-matches them lives
                    // in agent-api's deploy-readiness check, which this
                    // test bypasses).
                    r#"{"jsonrpc":"2.0","id":3,"result":{"specVersion":14,"transactionVersion":7}}"#
                        .to_string()
                } else if request.contains("state_getStorage")
                    && request.contains(&hex::encode(codec::scheduled_leases_map_prefix()))
                {
                    // The lease was scheduled on chain: the confirmation is
                    // keyed on this record (UnknownLease without it).
                    let record = codec::SchedulingRecord {
                        workload_id_hash: [0x11; 32],
                        provider: [0x22; 32],
                        cpu: 100,
                        ram: 64,
                        storage: 1,
                        scheduled_at: 90,
                    }
                    .encode();
                    format!(
                        r#"{{"jsonrpc":"2.0","id":4,"result":"0x{}"}}"#,
                        hex::encode(record)
                    )
                } else if request.contains("state_getStorage") {
                    // Unconfirmed: the marker key has no value.
                    r#"{"jsonrpc":"2.0","id":4,"result":null}"#.to_string()
                } else if request.contains("author_submitExtrinsic") {
                    // Capture the extrinsic hex the Agent submitted.
                    let value: serde_json::Value = serde_json::from_str(
                        request
                            .split_once("\r\n\r\n")
                            .map(|(_, body)| body)
                            .unwrap_or("{}"),
                    )
                    .expect("JSON-RPC request body");
                    let extrinsic_hex = value["params"][0].as_str().expect("hex extrinsic");
                    submitted_sink
                        .lock()
                        .unwrap()
                        .push(extrinsic_hex.to_string());
                    r#"{"jsonrpc":"2.0","id":5,"result":"0xabababababababababababababababababababababababababababababababababab"}"#
                        .to_string()
                } else {
                    break;
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let settings = agent_core::ChainSettings {
            chain_mode: agent_core::ChainMode::Verify,
            source: agent_core::ChainSource::OperatorNode,
            operator_node_endpoint: format!("http://{addr}"),
            ..agent_core::ChainSettings::default()
        };
        let verifier: Arc<dyn ChainVerifier> = Arc::new(
            OperatorNodeSource::connect(&settings)
                .await
                .expect("connect"),
        );
        // Genesis bound from the node's own chain (ADR-044 §7).
        assert_eq!(
            verifier.signing_genesis_hash().await.expect("genesis"),
            genesis
        );

        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&verifier),
            identity,
            account,
            SubmitTiming {
                finality_wait: Duration::from_millis(120),
                poll_interval: Duration::from_millis(20),
                max_attempts: 1,
                retry_backoff: Duration::from_millis(10),
            },
        );
        submitter.enqueue(7);
        wait_drained(&submitter).await;

        let captured = submitted.lock().unwrap().clone();
        assert_eq!(
            captured.len(),
            1,
            "one author_submitExtrinsic reached the node"
        );
        let extrinsic = hex::decode(captured[0].strip_prefix("0x").expect("0x")).expect("hex");

        // The submitted extrinsic: the Agent's account, call_index 4, the
        // node's nonce (3), signed by the Agent's key over the genesis-bound
        // payload with the mortal era anchored at the node's finalized head
        // (number 0x64 = 100, hash 0xcc..cc -- ADR-046/#230).
        let (body_len, consumed) = codec::compact_decode(&extrinsic).expect("length prefix");
        assert_eq!(consumed + body_len as usize, extrinsic.len());
        let body = &extrinsic[consumed..];
        assert_eq!(&body[2..34], &account[..], "from the Agent's own account");
        let signature: [u8; 64] = body[35..99].try_into().expect("signature");
        let call = &body[body.len() - 10..];
        assert_eq!(call, &confirm_deployed_call(7));
        let extra = &body[99..body.len() - 10];
        assert_eq!(
            extra,
            &codec::extrinsic_extra(3, 0, 100),
            "the node's nonce, mortal era anchored at its finalized head (100)"
        );
        let payload = codec::extrinsic_signing_payload(
            call,
            extra,
            &codec::RuntimeVersionPair {
                spec_version: 14,
                transaction_version: 7,
            },
            &genesis,
            &[0xccu8; 32],
        );
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        VerifyingKey::from_bytes(&account)
            .expect("account")
            .verify(&payload, &Signature::from_bytes(&signature))
            .expect("signature verifies against the Agent's key");
    }
}

#[cfg(test)]
mod nonce_selection_tests {
    use super::{select_nonce, SUBMITTED_NONCE_TTL};
    use std::time::Instant;

    #[test]
    fn without_a_recent_submission_the_chain_view_is_the_nonce() {
        let now = Instant::now();
        assert_eq!(select_nonce(7, None, now), 7);
    }

    #[test]
    fn a_pending_submission_the_chain_does_not_show_yet_is_not_reused() {
        // Submitted nonce 7, the chain still reads 7: the next free nonce is 8.
        let now = Instant::now();
        assert_eq!(select_nonce(7, Some((7, now)), now), 8);
    }

    #[test]
    fn a_chain_already_past_the_submission_wins() {
        // Submitted 7 and the chain now reads 9 (more pool or block activity):
        // never move backwards onto a consumed nonce.
        let now = Instant::now();
        assert_eq!(select_nonce(9, Some((7, now)), now), 9);
    }

    #[test]
    fn an_expired_submission_no_longer_shadows_the_chain() {
        // Past the mortal era the extrinsic is dead; a stale record must not
        // skip a nonce the chain still expects.
        let then = Instant::now();
        let later = then + SUBMITTED_NONCE_TTL + std::time::Duration::from_secs(1);
        assert_eq!(select_nonce(7, Some((7, then)), later), 7);
    }
}
