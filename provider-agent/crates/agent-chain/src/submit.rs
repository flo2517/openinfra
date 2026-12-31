//! The provider-signed deploy-confirmation flow (issue #228 Phase A slice 2;
//! design §4, ADR-044 §3/§6).
//!
//! After the executor confirms a workload RUNNING locally (and the durable
//! `lease_id -> container` record is persisted before `deploy` returns), the
//! Agent submits `confirm_deployed_by_provider(lease_id)` itself, signed with
//! its own provider key (ADR-044 §1.2: the identity key IS the chain account).
//! This module owns that path:
//!
//! - **the lease is activated by the provider first** (ADR-045 Amendment 2,
//!   issue #337): the Control Plane no longer holds a root key that moves a
//!   lease `Created -> Active` before dispatching the deploy, so the lease is
//!   still `Created` when the deploy arrives. Once the workload is RUNNING
//!   locally, the worker reads the lease from verified finalized state and,
//!   when it is `Created`, signs and submits `activate_lease(lease_id)` (the
//!   lease's provider is the only signer the runtime accepts) through the
//!   same [`sign_and_submit`] path, waits (bounded, like the marker wait)
//!   until the lease reads `Active` at the finalized head, and only THEN
//!   submits `confirm_deployed_by_provider`. An `Active` lease skips the
//!   activation; an absent, terminal (`Completed`/`Expired`) or `Disputed`
//!   lease, a lease that names another provider, and a lease at/past its
//!   `end` are never activated (the runtime refuses each) -- the worker
//!   leaves them alone with a log. Activation is idempotent for the Agent:
//!   every retry re-reads the finalized lease first, so a transition that
//!   landed after a lost response is never resubmitted.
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
//!   rescan skips terminal/`Disputed` leases for the same reason (a `Created`
//!   lease is resumed: the worker activates it first).
//! - `confirm_deployed_by_provider` is keyed on `ScheduledLeases[lease_id]`
//!   (`UnknownLease` otherwise), a record only on-chain scheduling writes. A
//!   lease created by the off-chain `create_lease` path has none, so the
//!   worker reads the record after activation and, when it is absent, logs
//!   the cause and submits nothing (a failed dispatch keeps its fee and no retry can
//!   succeed). Such a lease stays unconfirmed; that is the dev stack's
//!   default until `OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true`.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_core::{identity::IdentityManager, local_state::LocalState};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::codec::{
    build_signed_extrinsic, extrinsic_extra, extrinsic_signing_payload, RuntimeVersionPair,
    RUNTIME_EXTRINSIC_VERSION,
};
use crate::codec::{LeaseState, MORTAL_ERA_PERIOD};
use crate::rotation::act_as_call;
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

/// `pallet-lease`'s index in the same `construct_runtime!` ordering (Lease
/// 12). Pinned by the golden fixture `call_activate_lease.bin` and by the
/// runtime-source drift test below.
pub const LEASE_PALLET_INDEX: u8 = 12;

/// `activate_lease`'s `call_index` in `pallet-lease` (ADR-045 Amendment 2:
/// `update_lease_state`'s call_index 1 is retired, never reused; 2 is
/// `request_completion`; 3 is the provider-signed `Created -> Active` edge;
/// 4/5/6 are `expire_lease`/`dispute_lease`/`resolve_lease_dispute`, none of
/// which this Agent signs).
pub const ACTIVATE_LEASE_CALL_INDEX: u8 = 3;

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

/// Builds the `activate_lease(lease_id)` call bytes (ADR-045 Amendment 2):
/// pallet index 12 ++ call index 3 ++ `lease_id` as the fixed 8-byte
/// little-endian u64 the pallet declares (no compact encoding). Signed by the
/// lease's provider; the runtime refuses any other signer, a lease that is
/// not `Created`, and a lease at/after its end.
pub fn activate_lease_call(lease_id: u64) -> Vec<u8> {
    let mut call = Vec::with_capacity(10);
    call.push(LEASE_PALLET_INDEX);
    call.push(ACTIVATE_LEASE_CALL_INDEX);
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
    /// The lease can never be activated or confirmed from this state (absent
    /// at the finalized head, terminal, `Disputed`, past its `end`, or naming
    /// another provider): the runtime would refuse the extrinsic, so the
    /// worker submits nothing and stops without burning retries. Carries the
    /// reason for the log.
    NotConfirmable(String),
}

/// Where the lease stands before the confirmation is submitted
/// (ADR-045 Amendment 2): the result of the activation step.
#[derive(Debug)]
enum Activation {
    /// The lease reads `Active` in verified finalized state (it was already
    /// Active, or this attempt's `activate_lease` finalized).
    Active,
    /// `activate_lease` was submitted but the lease did not read `Active`
    /// within the bounded wait: no confirmation is submitted; the attempt
    /// loop retries (re-reading first).
    NotYetActive,
    /// Not activatable/confirmable -- see [`Outcome::NotConfirmable`].
    Refused(String),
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
            requeue: tx.downgrade(),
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
    /// every durable `WorkloadRecord` of a workload that ran and still holds
    /// its place (`Running`, or a database paused by its write gate), read `DeployConfirmations[lease_id]` at the finalized head --
    ///
    /// - non-zero: already confirmed on chain, nothing to do (the chain --
    ///   not a local flag -- is the source of truth);
    /// - zero with the lease still `Active` or `Created`: the confirmation
    ///   was never recorded (an Agent kill between local RUNNING and
    ///   submission -- or between RUNNING and the provider-signed
    ///   `activate_lease` of ADR-045 Amendment 2, which leaves the lease
    ///   `Created`): re-enqueue it; the worker activates a `Created` lease
    ///   first. The pallets' idempotence plus the worker's re-read make the
    ///   resubmission exactly-once even if an earlier attempt's extrinsic was
    ///   still in flight when the Agent died;
    /// - zero with the lease absent or terminal/`Disputed` (OQ6's gate
    ///   refuses a terminal lease at dispatch anyway), or an unparseable
    ///   local `lease_id`: skipped with a log -- there is nothing
    ///   confirmable.
    ///
    /// The executor's own recovery must have run first: it is what tells a
    /// workload that runs from one whose Agent was stopped before the start.
    /// Confirming the second would bind the lease to a workload that never ran.
    ///
    /// Returns the number of confirmations enqueued. Chain-read failures
    /// propagate: the caller (agent-cli's boot task) retries -- a
    /// not-yet-synced light client refuses with `NotSynced` until it can
    /// answer, which is an explicit refusal, never a silent pass.
    pub async fn rescan(&self, local_state: &LocalState) -> Result<usize, RescanError> {
        let records = local_state.chain_workloads()?;
        let mut enqueued = 0;
        for record in records {
            // Provisioning and Starting have not run yet. For a managed database that is ADR-058
            // Amendment 7: its lease is confirmed at its first start, not at its placement.
            if !matches!(
                record.phase,
                agent_core::local_state::WorkloadPhase::Running
                    | agent_core::local_state::WorkloadPhase::Fenced
            ) {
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
                Some(lease) if !matches!(lease.state, LeaseState::Created | LeaseState::Active) => {
                    // Terminal/Disputed leases are not confirmable (OQ6's
                    // gate refuses terminal/expired at dispatch, and the
                    // runtime never activates them).
                    info!(
                        lease_id,
                        state = ?lease.state,
                        "restart rescan: lease is terminal/disputed; confirmation not resumed"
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
///
/// `account` is the provider's. After a key rotation (ADR-049 Amendment 6) it
/// is not the key's own: the call is then wrapped in `Keys::act_as`, and the
/// present key signs, pays the fee and gives the nonce.
pub(crate) async fn sign_and_submit(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    call: &[u8],
) -> Result<(), ChainError> {
    sign_and_submit_noting(verifier, identity, account, call, &|_| {}).await
}

/// [`sign_and_submit`], telling `before_send` the first block that can no
/// longer include the extrinsic, just before it leaves. From that call on the
/// extrinsic may be on its way, even when this function returns an error or is
/// cancelled: a lost reply is not a refusal.
pub(crate) async fn sign_and_submit_noting(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    call: &[u8],
    before_send: &(dyn Fn(u64) + Sync),
) -> Result<(), ChainError> {
    // One extrinsic in flight per account (the rule stated above): when the
    // source keeps a ledger, it is held from the nonce read through the
    // submission, so two loops of this Agent (publication, bond, activation,
    // offer, the confirmation worker) never sign the same nonce. Released
    // before any caller waits for finality -- the wait is each caller's own.
    let (signer, call) = signer_and_call(identity, account, call).await?;
    let (account, call) = (&signer, call.as_ref());
    let mut ledger = match verifier.submit_ledger() {
        Some(ledger) => Some(ledger.0.lock().await),
        None => None,
    };
    let chain_nonce = verifier.account_nonce(account).await?;
    let submitted_at = Instant::now();
    let nonce = match ledger.as_mut() {
        Some(map) => select_nonce(chain_nonce, map.entry(*account).or_default(), submitted_at),
        None => chain_nonce,
    };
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
    before_send(head.number.saturating_add(MORTAL_ERA_PERIOD));
    verifier.submit_extrinsic(&extrinsic).await?;
    if let Some(map) = ledger.as_mut() {
        map.entry(*account).or_default().insert(nonce, submitted_at);
    }
    Ok(())
}

/// Who signs `call` for `account`, and what it signs.
async fn signer_and_call<'a>(
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    call: &'a [u8],
) -> Result<([u8; 32], Cow<'a, [u8]>), ChainError> {
    let failed = |error| ChainError::Source(format!("identity key unreadable: {error}"));
    let Some(acts_for) = identity.acts_for().await.map_err(failed)? else {
        return Ok((*account, Cow::Borrowed(call)));
    };
    if acts_for != *account {
        return Err(ChainError::Source(
            "the identity key was rotated in for another account than the one named".to_owned(),
        ));
    }
    let mut present = [0u8; 32];
    let public_key = identity.get_public_key().await.map_err(failed)?;
    hex::decode_to_slice(&public_key, &mut present)
        .map_err(|error| ChainError::Source(format!("identity public key: {error}")))?;
    Ok((present, Cow::Owned(act_as_call(account, call))))
}

/// The account whose nonce a call for `account` uses: the present key's own.
pub(crate) async fn signing_account(
    identity: &dyn IdentityManager,
    account: &[u8; 32],
) -> Result<[u8; 32], ChainError> {
    Ok(signer_and_call(identity, account, &[]).await?.0)
}

/// How long a submitted nonce shadows the chain's view of the account's
/// nonce. The mortal era lives 64 finalized-head blocks (about 3.5 minutes
/// at the testnet's 3 s blocks), so past this window the extrinsic is dead
/// whether or not it was ever included.
const SUBMITTED_NONCE_TTL: Duration = Duration::from_secs(240);

/// Nonces this process submitted for one account and when, each with its own
/// clock.
pub(crate) type SubmittedNonces = BTreeMap<u64, Instant>;

/// Per-source record of the nonces this process submitted for each account.
/// Each real source owns one (see
/// [`ChainVerifier::submit_ledger`](crate::verifier::ChainVerifier::submit_ledger)),
/// so the Agent's loops, which share one source and one account, see each
/// other's submissions. The chain's nonce read cannot see a submission that
/// has not landed yet, so without this two loops reading it together would
/// sign the same nonce.
#[derive(Default)]
pub struct SubmitLedger(
    tokio::sync::Mutex<HashMap<[u8; 32], SubmittedNonces>>,
    // Per account: the first block that can no longer include the last
    // bond_stake sent (bond.rs). Kept here so the loop and the explicit bond
    // path of one source see each other's bond, the same way they see each
    // other's nonces.
    std::sync::Mutex<HashMap<[u8; 32], u64>>,
);

impl SubmitLedger {
    fn bonds(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], u64>> {
        self.1
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The first block that can no longer include a bond_stake sent for
    /// `account` through this source, or `None` when none was sent.
    pub(crate) fn bond_held_until(&self, account: &[u8; 32]) -> Option<u64> {
        self.bonds().get(account).copied()
    }

    /// Records a bond_stake that is about to be sent for `account`.
    pub(crate) fn hold_bond_until(&self, account: &[u8; 32], block: u64) {
        let mut bonds = self.bonds();
        let held = bonds.entry(*account).or_insert(block);
        *held = (*held).max(block);
    }

    /// Forgets the bond record once the finalized chain shows the bond.
    pub(crate) fn forget_bond_submission(&self, account: &[u8; 32]) {
        self.bonds().remove(account);
    }
}

/// The nonce to sign with: the lowest one, from the chain's view up, that no
/// live submission of this process uses. A submission is live for
/// [`SUBMITTED_NONCE_TTL`]; it may not be visible in the chain's read yet.
///
/// Each nonce has its own clock. A lost extrinsic leaves a gap the chain waits
/// at: once that extrinsic is dead its nonce is the lowest free one, so the
/// next submission fills the gap, while the later ones, still live, are not
/// signed twice.
pub(crate) fn select_nonce(chain_nonce: u64, submitted: &mut SubmittedNonces, now: Instant) -> u64 {
    submitted.retain(|nonce, at| {
        *nonce >= chain_nonce && now.saturating_duration_since(*at) < SUBMITTED_NONCE_TTL
    });
    let mut nonce = chain_nonce;
    while submitted.contains_key(&nonce) {
        nonce += 1;
    }
    nonce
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
    /// The worker's own queue: a lease whose attempts ran out is queued
    /// again once the nonce window has ended (see [`MAX_CONFIRMATION_ROUNDS`]).
    /// Weak, so the worker still ends when its submitter is dropped.
    requeue: mpsc::WeakUnboundedSender<u64>,
}

/// How many rounds of bounded attempts a lease gets in this process. A round
/// is a few attempts over about three minutes; between rounds the worker waits
/// out [`SUBMITTED_NONCE_TTL`], the window in which a lost extrinsic's nonce
/// still counts as taken. Six rounds cover about 40 minutes; after that the
/// restart rescan is the recovery, as before.
pub(crate) const MAX_CONFIRMATION_ROUNDS: u32 = 6;

impl ConfirmationWorker {
    async fn run(self, mut rx: mpsc::UnboundedReceiver<u64>) {
        let mut rounds: HashMap<u64, u32> = HashMap::new();
        while let Some(lease_id) = rx.recv().await {
            let outcome = self.process(lease_id).await;
            if !matches!(outcome, Outcome::Pending(_)) {
                rounds.remove(&lease_id);
            }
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
                    let round = rounds.entry(lease_id).or_insert(0);
                    *round += 1;
                    if *round < MAX_CONFIRMATION_ROUNDS {
                        // A lost extrinsic leaves its nonce taken for one
                        // mortal era; queued again after that window, the
                        // chain's nonce is free and the retry fills the gap.
                        warn!(
                            lease_id,
                            error = ?last_error,
                            round = *round,
                            "lease activation / deploy confirmation still pending after bounded \
                             attempts; queued again once the submitted nonce window has ended \
                             (the workload keeps running -- a slow finality never fails a deploy, \
                             design J4)"
                        );
                        let requeue = self.requeue.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(SUBMITTED_NONCE_TTL).await;
                            if let Some(queue) = requeue.upgrade() {
                                let _ = queue.send(lease_id);
                            }
                        });
                    } else {
                        rounds.remove(&lease_id);
                        warn!(
                            lease_id,
                            error = ?last_error,
                            "lease activation / deploy confirmation still pending after {} rounds; \
                             the restart rescan resumes it (the workload keeps running -- a slow \
                             finality never fails a deploy, design J4)",
                            MAX_CONFIRMATION_ROUNDS
                        );
                    }
                }
                Outcome::NotConfirmable(reason) => {
                    warn!(
                        lease_id,
                        %reason,
                        "lease is not activatable/confirmable from its finalized state; \
                         nothing submitted (the runtime would refuse it)"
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
                // Terminal for this lease: retrying cannot change a refused
                // state, so the bounded attempts are not burned on it.
                Ok(Outcome::NotConfirmable(reason)) => return Outcome::NotConfirmable(reason),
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

    /// One attempt: re-read the marker (idempotence first), make sure the
    /// lease is `Active` in verified finalized state (submitting the
    /// provider-signed `activate_lease` when it is `Created`, ADR-045
    /// Amendment 2), then sign and submit `confirm_deployed_by_provider
    /// (lease_id)` through the shared provider-signed path, and wait for the
    /// marker in verified finalized state.
    async fn attempt(&self, lease_id: u64) -> Result<Outcome, ChainError> {
        // Idempotence first (design §4.4): a previous attempt may have
        // landed -- the re-read is always safe and stops the loop without a
        // second extrinsic.
        if let Some(block) = self.confirmed_block(lease_id).await? {
            return Ok(Outcome::Confirmed(block));
        }

        // ADR-045 Amendment 2: the lease is `Created` when the deploy arrives
        // (no Control Plane root activation any more). Activate it ourselves
        // -- and only confirm once the lease READS Active at the finalized
        // head; the relay's acknowledgement is never the evidence.
        match self.ensure_active(lease_id).await? {
            Activation::Active => {}
            Activation::NotYetActive => return Ok(Outcome::Pending(None)),
            Activation::Refused(reason) => return Ok(Outcome::NotConfirmable(reason)),
        }
        // Checked after activation: an off-chain lease still has to be
        // activated to run, it just cannot be confirmed.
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

    /// The activation step (ADR-045 Amendment 2), decided from the verified
    /// finalized lease:
    ///
    /// - `Active`: nothing to submit;
    /// - `Created`: sign and submit `activate_lease(lease_id)`, then poll
    ///   the lease (bounded by [`SubmitTiming::finality_wait`]) until it
    ///   reads `Active` -- a lease that terminalizes meanwhile stops the wait
    ///   as refused, an expired wait is [`Activation::NotYetActive`];
    /// - absent, `Completed`, `Expired`, `Disputed`, naming another
    ///   provider, or already at/past its `end` (the runtime refuses
    ///   activation at/after the lease end): [`Activation::Refused`], no
    ///   extrinsic.
    ///
    /// A chain read or submission failure propagates (a verification that
    /// cannot complete is never a pass); the attempt loop retries it.
    async fn ensure_active(&self, lease_id: u64) -> Result<Activation, ChainError> {
        let lease = match self.verifier.read_lease(lease_id).await? {
            Some(lease) => lease,
            None => {
                return Ok(Activation::Refused(format!(
                    "no lease {lease_id} at the finalized head"
                )))
            }
        };
        if lease.provider != self.account {
            return Ok(Activation::Refused(
                "the finalized lease names a different provider than this Agent".to_string(),
            ));
        }
        match lease.state {
            LeaseState::Active => return Ok(Activation::Active),
            LeaseState::Created => {}
            other => {
                return Ok(Activation::Refused(format!(
                    "lease state is {other:?}: only a Created lease is activated"
                )))
            }
        }
        let head = self.verifier.finalized_head().await?;
        if head.number >= u64::from(lease.end) {
            return Ok(Activation::Refused(format!(
                "finalized block {} is at or past the lease's end ({}): the runtime refuses \
                 activation",
                head.number, lease.end
            )));
        }

        sign_and_submit(
            &*self.verifier,
            &*self.identity,
            &self.account,
            &activate_lease_call(lease_id),
        )
        .await?;

        Ok(self.wait_for_activation(lease_id).await)
    }

    /// Polls the lease until it reads `Active` or the bounded wait expires
    /// (the same wall-clock bound as the marker wait). Read failures are
    /// logged and polled through; a lease that becomes terminal/absent ends
    /// the wait as refused.
    async fn wait_for_activation(&self, lease_id: u64) -> Activation {
        let deadline = Instant::now() + self.timing.finality_wait;
        loop {
            match self.verifier.read_lease(lease_id).await {
                Ok(Some(lease)) => match lease.state {
                    LeaseState::Active => return Activation::Active,
                    LeaseState::Created => {}
                    other => {
                        return Activation::Refused(format!(
                            "lease state became {other:?} while waiting for activation"
                        ))
                    }
                },
                Ok(None) => {
                    return Activation::Refused(format!(
                        "lease {lease_id} disappeared while waiting for activation"
                    ))
                }
                Err(error) => {
                    warn!(
                        lease_id,
                        %error,
                        "activation finality wait: lease read failed; polling on"
                    );
                }
            }
            if Instant::now() >= deadline {
                return Activation::NotYetActive;
            }
            tokio::time::sleep(self.timing.poll_interval).await;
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
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed key");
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
        /// A submitted `activate_lease` flips the stored lease to Active
        /// (simulating a finalized block containing it).
        activate_on_submit: bool,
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
                activate_on_submit: true,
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

        fn lease_state(&self, lease_id: u64) -> Option<codec::LeaseState> {
            self.storage
                .lock()
                .unwrap()
                .get(&codec::leases_storage_key(lease_id))
                .map(|bytes| codec::Lease::decode(bytes).expect("lease").state)
        }

        /// The 10-byte call tail of every submitted extrinsic, in order.
        fn submitted_calls(&self) -> Vec<Vec<u8>> {
            self.submissions
                .lock()
                .unwrap()
                .iter()
                .map(|extrinsic| extrinsic[extrinsic.len() - 10..].to_vec())
                .collect()
        }

        fn created_lease(&self, provider: [u8; 32], resource_hash: [u8; 32]) -> codec::Lease {
            codec::Lease {
                state: codec::LeaseState::Created,
                ..self.active_lease(provider, resource_hash)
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

        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([0xaa; 32])
        }

        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(self.nonce.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
        }

        async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError> {
            self.submissions.lock().unwrap().push(extrinsic.to_vec());
            // Simulate inclusion: the call is the extrinsic's tail --
            // pallet index ++ call index ++ lease_id (8-byte LE u64).
            let call = &extrinsic[extrinsic.len() - 10..];
            if self.activate_on_submit
                && call[..2] == [LEASE_PALLET_INDEX, ACTIVATE_LEASE_CALL_INDEX]
            {
                let mut lease_id = [0u8; 8];
                lease_id.copy_from_slice(&call[2..]);
                let lease_id = u64::from_le_bytes(lease_id);
                let key = codec::leases_storage_key(lease_id);
                let mut storage = self.storage.lock().unwrap();
                if let Some(bytes) = storage.get(&key).cloned() {
                    let mut lease = codec::Lease::decode(&bytes).expect("lease");
                    if lease.state == codec::LeaseState::Created {
                        lease.state = codec::LeaseState::Active;
                        storage.insert(key, lease.encode());
                    }
                }
            }
            if self.confirm_on_submit
                && call[..2]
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
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image:
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            spec_hash: [0x42; 32],
            container_id: Some(format!("container-{workload_id}")),
            vm_handle: None,
            runtime: agent_core::local_state::WorkloadRuntime::Container,
            phase,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(17_000_003_600),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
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

    #[test]
    fn activate_lease_call_is_pallet_12_call_index_3_with_a_fixed_u64_lease_id() {
        // [12, 3, lease_id as 8-byte LE]: pallet-lease is runtime pallet 12,
        // activate_lease call_index 3 (ADR-045 Amendment 2); NO compact
        // encoding -- the pallet declares a plain u64. Mirrors the
        // confirm_deployed pin above and the golden fixture
        // `call_activate_lease.bin`.
        assert_eq!(
            activate_lease_call(7),
            vec![12u8, 3u8, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(activate_lease_call(7)[2..], 7u64.to_le_bytes());
        assert_eq!(
            activate_lease_call(0x0102_0304_0506_0708)[2..],
            [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01],
            "little-endian, fixed width"
        );
        assert_ne!(
            activate_lease_call(7)[..2],
            confirm_deployed_call(7)[..2],
            "activation and confirmation are different calls on different pallets"
        );
    }

    /// Reads a sibling workspace's source (the drift tests' shared helper;
    /// the same cross-directory read verifier.rs and bond.rs use).
    fn sibling_source(relative: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("could not read {} at {}: {error}", relative, path.display())
        })
    }

    #[test]
    fn lease_pallet_index_matches_the_runtime_construct_runtime() {
        let contents = sibling_source("../../../blockchain/runtime/src/lib.rs");
        let mut last_index: Option<u8> = None;
        let mut declared: Option<u8> = None;
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[runtime::pallet_index(") {
                last_index = value.trim_end_matches(")]").trim().parse().ok();
            }
            if trimmed.starts_with("pub type Lease ") || trimmed.starts_with("pub type Lease:") {
                declared = last_index;
                break;
            }
        }
        let declared = declared.expect("`pub type Lease` with a pallet_index in the runtime");
        assert_eq!(
            declared, LEASE_PALLET_INDEX,
            "the runtime declares Lease at pallet_index {declared}, but submit.rs's \
             LEASE_PALLET_INDEX is {LEASE_PALLET_INDEX} -- update it"
        );
    }

    #[test]
    fn activate_lease_call_index_matches_the_pallet_source() {
        // The runtime half (ADR-045 Amendment 2) declares `activate_lease`
        // at call_index 3; this fails until that pallet change is in the
        // checkout, and from then on guards a renumbering.
        let contents = sibling_source("../../../blockchain/pallets/lease/src/lib.rs");
        let mut last_index: Option<u8> = None;
        let mut declared: Option<u8> = None;
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[pallet::call_index(") {
                last_index = value.trim_end_matches(")]").trim().parse().ok();
            }
            if trimmed.starts_with("pub fn activate_lease") {
                declared = last_index;
                break;
            }
        }
        let declared = declared.unwrap_or_else(|| {
            panic!(
                "could not find `pub fn activate_lease` with a #[pallet::call_index(N)] \
                 annotation in pallet-lease's source"
            )
        });
        assert_eq!(
            declared, ACTIVATE_LEASE_CALL_INDEX,
            "pallet-lease declares activate_lease at call_index {declared}, but submit.rs's \
             ACTIVATE_LEASE_CALL_INDEX is {ACTIVATE_LEASE_CALL_INDEX} -- update the constant"
        );
    }

    // --- the signing + submission path (test 3's Agent-side half) ---------

    #[tokio::test]
    async fn the_submitted_extrinsic_is_signed_by_the_agents_own_account_and_verifies() {
        let (identity, account, _dir) = test_identity(0x11);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &chain.active_lease(account, [0x33; 32]));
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
        chain.with_lease(7, &chain.active_lease(account, [0x33; 32]));
        chain.with_lease(8, &chain.active_lease(account, [0x34; 32]));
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
        chain.with_lease(7, &chain.active_lease(account, [0x33; 32]));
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

    /// A confirmation that stays pending is queued again once the submitted
    /// nonce window has ended, so a lost extrinsic does not wait for a restart.
    #[tokio::test(start_paused = true)]
    async fn a_pending_confirmation_is_queued_again_once_the_nonce_window_ends() {
        let (identity, account, _dir) = test_identity(0x34);
        let chain = Arc::new(MockChain {
            confirm_on_submit: false,
            ..MockChain::new()
        });
        chain.with_lease(7, &chain.active_lease(account, [0x34; 32]));
        // The finality wait is measured on std's clock, which paused tokio time
        // does not move, so it is zero here: each attempt ends at once.
        let timing = SubmitTiming {
            max_attempts: 3,
            finality_wait: Duration::ZERO,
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
        assert_eq!(chain.submission_count(), 3, "the first round: max_attempts");

        // Nothing is queued again before the window has ended.
        tokio::time::sleep(super::SUBMITTED_NONCE_TTL / 2).await;
        assert_eq!(
            chain.submission_count(),
            3,
            "no second round inside the nonce window"
        );

        // After the window, the worker's own queue runs the second round.
        tokio::time::sleep(super::SUBMITTED_NONCE_TTL).await;
        for _ in 0..500 {
            if chain.submission_count() >= 6 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            chain.submission_count(),
            6,
            "the second round runs once the nonce window has ended"
        );
    }

    // --- ADR-045 Amendment 2: the provider activates the lease first ------

    #[tokio::test]
    async fn a_created_lease_is_activated_then_confirmed_in_order() {
        let (identity, account, _dir) = test_identity(0x81);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &chain.created_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(7));
        wait_drained(&submitter).await;

        assert_eq!(
            chain.submitted_calls(),
            vec![activate_lease_call(7), confirm_deployed_call(7)],
            "activate_lease first, confirm_deployed_by_provider second, nothing else"
        );
        assert_eq!(
            chain.lease_state(7),
            Some(codec::LeaseState::Active),
            "the lease reads Active in finalized state"
        );
        assert_eq!(chain.confirmation(7), 100, "the marker landed");
        // Sequential nonces: one extrinsic in flight per account at a time.
        assert_eq!(chain.nonce.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_active_lease_skips_the_activation() {
        let (identity, account, _dir) = test_identity(0x82);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &chain.active_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        submitter.enqueue(7);
        wait_drained(&submitter).await;

        assert_eq!(
            chain.submitted_calls(),
            vec![confirm_deployed_call(7)],
            "an already-Active lease is confirmed without a second activation"
        );
    }

    #[tokio::test]
    async fn refused_lease_states_submit_nothing() {
        // Absent, Completed, Expired, Disputed, another provider's lease and
        // a lease already at/past its end: the runtime refuses each, so the
        // Agent submits neither activate_lease nor confirm -- and the
        // bounded attempts are not burned on them (a single read pass).
        let (identity, account, _dir) = test_identity(0x83);
        let chain = Arc::new(MockChain::new());
        let base = chain.created_lease(account, [0x33; 32]);
        for (lease_id, state) in [
            (1u64, codec::LeaseState::Completed),
            (2, codec::LeaseState::Expired),
            (3, codec::LeaseState::Disputed),
        ] {
            chain.with_lease(
                lease_id,
                &codec::Lease {
                    state,
                    ..base.clone()
                },
            );
        }
        chain.with_lease(
            4,
            &codec::Lease {
                provider: [0x99; 32],
                ..base.clone()
            },
        );
        // Created but the finalized head (100) is at the lease's end.
        chain.with_lease(5, &codec::Lease { end: 100, ..base });
        // lease 6: absent.
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        for lease_id in 1..=6u64 {
            assert!(submitter.enqueue(lease_id));
        }
        wait_drained(&submitter).await;

        assert_eq!(
            chain.submission_count(),
            0,
            "no extrinsic for a lease the runtime would refuse"
        );
        assert_eq!(
            chain.nonce.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the signing path was never entered"
        );
        for lease_id in 1..=6u64 {
            assert_eq!(chain.confirmation(lease_id), 0);
        }
        assert_eq!(chain.lease_state(5), Some(codec::LeaseState::Created));
    }

    #[tokio::test]
    async fn an_activation_that_never_finalizes_blocks_the_confirmation_with_bounded_retries() {
        let (identity, account, _dir) = test_identity(0x84);
        let chain = Arc::new(MockChain {
            activate_on_submit: false,
            ..MockChain::new()
        });
        chain.with_lease(7, &chain.created_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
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

        let calls = chain.submitted_calls();
        assert_eq!(
            calls,
            vec![activate_lease_call(7); 3],
            "exactly max_attempts activation submissions, and NEVER a confirmation: the \
             lease never read Active at the finalized head"
        );
        assert_eq!(chain.confirmation(7), 0);
        assert_eq!(
            chain.lease_state(7),
            Some(codec::LeaseState::Created),
            "the relay's acknowledgement is not evidence"
        );
        assert_eq!(submitter.pending(), 0, "the dedupe entry is released");
    }

    #[tokio::test]
    async fn a_late_finalizing_activation_is_not_resubmitted_by_the_retry() {
        // The first attempt's wait expires before the activation finalizes;
        // by the retry the lease reads Active, so the retry only confirms
        // (idempotent: the finalized re-read comes first).
        let (identity, account, _dir) = test_identity(0x85);
        let chain = Arc::new(MockChain {
            activate_on_submit: false,
            ..MockChain::new()
        });
        chain.with_lease(7, &chain.created_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            SubmitTiming {
                finality_wait: Duration::from_millis(60),
                retry_backoff: Duration::from_millis(150),
                ..fast_timing()
            },
        );
        submitter.enqueue(7);
        // The activation finalizes during the retry backoff.
        tokio::time::sleep(Duration::from_millis(100)).await;
        chain.with_lease(7, &chain.active_lease(account, [0x33; 32]));
        wait_drained(&submitter).await;

        assert_eq!(
            chain.submitted_calls(),
            vec![activate_lease_call(7), confirm_deployed_call(7)],
            "one activation, then the confirmation once the lease read Active"
        );
        assert_eq!(chain.confirmation(7), 100);
    }

    #[tokio::test]
    async fn a_lease_that_terminalizes_while_awaiting_activation_stops_without_confirming() {
        let (identity, account, _dir) = test_identity(0x86);
        let chain = Arc::new(MockChain {
            activate_on_submit: false,
            ..MockChain::new()
        });
        chain.with_lease(7, &chain.created_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            SubmitTiming {
                finality_wait: Duration::from_millis(500),
                ..fast_timing()
            },
        );
        submitter.enqueue(7);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut completed = chain.created_lease(account, [0x33; 32]);
        completed.state = codec::LeaseState::Completed;
        chain.with_lease(7, &completed);
        wait_drained(&submitter).await;

        assert_eq!(
            chain.submitted_calls(),
            vec![activate_lease_call(7)],
            "no retry and no confirmation for a lease that became terminal"
        );
        assert_eq!(chain.confirmation(7), 0);
    }

    #[tokio::test]
    async fn activation_read_failures_propagate_as_retryable_errors() {
        let (identity, account, _dir) = test_identity(0x87);
        let chain = Arc::new(MockChain {
            fail_reads: true,
            ..MockChain::new()
        });
        chain.with_lease(7, &chain.created_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        submitter.enqueue(7);
        wait_drained(&submitter).await;
        assert_eq!(
            chain.submission_count(),
            0,
            "an unverifiable lease state is never a pass: nothing is submitted"
        );
    }

    #[tokio::test]
    async fn the_signed_activation_extrinsic_verifies_against_the_agents_key() {
        let (identity, account, _dir) = test_identity(0x88);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &chain.created_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        submitter.enqueue(7);
        wait_drained(&submitter).await;

        let extrinsic = chain.submissions.lock().unwrap()[0].clone();
        let (body_len, consumed) = codec::compact_decode(&extrinsic).expect("length prefix");
        assert_eq!(consumed + body_len as usize, extrinsic.len());
        let body = &extrinsic[consumed..];
        assert_eq!(
            &body[2..34],
            &account[..],
            "from the lease provider's own account"
        );
        let signature: [u8; 64] = body[35..99].try_into().expect("signature");
        let call = &body[body.len() - 10..];
        assert_eq!(call, &activate_lease_call(7));
        let extra = &body[99..body.len() - 10];
        assert_eq!(extra, &codec::extrinsic_extra(0, 0, 100));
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
        VerifyingKey::from_bytes(&account)
            .expect("account")
            .verify(&payload, &Signature::from_bytes(&signature))
            .expect("the activation signature verifies against the Agent's key");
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
    async fn an_off_chain_lease_is_activated_but_never_confirmed() {
        // It still has to run (the Control Plane waits for Active); only the
        // confirmation needs the on-chain scheduling record.
        let (identity, account, _dir) = test_identity(0x57);
        let chain = Arc::new(MockChain::new());
        chain
            .with_lease(13, &chain.created_lease(account, [0x33; 32]))
            .without_schedule_record(13);

        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert!(submitter.enqueue(13));
        wait_drained(&submitter).await;
        assert_eq!(chain.submitted_calls(), vec![activate_lease_call(13)]);
        assert_eq!(chain.lease_state(13), Some(codec::LeaseState::Active));
        assert_eq!(chain.confirmation(13), 0);
    }

    #[tokio::test]
    async fn a_database_that_never_started_is_not_confirmed_by_the_rescan() {
        // ADR-058 Amendment 7: placed, never started, Created on chain: the restart rescan leaves it alone.
        let (identity, account, _dir) = test_identity(0x59);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        local_state
            .reserve_workload(
                &test_record(
                    "pgdb-59",
                    "59",
                    agent_core::local_state::WorkloadPhase::Provisioning,
                ),
                8,
            )
            .expect("reserve database");
        local_state
            .reserve_workload(
                &test_record(
                    "workload-59",
                    "59",
                    agent_core::local_state::WorkloadPhase::Provisioning,
                ),
                8,
            )
            .expect("reserve workload");
        let chain = Arc::new(MockChain::new());
        chain.with_lease(59, &chain.created_lease(account, [0x59; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert_eq!(submitter.rescan(&local_state).await.expect("rescan"), 0);
        wait_drained(&submitter).await;
        assert!(chain.submitted_calls().is_empty());
        assert_eq!(chain.lease_state(59), Some(codec::LeaseState::Created));
    }

    /// An Agent stopped while an image was being pulled leaves a record of a workload that never ran.
    #[tokio::test]
    async fn a_workload_that_never_started_is_not_confirmed_by_the_rescan() {
        use agent_core::local_state::WorkloadPhase;
        let (identity, account, _dir) = test_identity(0x5b);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        let chain = Arc::new(MockChain::new());
        for (lease_id, phase) in [
            (60, WorkloadPhase::Provisioning),
            (61, WorkloadPhase::Starting),
            (62, WorkloadPhase::Stopping),
        ] {
            let record = test_record(&format!("w{lease_id}"), &lease_id.to_string(), phase);
            local_state.reserve_workload(&record, 8).expect("reserve");
            chain.with_lease(lease_id, &chain.created_lease(account, [0x5b; 32]));
        }
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert_eq!(submitter.rescan(&local_state).await.expect("rescan"), 0);
        wait_drained(&submitter).await;
        assert!(chain.submitted_calls().is_empty());
    }

    #[tokio::test]
    async fn a_database_that_started_before_a_restart_is_confirmed_by_the_rescan() {
        // ADR-058 Amendment 7: its first start was recorded on disk before the restart, so the rescan confirms it.
        let (identity, account, _dir) = test_identity(0x5a);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        local_state
            .reserve_workload(
                &test_record(
                    "pgdb-5a",
                    "90",
                    agent_core::local_state::WorkloadPhase::Running,
                ),
                8,
            )
            .expect("reserve database");
        local_state
            .reserve_workload(
                &test_record(
                    "workload-5a",
                    "90",
                    agent_core::local_state::WorkloadPhase::Running,
                ),
                8,
            )
            .expect("reserve workload");
        let chain = Arc::new(MockChain::new());
        chain.with_lease(90, &chain.created_lease(account, [0x5a; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert_eq!(submitter.rescan(&local_state).await.expect("rescan"), 1);
        wait_drained(&submitter).await;
        assert_eq!(chain.lease_state(90), Some(codec::LeaseState::Active));
    }

    #[tokio::test]
    async fn rescan_resumes_a_created_lease_by_activating_then_confirming() {
        // An Agent killed after local RUNNING but before (or during) the
        // provider-signed activation leaves the lease `Created` with no
        // marker: the rescan must resume it (ADR-045 Amendment 2).
        let (identity, account, _dir) = test_identity(0x45);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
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
        chain.with_lease(7, &chain.created_lease(account, [0x33; 32]));
        let submitter = ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            fast_timing(),
        );
        assert_eq!(submitter.rescan(&local_state).await.expect("rescan"), 1);
        wait_drained(&submitter).await;
        assert_eq!(
            chain.submitted_calls(),
            vec![activate_lease_call(7), confirm_deployed_call(7)]
        );
        assert_eq!(chain.lease_state(7), Some(codec::LeaseState::Active));
        assert_eq!(chain.confirmation(7), 100);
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
        let lease_value = codec::Lease {
            provider: account,
            consumer: [0x22; 32],
            resource_hash: [0x33; 32],
            start: 90,
            end: 200,
            state: codec::LeaseState::Active,
        }
        .encode();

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
                    // The lease key serves an Active lease owned by the
                    // Agent (already activated: no activate_lease is
                    // expected); every other key -- the confirmation
                    // marker -- is unconfirmed (no value).
                    if request.contains(&hex::encode(codec::leases_storage_key(7))) {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":4,"result":"0x{}"}}"#,
                            hex::encode(&lease_value)
                        )
                    } else {
                        r#"{"jsonrpc":"2.0","id":4,"result":null}"#.to_string()
                    }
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

    #[tokio::test]
    async fn a_rotated_key_acts_for_the_provider_through_act_as() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(key_path).expect("generate");
        let account = identity.account().await.expect("account");
        let present = identity.generate_next_key(300).expect("next").public_key();
        let identity = identity.adopt_next_key().expect("adopt");
        let chain = MockChain::new();

        sign_and_submit(&chain, &identity, &account, &[19, 1, 7])
            .await
            .expect("submitted");
        let extrinsic = chain.submissions.lock().unwrap()[0].clone();
        // The present key signs (after the compact length, version and
        // MultiAddress tag), and the call is act_as(account, call).
        assert_eq!(&extrinsic[4..36], &present);
        let mut call = vec![27, 0];
        call.extend_from_slice(&account);
        call.extend_from_slice(&[19, 1, 7]);
        assert_eq!(&extrinsic[extrinsic.len() - call.len()..], &call);

        // It never acts for another account than the one it was rotated for.
        assert!(sign_and_submit(&chain, &identity, &present, &[19, 1, 7])
            .await
            .is_err());
        assert_eq!(chain.submissions.lock().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod nonce_selection_tests {
    use super::{select_nonce, SubmittedNonces, SUBMITTED_NONCE_TTL};
    use std::time::{Duration, Instant};

    fn submitted(entries: &[(u64, Instant)]) -> SubmittedNonces {
        entries.iter().copied().collect()
    }

    #[test]
    fn a_gap_left_by_a_lost_submission_is_refilled_and_live_nonces_are_not_reused() {
        // Nonce 7 is submitted at t0 and never lands. 8 follows 100 s later
        // and 9 at 200 s, while the chain still reads 7. When 7 is dead it is
        // the next nonce; 8 and 9 are still live, so the one after is 10.
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let mut live = submitted(&[(7, t0)]);
        assert_eq!(select_nonce(7, &mut live, at(100)), 8);
        live.insert(8, at(100));
        assert_eq!(select_nonce(7, &mut live, at(200)), 9);
        live.insert(9, at(200));
        let after = t0 + SUBMITTED_NONCE_TTL + Duration::from_secs(1);
        assert_eq!(select_nonce(7, &mut live, after), 7, "the gap is filled");
        live.insert(7, after);
        assert_eq!(select_nonce(7, &mut live, after), 10, "8 and 9 are live");
    }

    #[test]
    fn without_a_recent_submission_the_chain_view_is_the_nonce() {
        assert_eq!(select_nonce(7, &mut submitted(&[]), Instant::now()), 7);
    }

    #[test]
    fn a_pending_submission_the_chain_does_not_show_yet_is_not_reused() {
        // Submitted nonce 7, the chain still reads 7: the next free nonce is 8.
        let now = Instant::now();
        assert_eq!(select_nonce(7, &mut submitted(&[(7, now)]), now), 8);
    }

    #[test]
    fn a_chain_already_past_the_submission_wins() {
        // Submitted 7 and the chain now reads 9 (more pool or block activity):
        // never move backwards onto a consumed nonce, and forget the old one.
        let now = Instant::now();
        let mut live = submitted(&[(7, now)]);
        assert_eq!(select_nonce(9, &mut live, now), 9);
        assert!(live.is_empty());
    }

    #[test]
    fn an_expired_submission_no_longer_shadows_the_chain() {
        // Past the mortal era the extrinsic is dead; a stale record must not
        // skip a nonce the chain still expects.
        let then = Instant::now();
        let later = then + SUBMITTED_NONCE_TTL + Duration::from_secs(1);
        assert_eq!(select_nonce(7, &mut submitted(&[(7, then)]), later), 7);
    }
}
