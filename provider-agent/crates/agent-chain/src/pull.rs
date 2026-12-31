//! Phase B's pull watcher (ADR-044 §4, issue #228): the Agent learns what
//! to run from **finalized chain state**, not from the Control Plane. This
//! module is the watch half of `chain_mode = pull`: it discovers the
//! leases naming this Agent's account at the verified finalized head and
//! drives the two autonomous actions Phase B owns today --
//!
//! 1. **dual-mode dedupe** (ADR-044 §4/§6): a lease the Agent already
//!    deployed (a durable `WorkloadRecord` exists for its `lease_id`) is
//!    never re-dispatched -- a pushed `DeployRequest` and a pulled lease for
//!    the same `lease_id` converge on ONE deployment. The executor's own
//!    `reserve_workload` idempotency is the downstream seam; this is the
//!    watcher-side dedupe BEFORE any dispatch decision.
//! 2. **fail-closed abandonment** (ADR-044 §4's "undeliverable specs fail
//!    closed"): an on-chain-scheduled lease with no spec by
//!    `scheduled_at + DeploymentTimeout` is abandoned through the existing
//!    permissionless path ([`crate::abandon`], reusing
//!    `abandon_unstarted_lease` -- see that module for the verified
//!    semantics), releasing its committed capacity. No Control Plane has to
//!    notice.
//!
//! **What the watch discovers, and why storage instead of event walking.**
//! ADR-044 §4 names the watch as "finalized `WorkloadScheduled` events (and,
//! for the off-chain path, `Leases` entries)". The on-chain half is
//! implemented as a discovery over the `ScheduledLeases` STORAGE map rather
//! than a walk of `System::Events`, for the reason the repository's own
//! merged precedent gives: `control-plane/internal/blockchainbridge/escrow.go`
//! (lines 35-46) records that walking an event vector "requires a schema for
//! every event type the runtime emits (phase + topics + per-event fields)"
//! and that storage reads "cannot drift the way a partial event schema
//! would". The `WorkloadScheduled` event and the `ScheduledLeases` record
//! are written in the SAME atomic dispatch (pallet-scheduling's
//! `schedule_workload`: reserve + create_lease + both records + the event
//! commit or revert together), so the record carries exactly the event's
//! decision payload -- lease_id, provider, workload_id_hash, scheduled_at --
//! minus the two audit-only fields (`who`, `total_bps`). Discovery over the
//! record is observably equivalent to watching the event, uses the codec's
//! golden-vector-pinned fixed layouts, and is guarded by the same
//! exact-match runtime-version gate. The codec therefore carries NO event
//! decoder: there is no event encoder anywhere in the repository to
//! cross-check one against (the Go bridge deliberately has none either), and
//! a hand-rolled partial event schema would be exactly the drift class both
//! precedents reject. The verification equivalent: the storage decoders'
//! golden vectors (cross-language, slice 1) + the runtime-version exact-match
//! gate + the atomic-dispatch equivalence above.
//!
//! **The spec source stays untrusted -- and now it arrives.** A discovered
//! lease commits only to `resource_hash` (the spec's v2 commitment). The
//! delivery channel is ADR-045 §4's (issue #229 slice 2): the lease's
//! on-chain `delivery` locators (plus operator-configured mailboxes) are
//! polled by [`crate::delivery::SpecDelivery`], the HPKE envelope is opened
//! under the lease- and chain-bound `info`, and the spec is verified against
//! the finalized commitment before ANY deploy decision -- a mismatched spec
//! is a named refusal, and an undelivered one still fails closed through
//! this module's abandonment path below. The verified push path remains the
//! deploy trigger for the custodial (off-chain-path) leases; for the
//! on-chain-scheduled leases the delivery component's
//! [`crate::delivery::VerifiedSpecHandler`] hook is the trigger, and the
//! dedupe above makes push+pull converge on one deployment either way.
//!
//! **J3's activation question (docs/228-phase-a-design.md §8), stated
//! honestly.** ADR-045 Amendment 2 (issue #337) settles it: the push path's
//! check 1 accepts `Created | Active`, because an on-chain-scheduled lease is
//! created `Created` and is activated by the PROVIDER's own signature
//! (`activate_lease`, submitted by [`crate::submit::ConfirmationSubmitter`]
//! once the workload is RUNNING, before `confirm_deployed_by_provider`) --
//! the Control Plane's root-key activation is gone. The watcher therefore
//! does NOT require `Active` for its own actions: abandonment works on a
//! `Created` lease (the runtime's `abandon_unstarted_lease` checks no lease
//! state), and an awaiting-spec `Created` lease is tracked, not refused.
//! The pull path's DEPLOY trigger settles J3 for the on-chain path in
//! [`crate::delivery`]'s module doc: the chain's own finalized
//! `schedule_workload` decision -- atomic capacity reservation + lease
//! creation, read at the verified finalized head -- IS the authorization a
//! `Created`-state on-chain lease carries. A pull-triggered deploy reaches
//! the same confirmation queue as a push, so it is activated and confirmed
//! by the same worker. The runtime agrees (OQ6's confirmation gate:
//! `Created` is confirmable).
//!
//! **Gates.** Slice 1's readiness gate (spec-version exact match + lag +
//! wall-clock staleness) is applied to the pull path: a cycle runs only on
//! a fresh, verified view, and a stale view skips the cycle (explicit
//! refusal posture, never acting on a guess). Every read targets the
//! verified finalized head, so a forged or unfinalized lease is never
//! discoverable (suite 60's rows 1/2 carry that property end to end).
//!
//! **Bounds (ADR-044 Amendment 12).** Each lease the chain placed is read once,
//! by its number, from the last one read. Only this Agent's leases that are not
//! over are read again. The leases created without the chain's placement are
//! found by walking the `Leases` map, one page per pass. What was read is saved
//! per chain ([`LeaseIndex`]), so a restart goes on from there. Each part of a
//! pass has a time limit, and the next pass goes on where this one stopped.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::local_state::{LeaseIndex, LocalState, LocalStateError, WorkloadPhase};
use async_trait::async_trait;
use tracing::{debug, error, info, warn};

use crate::abandon::AbandonSubmitter;
use crate::codec::{self, LeaseState, SchedulingRecord};
use crate::delivery::{DeliveryOutcome, SpecDelivery};
use crate::verifier::{ChainError, ChainVerifier};

/// The watch cadence: the testnet's block time (3 s, worker.go:197). Polling
/// the finalized head at the block cadence is the bounded-polling equivalent
/// of a `chain_subscribeFinalizedHeads` subscription (the task's "ou
/// équivalent"): same discovery latency on a 3 s chain, no rewrite of the
/// light source's sequential command bridge (which skips notifications by
/// design -- slice 1's contract), and identical semantics on both sources.
const WATCH_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Leases read with one request, and keys of the `Leases` map read per pass.
const SCAN_PAGE_COUNT: u32 = 256;

/// The most leases, on average, in one slice of the `Leases` map.
const SLICE_LEASES: u64 = 4_096;

/// The longest a pass reads leases it has not seen yet. The request being
/// answered when it is over is finished first.
const NEW_LEASES_LIMIT: Duration = Duration::from_secs(10);
/// The longest a pass takes over this Agent's open leases, mailboxes included.
/// The lease being handled when it is over is finished first.
const OPEN_LEASES_LIMIT: Duration = Duration::from_secs(20);
/// Leases of the map walk remembered as needing nothing more. Beyond that they
/// are read again at each turn of the walk.
const MAP_SETTLED_LIMIT: usize = 65_536;

/// ADR-038's `DeploymentTimeout` in blocks, mirroring the runtime constant
/// (blockchain/runtime/src/lib.rs:331, `DeploymentTimeout: u32 = 4096`). The
/// RUNTIME's own check is the authority -- an early submission is refused
/// `DeploymentTimeoutNotElapsed` and the watcher retries on a later cycle --
/// so this mirror only decides WHEN the Agent starts trying. A runtime bump
/// changes it with the exact-match version gate (the Agent refuses the new
/// runtime until its config moves), never silently.
pub const DEPLOYMENT_TIMEOUT_BLOCKS: u32 = 4096;

/// Abandonments of one lease that follow each other without a wait. The
/// submitter bounds the submissions of each (3).
const ABANDON_TRIES_AT_ONCE: u32 = 3;
/// The wait after them (ten minutes), doubled after each further try: one that
/// is refused for good must not spend the account's fees, and one refused for
/// want of fees lands once the account is funded.
const ABANDON_FIRST_WAIT_BLOCKS: u64 = 200;
/// The longest wait between two abandonments of a lease (six hours).
const ABANDON_MAX_WAIT_BLOCKS: u64 = 7_200;

/// The slice of the `Leases` map that the walk is in: a key prefix with about
/// [`SLICE_LEASES`] leases or fewer. To answer one page, the light client fetches
/// every key under the prefix it is given, so the prefix must not be the whole map
/// of a chain with many leases. The keys start with a hash, so the slices are even.
fn map_slice(cursor: Option<&[u8]>, placed: u64) -> Vec<u8> {
    let map = codec::leases_map_prefix();
    let mut slice = map.to_vec();
    let mut leases = placed;
    while leases > SLICE_LEASES {
        let next = cursor.and_then(|cursor| cursor.get(slice.len()));
        slice.push(next.copied().unwrap_or(0));
        leases /= 256;
    }
    slice
}

/// The slice after this one, `None` after the last.
fn slice_after(mut slice: Vec<u8>) -> Option<Vec<u8>> {
    while slice.len() > codec::leases_map_prefix().len() {
        match slice.pop()? {
            u8::MAX => {}
            byte => {
                slice.push(byte + 1);
                return Some(slice);
            }
        }
    }
    None
}

/// What the chain holds for a lease number it gave out.
enum Placement {
    Record(Result<SchedulingRecord, codec::CodecError>),
    /// The lease without its record: released, or read at an older head than the
    /// lease itself ([`PullWatcher::was_released`] tells the two apart).
    Unplaced(Result<codec::Lease, codec::CodecError>),
    /// Neither is there yet at the head that was read.
    NotThere,
}

/// One scan cycle's observable actions (tests + the run loop's logging).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ScanOutcome {
    /// `ScheduledLeases` records naming this Agent seen this cycle.
    pub scheduled_seen: usize,
    /// `Leases` entries naming this Agent seen this cycle.
    pub leases_seen: usize,
    /// Leases already deployed locally (push+pull convergence) this cycle.
    pub deduped: usize,
    /// Leases newly tracked as awaiting spec this cycle.
    pub newly_awaiting_spec: usize,
    /// Abandonments enqueued this cycle.
    pub abandon_enqueued: usize,
    /// Specs delivered AND verified this cycle (ADR-045 §3/§4: the envelope
    /// opened under the bound `info` and the v2 commitment matched; the
    /// deploy hook ran).
    pub specs_delivered: usize,
    /// Deliveries refused by name this cycle (hash mismatch, terminal
    /// lease, hook refusal): the lease stays tracked until the timeout
    /// abandons it.
    pub delivery_refused: usize,
    /// Something is left for the next pass, at the same finalized head too: a
    /// time limit was reached, or a read failed.
    pub behind: bool,
}

impl ScanOutcome {
    fn is_quiet(&self) -> bool {
        *self == ScanOutcome::default()
    }
}

/// The watcher's per-process-lifetime memory: the "log once" sets and the
/// abandon-enqueue counters. Deliberately small and bounded by the leases
/// naming THIS Agent (the provider filter runs before any set insert); J5's
/// discipline -- nothing here is durable state, a restart re-derives it all
/// from the chain.
#[derive(Debug, Default)]
struct WatcherState {
    /// PQ13: the scheduled lease the last pass handled; the next pass starts after it, so the same
    /// leases are not always first in line for a deploy task.
    last_scheduled_served: Option<u64>,
    /// The first open lease the last pass had no time for: the next one starts there.
    resume_at: Option<u64>,
    /// What was read of this chain's leases, as saved. `None`: not loaded yet.
    index: Option<LeaseIndex>,
    /// Leases of the map walk that need nothing more: over, or another provider's.
    map_settled: HashSet<u64>,
    /// The lease whose delivery the pass is asking for now.
    delivering: Option<u64>,
    /// Leases whose delivery ended in a panic: not asked for again. The deployment timeout still abandons them.
    not_delivered: HashSet<u64>,
    /// Lease id to the next restart of its kept container.
    restarts: HashMap<u64, RestartBackoff>,
    /// The finalized block number of the last completed scan.
    last_scanned: u64,
    /// The last readiness outcome (None = not yet observed); drives the
    /// transition-throttled logging.
    ready: Option<bool>,
    /// On-chain leases logged once as awaiting spec.
    announced_awaiting: HashSet<u64>,
    /// Off-chain leases logged once as awaiting spec.
    announced_offchain: HashSet<u64>,
    /// Leases logged once as converged (already deployed locally).
    converged: HashSet<u64>,
    /// Leases logged once as confirmed-without-local-record (check 4's
    /// lost-state class -- no pull action).
    confirmed_no_record: HashSet<u64>,
    /// On-chain leases logged once as non-abandonable (terminal/disputed,
    /// or a record without a lease entry).
    non_abandonable: HashSet<u64>,
    /// Off-chain leases logged once as past-end/terminal (no future).
    offchain_expired: HashSet<u64>,
    /// On-chain leases logged once as delivery-refused (named refusal:
    /// hash mismatch, terminal lease, hook refusal).
    delivery_refused: HashSet<u64>,
    /// The last refusal reason logged per lease. A new reason is logged when it changes, so a
    /// lease that moves from one refusal to another is not hidden behind the first.
    last_refusal: HashMap<u64, String>,
    /// On-chain leases logged once as delivery-attempt-failed (a chain read
    /// or decode error inside the delivery component: transient-looking,
    /// retried every cycle, logged once per lease per process lifetime).
    delivery_failed: HashSet<u64>,
    /// On-chain leases logged once as awaiting a spec with no envelope found
    /// at any candidate. Without this line a missing delivery was silent: a
    /// 404 at every locator, or no candidate at all, looked like nothing.
    delivery_pending: HashSet<u64>,
    /// Abandonments queued per lease, and the block from which the next may be.
    abandon_tries: HashMap<u64, (u32, u64)>,
    /// The finalized height went back below the last one scanned, and the log says so.
    height_went_back: bool,
}

/// The first wait after a restart attempt, doubled after each further one.
const RESTART_FIRST_WAIT_BLOCKS: u64 = 5;
/// The longest wait between two restart attempts.
const RESTART_MAX_WAIT_BLOCKS: u64 = 1200;
/// A workload seen running this long after a restart is well again (ten
/// minutes): its next failure starts from the first wait.
const RESTART_STEADY_BLOCKS: u64 = 200;

#[derive(Debug)]
struct RestartBackoff {
    last_attempt: u64,
    next_block: u64,
    wait_blocks: u64,
}

/// The local-record lookup's three outcomes (a read failure must never
/// silently become "no record" -- that would re-dispatch a deployed lease).
#[derive(Debug, PartialEq, Eq)]
enum LocalRecordState {
    Present,
    Absent,
    ReadFailed,
}

/// What the watcher does to a deployed workload. It stops one once its
/// finalized lease has ended (ADR-043 K5: a tenant's signed stop reaches the
/// Agent with no Control Plane running), stops one whose lease is disputed and
/// keeps its data, and starts again the kept container of
/// a failed one while its lease runs (ADR-079 §4). agent-cli supplies the
/// production implementation, the executor.
#[async_trait]
pub trait LeaseActions: Send + Sync {
    async fn stop_workload(&self, workload_id: &str) -> Result<(), String>;

    /// Stops a workload whose lease expired: its term ended (ADR-039 Amendment 7).
    /// Default: a stop like any other.
    async fn stop_at_term(&self, workload_id: &str) -> Result<(), String> {
        self.stop_workload(workload_id).await
    }

    /// Stops a workload whose lease is disputed. Its container and its volumes
    /// stay until the lease's end or the tenant's stop (ADR-044 Amendment 6).
    async fn stop_disputed(&self, workload_id: &str) -> Result<(), String>;

    /// Starts again the kept container of a failed workload of `consumer`.
    /// Returns whether it started one.
    async fn restart_kept(&self, _workload_id: &str, _consumer: [u8; 32]) -> Result<bool, String> {
        Ok(false)
    }

    /// Records the Agent's own attestation that a Completed lease's container
    /// was stopped (layout 2, LEASE_COMPLETED: Completed at the finalized head
    /// and its terminal block at or before it). The Agent does not say who
    /// asked; a reader joins that with the tenant's finalized call. Default:
    /// nothing recorded.
    fn record_lease_completed(&self, _workload_id: &str, _lease_id: u64) {}
}

/// A workload that no longer runs and may have left data: not a database, whose
/// volume has its own retention (ADR-075).
fn keeps_data(record: &agent_core::local_state::WorkloadRecord) -> bool {
    matches!(record.phase, WorkloadPhase::Failed | WorkloadPhase::Lost)
        && !agent_core::local_state::is_database_record_id(&record.workload_id)
}

/// The pull watcher (ADR-044 §4). Constructed by agent-cli in
/// `chain_mode = pull` from the same configured [`ChainVerifier`] the verify
/// path uses, the Agent's 32-byte chain account, its durable
/// [`LocalState`], and the [`AbandonSubmitter`] the fail-closed path drives.
/// [`PullWatcher::spawn`] runs the watch loop for the process's lifetime.
///
/// `spawn_with_delivery` adds ADR-045 §4's delivery component (issue #229
/// slice 2): awaiting-spec on-chain-scheduled leases are polled for their
/// envelope, and a verified spec drives the [`SpecDelivery`]'s deploy hook
/// instead of waiting for the push path. Without it (the plain `spawn`),
/// the watcher behaves exactly as Phase B merged: track + fail-closed
/// abandon, the push path the only deploy trigger.
pub struct PullWatcher {
    verifier: Arc<dyn ChainVerifier>,
    account: [u8; 32],
    local_state: Arc<LocalState>,
    abandon: Arc<AbandonSubmitter>,
    delivery: Option<Arc<SpecDelivery>>,
    /// The terminal-lease sweep and the restarts (None = neither).
    actions: Option<Arc<dyn LeaseActions>>,
    state: Mutex<WatcherState>,
}

impl PullWatcher {
    /// Spawns the watch loop. Must be called from within a Tokio runtime
    /// context. Returns the task handle (the caller keeps it only for
    /// diagnostics; the loop runs for the process's lifetime).
    pub fn spawn(
        verifier: Arc<dyn ChainVerifier>,
        account: [u8; 32],
        local_state: Arc<LocalState>,
        abandon: Arc<AbandonSubmitter>,
    ) -> tokio::task::JoinHandle<()> {
        Self::spawn_with_delivery(verifier, account, local_state, abandon, None)
    }

    /// [`spawn`](Self::spawn) with ADR-045 §4's delivery component (issue
    /// #229 slice 2): awaiting-spec on-chain leases are polled for their
    /// spec envelope; a verified spec deploys through the component's hook.
    pub fn spawn_with_delivery(
        verifier: Arc<dyn ChainVerifier>,
        account: [u8; 32],
        local_state: Arc<LocalState>,
        abandon: Arc<AbandonSubmitter>,
        delivery: Option<Arc<SpecDelivery>>,
    ) -> tokio::task::JoinHandle<()> {
        Self::spawn_with_terminal_stop(verifier, account, local_state, abandon, delivery, None)
    }

    /// [`spawn_with_delivery`](Self::spawn_with_delivery) plus ADR-043 K5's
    /// terminal-lease sweep: every cycle, a deployed workload whose finalized
    /// lease reads Completed, Expired or Disputed, or is still Created at or
    /// past its `end`, is stopped through `stop`.
    pub fn spawn_with_terminal_stop(
        verifier: Arc<dyn ChainVerifier>,
        account: [u8; 32],
        local_state: Arc<LocalState>,
        abandon: Arc<AbandonSubmitter>,
        delivery: Option<Arc<SpecDelivery>>,
        actions: Option<Arc<dyn LeaseActions>>,
    ) -> tokio::task::JoinHandle<()> {
        let watcher = Self {
            verifier,
            account,
            local_state,
            abandon,
            delivery,
            actions,
            state: Mutex::new(WatcherState::default()),
        };
        tokio::spawn(Arc::new(watcher).run())
    }

    /// True when `TerminalLeaseBlocks[lease_id]` is set at the finalized head
    /// and names a block at or before it (ADR-039 Amendment 3, point 3).
    async fn terminal_at_or_before_head(&self, lease_id: u64) -> Result<bool, ChainError> {
        let key = crate::codec::map_storage_key(
            "Scheduling",
            "TerminalLeaseBlocks",
            &crate::codec::encode_u64_key(lease_id),
        );
        let Some(value) = self.verifier.read_storage_finalized(&key).await? else {
            return Ok(false);
        };
        let bytes: [u8; 4] = value.as_slice().try_into().map_err(|_| {
            ChainError::MalformedResponse("TerminalLeaseBlocks is not a u32".into())
        })?;
        let terminal = u64::from(u32::from_le_bytes(bytes));
        let head = self.verifier.finalized_head().await?;
        Ok(terminal <= head.number)
    }

    /// ADR-043 K5: stops every workload this Agent runs (phase Running) whose
    /// finalized lease has ended, and marks its record Stopped. One whose lease
    /// is disputed is stopped and keeps its data. Per-workload
    /// failures are logged and retried on the next cycle, never silent.
    /// Returns how many containers were stopped this pass.
    ///
    /// What a failed or lost workload left goes as well once its tenant ended
    /// the lease. Only a lease the tenant signed itself says so: a lease in
    /// another account's name may have been ended for another reason, so its
    /// data stays until a stop or the recorded term.
    async fn stop_finished_leases(&self) -> Result<usize, String> {
        let Some(stop) = self.actions.as_ref() else {
            return Ok(0);
        };
        // As for a scan: a lease is only read at a fresh head of a runtime this
        // Agent was built for.
        if self.verifier.readiness().await.is_err() {
            return Ok(0);
        }
        let records = self
            .local_state
            .chain_workloads()
            .map_err(|error| error.to_string())?;
        let mut stopped = 0;
        for record in records {
            // The lease of its number may be another chain's: only the end of its
            // own term, which the executor watches, stops a workload like that.
            let kept = keeps_data(&record);
            if (record.phase != WorkloadPhase::Running && !kept)
                || !self.local_state.is_named(&record)
            {
                continue;
            }
            let Ok(lease_id) = record.lease_id.parse::<u64>() else {
                continue;
            };
            let lease = match self.verifier.read_lease(lease_id).await {
                Ok(Some(lease)) => lease,
                Ok(None) => continue,
                Err(error) => {
                    warn!(lease_id, %error, "pull watcher: lease read failed; terminal sweep retries next cycle");
                    continue;
                }
            };
            if kept {
                if lease.state != LeaseState::Completed || record.tenant != Some(lease.consumer) {
                    continue;
                }
                // The Agent itself closed the lease of a retired one, and the
                // closer removes it.
                match self.local_state.is_retired(&record.workload_id) {
                    Ok(false) => {}
                    Ok(true) => continue,
                    Err(error) => {
                        warn!(lease_id, %error, "pull watcher: the retired mark could not be read; retrying next cycle");
                        continue;
                    }
                }
                // The executor's record says what is left: it is asked again
                // until nothing is.
                match stop.stop_workload(&record.workload_id).await {
                    Ok(()) => info!(
                        lease_id,
                        workload_id = %record.workload_id,
                        "pull watcher: the tenant ended the lease of a failed workload; its kept data is removed"
                    ),
                    Err(error) => warn!(
                        lease_id,
                        workload_id = %record.workload_id,
                        %error,
                        "pull watcher: the kept data of a failed workload could not be removed; retrying next cycle"
                    ),
                }
                continue;
            }
            let ended = match lease.state {
                LeaseState::Completed | LeaseState::Expired => true,
                // A dispute never goes back to Active, but the term is not over.
                LeaseState::Disputed => {
                    match stop.stop_disputed(&record.workload_id).await {
                        Ok(()) => {
                            stopped += 1;
                            info!(
                                lease_id,
                                workload_id = %record.workload_id,
                                "pull watcher: lease disputed on chain; container stopped, its data is kept"
                            );
                        }
                        Err(error) => warn!(
                            lease_id,
                            workload_id = %record.workload_id,
                            %error,
                            "pull watcher: lease disputed on chain but the stop failed; retrying next cycle"
                        ),
                    }
                    continue;
                }
                LeaseState::Active => false,
                // A lease that never started and whose term is over can no
                // longer be activated. An abandoned lease is one: the runtime
                // leaves it Created and moves `end` to the abandonment block.
                LeaseState::Created => match self.verifier.finalized_head().await {
                    Ok(head) => head.number >= u64::from(lease.end),
                    Err(error) => {
                        warn!(lease_id, %error, "pull watcher: finalized head read failed; terminal sweep retries next cycle");
                        continue;
                    }
                },
            };
            if !ended {
                continue;
            }
            let stop_result = if lease.state == LeaseState::Expired {
                // Without the note, no end of term is signed: the stop goes on.
                if let Err(error) = self
                    .local_state
                    .note_term_over(&record.workload_id, lease_id)
                {
                    warn!(
                        lease_id,
                        workload_id = %record.workload_id,
                        %error,
                        "pull watcher: the end of the term could not be noted; the workload is stopped and no signed end of term is written"
                    );
                }
                stop.stop_at_term(&record.workload_id).await
            } else {
                stop.stop_workload(&record.workload_id).await
            };
            match stop_result {
                Ok(()) => {
                    // Recorded after the stop. The executor stores Stopped before
                    // this point and the watcher does not revisit Stopped records,
                    // so a crash or a failed terminal read after the stop loses this
                    // entry. That only leaves an entry out, never a false one (a limit).
                    if lease.state == LeaseState::Completed {
                        match self.terminal_at_or_before_head(lease_id).await {
                            Ok(true) => stop.record_lease_completed(&record.workload_id, lease_id),
                            Ok(false) => {}
                            Err(error) => warn!(
                                lease_id,
                                %error,
                                "pull watcher: terminal block read failed; LEASE_COMPLETED not recorded"
                            ),
                        }
                    }
                    // The other leases that ended must not wait for this write.
                    if let Err(error) = self.local_state.note_stopped(&record.workload_id) {
                        warn!(
                            lease_id,
                            workload_id = %record.workload_id,
                            %error,
                            "pull watcher: container stopped but its record could not be written; retrying next cycle"
                        );
                        continue;
                    }
                    stopped += 1;
                    info!(
                        lease_id,
                        workload_id = %record.workload_id,
                        state = ?lease.state,
                        "pull watcher: lease ended on chain; container stopped (ADR-043 K5)"
                    );
                }
                Err(error) => warn!(
                    lease_id,
                    workload_id = %record.workload_id,
                    %error,
                    "pull watcher: lease ended on chain but the stop failed; retrying next cycle"
                ),
            }
        }
        Ok(stopped)
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, WatcherState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The watch loop: poll at the block cadence, scan on every new
    /// finalized head, log every cycle's actions. A failed cycle is logged
    /// and retried -- never fatal, never silent.
    ///
    /// The scan and the sweep that stops finished workloads have a loop each, so
    /// a long scan delays no stop. Each pass runs in a task of its own: a panic
    /// ends neither loop. The lease whose delivery panicked is not delivered
    /// again by this process.
    async fn run(self: Arc<Self>) {
        info!(
            "pull watcher started (chain_mode = pull): watching finalized ScheduledLeases + \
             Leases for leases naming this Agent's account (ADR-044 §4)"
        );
        tokio::join!(self.scan_loop(), self.stop_loop());
    }

    async fn scan_loop(self: &Arc<Self>) {
        loop {
            tokio::time::sleep(WATCH_POLL_INTERVAL).await;
            let watcher = Arc::clone(self);
            let scan = tokio::spawn(async move { watcher.scan_once().await }).await;
            match scan.unwrap_or_else(|error| {
                let mut state = self.lock_state();
                let lease_id = state.delivering.take();
                state.not_delivered.extend(lease_id);
                error!(?lease_id, %error, "pull watcher: a scan ended in a panic; its lease is not delivered again");
                Ok(ScanOutcome::default())
            }) {
                Ok(outcome) if !outcome.is_quiet() => {
                    info!(
                        scheduled_seen = outcome.scheduled_seen,
                        leases_seen = outcome.leases_seen,
                        deduped = outcome.deduped,
                        newly_awaiting_spec = outcome.newly_awaiting_spec,
                        abandon_enqueued = outcome.abandon_enqueued,
                        specs_delivered = outcome.specs_delivered,
                        delivery_refused = outcome.delivery_refused,
                        behind = outcome.behind,
                        "pull watcher: scan cycle complete"
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    warn!(
                        %error,
                        "pull watcher: scan cycle failed; retrying on the next finalized head"
                    );
                }
            }
        }
    }

    async fn stop_loop(self: &Arc<Self>) {
        loop {
            tokio::time::sleep(WATCH_POLL_INTERVAL).await;
            let watcher = Arc::clone(self);
            match tokio::spawn(async move { watcher.stop_finished_leases().await }).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    warn!(%error, "pull watcher: terminal-lease sweep failed; retrying next cycle");
                }
                Err(error) => {
                    error!(%error, "pull watcher: a terminal-lease sweep ended in a panic; retrying next cycle");
                }
            }
        }
    }

    /// One scan cycle (the testable core of the loop): readiness gate →
    /// finalized head → bounded enumeration of both lease maps → per-lease
    /// dedupe / awaiting-spec / fail-closed-abandon decisions. Every read
    /// targets the verified finalized head; a stale or unverified view skips
    /// the cycle (the slice-1 gates applied to the pull path).
    pub async fn scan_once(&self) -> Result<ScanOutcome, ChainError> {
        let mut outcome = ScanOutcome::default();

        // -- Slice 1's readiness gate, applied to the pull path (ADR-044 §5:
        // the condition that matters for new work is a fresh, finalized view
        // of the chain). Not ready = skip the cycle: never act on a guess.
        let ready = self.verifier.readiness().await.is_ok();
        {
            let mut state = self.lock_state();
            match state.ready {
                Some(false) if ready => {
                    state.ready = Some(true);
                    info!("pull watcher: the chain view is fresh again; scanning resumes");
                }
                Some(true) if !ready => {
                    state.ready = Some(false);
                    warn!(
                        "pull watcher: the chain view is stale or unverified (readiness gate); \
                         scan cycles skip -- never acting on a stale view (ADR-044 §5)"
                    );
                }
                None => state.ready = Some(ready),
                _ => {}
            }
        }
        if !ready {
            return Ok(outcome);
        }

        // -- The finalized head: scan only when it advanced (finalized-only;
        // a reorg can never make the watcher act on a lease that
        // disappears).
        let head = self.verifier.finalized_head().await?;
        // Every cycle names the finalized head it read, so a frozen or late
        // view shows in the log next to the refusals it causes.
        debug!(
            finalized_number = head.number,
            finalized_hash = %format!("0x{}", hex::encode(head.hash)),
            "pull watcher: scan at the finalized head"
        );
        {
            let mut state = self.lock_state();
            if head.number <= state.last_scanned {
                if head.number < state.last_scanned && !state.height_went_back {
                    state.height_went_back = true;
                    warn!(
                        finalized = head.number,
                        last_scanned = state.last_scanned,
                        "pull watcher: the finalized height went back; no lease is read until it \
                         passes the last one read (if the chain started over, restart the Agent)"
                    );
                }
                return Ok(outcome);
            }
            state.height_went_back = false;
        }
        self.sweep_kept_layers(head.number).await;

        let genesis = self.verifier.signing_genesis_hash().await?;
        let mut index = self.lease_index(&genesis);

        // -- The on-chain scheduling path: `ScheduledLeases` records (the
        // WorkloadScheduled event's storage equivalent), new ones first.
        match self.read_new_leases(&mut index).await {
            Ok(caught_up) => outcome.behind |= !caught_up,
            Err(error) => {
                warn!(%error, next = index.next_unread, "pull watcher: new leases could not be read; retrying next cycle");
                outcome.behind = true;
            }
        }
        // Saved before anything is done with them.
        self.keep_lease_index(&genesis, &index);
        self.serve_open_leases(&mut index, head.number, &mut outcome)
            .await;

        // -- The off-chain path: the other `Leases` entries (ADR-044 §4's clause).
        if let Err(error) = self
            .walk_lease_map(&mut index, head.number, &mut outcome)
            .await
        {
            warn!(%error, "pull watcher: the lease map could not be read; retrying next cycle");
            outcome.behind = true;
        }
        self.keep_lease_index(&genesis, &index);
        if !outcome.behind {
            self.lock_state().last_scanned = head.number;
        }
        Ok(outcome)
    }

    /// What was read of this chain's leases. Nothing, or something unreadable,
    /// means reading them all again, which is only slower.
    fn lease_index(&self, genesis: &[u8; 32]) -> LeaseIndex {
        if let Some(index) = &self.lock_state().index {
            return index.clone();
        }
        let index = self
            .local_state
            .lease_index(genesis)
            .unwrap_or_else(|error| {
                warn!(%error, "pull watcher: the saved lease index could not be read; reading every lease again");
                None
            })
            .unwrap_or(LeaseIndex {
                next_unread: codec::LEASE_ID_SPACE_BASE,
                ..LeaseIndex::default()
            });
        self.lock_state().index = Some(index.clone());
        index
    }

    /// Saves what changed. If the write fails, this process still remembers it
    /// and only a restart reads those leases again.
    fn keep_lease_index(&self, genesis: &[u8; 32], index: &LeaseIndex) {
        if self.lock_state().index.as_ref() == Some(index) {
            return;
        }
        if let Err(error) = self.local_state.store_lease_index(genesis, index) {
            warn!(%error, "pull watcher: the lease index could not be saved");
        }
        self.lock_state().index = Some(index.clone());
    }

    /// Reads the leases the chain placed since the last pass, by number, and
    /// adds this Agent's to the open ones. A lease's provider never changes, so
    /// another's is never read again. Returns whether all of them were read.
    async fn read_new_leases(&self, index: &mut LeaseIndex) -> Result<bool, ChainError> {
        let next = self.verifier.read_next_lease_id().await?;
        if next < index.next_unread && index.next_unread > codec::LEASE_ID_SPACE_BASE {
            warn!(
                next,
                last_read = index.next_unread,
                "pull watcher: the chain has fewer leases than were read before (it started over, \
                 or this node is behind); reading them all again"
            );
            index.next_unread = codec::LEASE_ID_SPACE_BASE;
            index.open.clear();
            self.lock_state().map_settled.clear();
        }
        let started = tokio::time::Instant::now();
        while index.next_unread < next {
            if started.elapsed() >= NEW_LEASES_LIMIT {
                return Ok(false);
            }
            let batch: Vec<u64> = (index.next_unread..next)
                .take(SCAN_PAGE_COUNT as usize)
                .collect();
            let records = self.read_placements(&batch).await?;
            for (lease_id, placement) in batch.into_iter().zip(records) {
                match placement {
                    // This read saw an older head than the one before.
                    Placement::NotThere => return Ok(false),
                    Placement::Record(Ok(record)) if record.provider != self.account => {}
                    Placement::Unplaced(Ok(lease)) if lease.provider != self.account => {}
                    // The open leases tell whether one of ours was released. One that can't
                    // be decoded doesn't hide the next ones: it is tried again there too.
                    Placement::Record(_) | Placement::Unplaced(_) => {
                        index.open.insert(lease_id);
                    }
                }
                index.next_unread = lease_id + 1;
            }
        }
        Ok(true)
    }

    /// Whether a lease with no `ScheduledLeases` record had one: it was abandoned
    /// or cancelled. The runtime then ends the lease: it is completed, or its `end`
    /// moves to that block. One that still runs was read at an older head than its
    /// record.
    fn was_released(&self, lease: &codec::Lease, head_number: u64) -> bool {
        lease.provider != self.account
            || matches!(lease.state, LeaseState::Completed | LeaseState::Expired)
            || head_number >= u64::from(lease.end)
    }

    /// The placements of these leases, in their order. For those without a record,
    /// the record and the lease are read again together, at one head.
    async fn read_placements(&self, lease_ids: &[u64]) -> Result<Vec<Placement>, ChainError> {
        let keys: Vec<Vec<u8>> = lease_ids
            .iter()
            .map(|id| codec::scheduled_leases_storage_key(*id))
            .collect();
        let records = self.verifier.read_storage_many_finalized(&keys).await?;
        let absent: Vec<Vec<u8>> = lease_ids
            .iter()
            .zip(&records)
            .filter(|(_, record)| record.is_none())
            .flat_map(|(id, _)| {
                [
                    codec::scheduled_leases_storage_key(*id),
                    codec::leases_storage_key(*id),
                ]
            })
            .collect();
        let mut again = if absent.is_empty() {
            Vec::new()
        } else {
            self.verifier.read_storage_many_finalized(&absent).await?
        }
        .into_iter();
        Ok(records
            .into_iter()
            .map(|record| {
                let (record, lease) = match record {
                    Some(record) => (Some(record), None),
                    None => (again.next().flatten(), again.next().flatten()),
                };
                match (record, lease) {
                    (Some(bytes), _) => Placement::Record(SchedulingRecord::decode(&bytes)),
                    (None, Some(bytes)) => Placement::Unplaced(codec::Lease::decode(&bytes)),
                    (None, None) => Placement::NotThere,
                }
            })
            .collect())
    }

    /// Handles this Agent's open leases until the time limit, and drops those
    /// that are over. An error on one of them passes over that one only.
    async fn serve_open_leases(
        &self,
        index: &mut LeaseIndex,
        head_number: u64,
        outcome: &mut ScanOutcome,
    ) {
        // PQ13: the pass starts after the last lease it served, so a lease that waits for a task
        // slot is not passed over by the same leases every time.
        let mut ordered: Vec<u64> = index.open.iter().copied().collect();
        let start = {
            let mut state = self.lock_state();
            match (state.resume_at.take(), state.last_scheduled_served) {
                (Some(resume), _) => ordered.partition_point(|id| *id < resume),
                (None, Some(last)) => ordered.partition_point(|id| *id <= last),
                (None, None) => 0,
            }
        };
        ordered.rotate_left(start);
        let started = tokio::time::Instant::now();
        for (position, lease_id) in ordered.into_iter().enumerate() {
            if position > 0 && started.elapsed() >= OPEN_LEASES_LIMIT {
                self.lock_state().resume_at = Some(lease_id);
                outcome.behind = true;
                return;
            }
            match self.serve_open_lease(lease_id, head_number, outcome).await {
                Ok(true) => {
                    index.open.remove(&lease_id);
                }
                Ok(false) => {}
                Err(error) => {
                    warn!(lease_id, %error, "pull watcher: a lease could not be read; retrying next cycle");
                    outcome.behind = true;
                }
            }
        }
    }

    /// Returns whether the lease is over for the watcher: no later pass has
    /// anything to do for it.
    async fn serve_open_lease(
        &self,
        lease_id: u64,
        head_number: u64,
        outcome: &mut ScanOutcome,
    ) -> Result<bool, ChainError> {
        let record = match self.read_placements(&[lease_id]).await?.pop() {
            Some(Placement::Record(record)) => record.map_err(ChainError::Decode)?,
            Some(Placement::Unplaced(lease)) => {
                return Ok(self.was_released(&lease.map_err(ChainError::Decode)?, head_number));
            }
            Some(Placement::NotThere) | None => return Ok(false),
        };
        if record.provider != self.account {
            return Ok(true);
        }
        outcome.scheduled_seen += 1;
        let lease = self.verifier.read_lease(lease_id).await?;
        self.process_scheduled(lease_id, &record, lease.as_ref(), head_number, outcome)
            .await?;
        let deploying = self
            .delivery
            .as_ref()
            .is_some_and(|delivery| delivery.is_deploying(lease_id));
        let Some(lease) = lease.filter(|_| !deploying) else {
            return Ok(false);
        };
        match lease.state {
            LeaseState::Completed | LeaseState::Expired => Ok(true),
            // Past its end, only an abandonment is left, and a confirmed lease has none.
            _ if head_number >= u64::from(lease.end) => {
                Ok(self.verifier.read_confirmation(lease_id).await? != 0)
            }
            _ => Ok(false),
        }
    }

    /// One page of the `Leases` map, for the leases created without the chain's
    /// placement: their numbers follow no order. The walk starts over at the
    /// map's end. It goes through the map slice by slice ([`map_slice`]).
    async fn walk_lease_map(
        &self,
        index: &mut LeaseIndex,
        head_number: u64,
        outcome: &mut ScanOutcome,
    ) -> Result<(), ChainError> {
        let placed = index.next_unread.saturating_sub(codec::LEASE_ID_SPACE_BASE);
        let slice = map_slice(index.map_cursor.as_deref(), placed);
        let start = index
            .map_cursor
            .as_deref()
            .filter(|cursor| cursor.len() > slice.len());
        let mut page = self
            .verifier
            .read_storage_keys_paged(&slice, SCAN_PAGE_COUNT, start)
            .await?;
        let slice_is_done = page.len() < SCAN_PAGE_COUNT as usize;
        // Sources differ on whether the start key is included.
        if let Some(start) = start {
            page.retain(|key| key.as_slice() > start);
        }
        let mut lease_ids = Vec::with_capacity(page.len());
        for key in &page {
            match codec::lease_id_from_map_key(key) {
                // From this number on, the chain placed it: it is read by its number.
                Ok(lease_id) if lease_id >= codec::LEASE_ID_SPACE_BASE => {}
                Ok(lease_id) => {
                    if !self.lock_state().map_settled.contains(&lease_id) {
                        lease_ids.push(lease_id);
                    }
                }
                // A malformed key is refused alone, never fatal to the cycle.
                Err(error) => warn!(
                    key = %hex::encode(key),
                    %error,
                    "pull watcher: skipping a malformed Leases key"
                ),
            }
        }
        if !lease_ids.is_empty() {
            let keys: Vec<Vec<u8>> = lease_ids
                .iter()
                .map(|id| codec::leases_storage_key(*id))
                .collect();
            let values = self.verifier.read_storage_many_finalized(&keys).await?;
            for (lease_id, value) in lease_ids.into_iter().zip(values) {
                match value.as_deref().map(codec::Lease::decode) {
                    Some(Ok(lease)) => self.walk_one(lease_id, &lease, head_number, outcome),
                    // Read again at the walk's next turn.
                    Some(Err(error)) => {
                        warn!(lease_id, %error, "pull watcher: a lease could not be decoded");
                    }
                    None => {}
                }
            }
        }
        index.map_cursor = if slice_is_done {
            slice_after(slice)
        } else {
            page.pop()
        };
        Ok(())
    }

    fn walk_one(
        &self,
        lease_id: u64,
        lease: &codec::Lease,
        head_number: u64,
        outcome: &mut ScanOutcome,
    ) {
        let ours = lease.provider == self.account;
        if ours {
            outcome.leases_seen += 1;
            self.process_offchain(lease_id, lease, head_number, outcome);
        }
        let over = matches!(lease.state, LeaseState::Completed | LeaseState::Expired);
        let mut state = self.lock_state();
        if (!ours || over) && state.map_settled.len() < MAP_SETTLED_LIMIT {
            state.map_settled.insert(lease_id);
        }
    }

    /// One discovered on-chain-scheduled lease (a `ScheduledLeases` record
    /// naming this Agent): dedupe → confirmed-without-record → state guard →
    /// fail-closed abandon or awaiting-spec.
    async fn process_scheduled(
        &self,
        lease_id: u64,
        record: &SchedulingRecord,
        lease: Option<&codec::Lease>,
        head_number: u64,
        outcome: &mut ScanOutcome,
    ) -> Result<(), ChainError> {
        // PQ14: a lease whose deploy runs in a task is not judged here. Its deployment timeout and its
        // kept layers belong to that deploy until the task ends.
        if self
            .delivery
            .as_ref()
            .is_some_and(|delivery| delivery.is_deploying(lease_id))
        {
            return Ok(());
        }
        // -- Dual-mode dedupe (ADR-044 §4/§6): a lease this Agent already
        // deployed (any durable record for it) is never re-dispatched. This
        // is the watcher-side half of "pushed DeployRequest + pulled lease
        // for the same lease_id → ONE deployment"; the executor's
        // reserve_workload idempotency is the downstream seam.
        //
        // The record may be of another chain that numbered its leases alike.
        let mut local = self.local_record_state(lease_id);
        if local == LocalRecordState::Present {
            if let Some(lease) = lease {
                self.compare_with_lease(lease_id, lease);
                local = self.local_record_state(lease_id);
            }
        }
        match local {
            LocalRecordState::Present => {
                outcome.deduped += 1;
                if self.mark_once(&WatcherSetsRef::Converged, lease_id) {
                    info!(
                        lease_id,
                        "pull watcher: lease already deployed locally -- push and pull converged \
                         on ONE deployment (dual-mode idempotence, ADR-044 §4/§6)"
                    );
                }
                self.restart_kept_container(lease_id, head_number).await?;
                return Ok(());
            }
            LocalRecordState::ReadFailed => {
                // Fail closed: a state the Agent cannot read must never
                // become "deploy it" or "abandon it".
                if self.mark_once(&WatcherSetsRef::ConfirmedNoRecord, lease_id) {
                    warn!(
                        lease_id,
                        "pull watcher: local-state read failed for this lease; treating it as \
                         already handled (fail closed -- no dispatch, no abandonment)"
                    );
                }
                return Ok(());
            }
            LocalRecordState::Absent => {}
        }

        // -- Confirmed on chain without a local record: check 4's lost-state
        // class (design §3.3). No pull action -- the runtime would refuse an
        // abandonment of a confirmed lease, and a confirmed lease is a
        // deployed one whose lifecycle the push path owns.
        if self.verifier.read_confirmation(lease_id).await? != 0 {
            if self.mark_once(&WatcherSetsRef::ConfirmedNoRecord, lease_id) {
                warn!(
                    lease_id,
                    "pull watcher: lease confirmed on chain but no local record exists (lost \
                     state or a foreign confirmation -- check 4's class); no pull action"
                );
            }
            return Ok(());
        }

        // -- The state guard: only a LIVE lease (Created or Active) is
        // abandon-eligible. Terminal (Completed/Expired) leases' capacity is
        // the terminal hook's to release (saturating, first-write-wins);
        // Disputed leases stay reserved until resolution. The watcher's
        // write set does not extend to them -- and skipping them keeps the
        // terminal hook's release and abandon's release from ever
        // double-dipping on the same lease.
        let lease_state = match lease {
            Some(lease) => lease.state,
            None => {
                // A ScheduledLeases record without a Leases entry: state
                // schedule_workload's atomicity should prevent. Loud, no
                // action (an abandonment would release capacity for a lease
                // the chain does not have).
                if self.mark_once(&WatcherSetsRef::NonAbandonable, lease_id) {
                    warn!(
                        lease_id,
                        "pull watcher: ScheduledLeases record without a Leases entry -- \
                         inconsistent on-chain state; no action"
                    );
                }
                return Ok(());
            }
        };
        if !matches!(lease_state, LeaseState::Created | LeaseState::Active) {
            if self.mark_once(&WatcherSetsRef::NonAbandonable, lease_id) {
                // IL7b: a lease that ended any other way than the Agent's own abandonment gives
                // back what the delivery kept aside for it (the handler checks for a record).
                self.release_kept_layers(lease_id);
                info!(
                    lease_id,
                    state = ?lease_state,
                    "pull watcher: lease is not live (terminal or disputed); no abandonment -- \
                     capacity release is the terminal hook's / dispute resolution's business"
                );
            }
            return Ok(());
        }

        // -- Awaiting spec vs fail-closed abandon (ADR-044 §4).
        let abandon_at = u64::from(record.scheduled_at) + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS);
        if head_number >= abandon_at {
            // The timeout check stays FIRST on purpose: a lease past its
            // DeploymentTimeout is abandoned, never deployed -- delivering
            // after the timeout fired would run a workload whose capacity
            // the chain already released (and the runtime would refuse the
            // confirmation of an abandoned lease: its ScheduledLeases
            // record is gone).
            self.maybe_enqueue_abandon(lease_id, head_number, outcome);
            return Ok(());
        }

        // -- ADR-045 §4's delivery (issue #229 slice 2): before settling
        // into "awaiting spec", poll the lease's on-chain delivery
        // locators (+ the operator-configured mailboxes) for the tenant's
        // envelope. Open + commitment-verified specs deploy through the
        // component's hook; a named refusal keeps the lease tracked (the
        // timeout remains the fail-closed path's owner); "nothing yet"
        // falls through to the awaiting-spec tracking below.
        //
        // Nothing new starts while a change of chain waits for the operator:
        // `chain_records` says so in the log.
        // The same for an order the account can't pay to the end (Amendment 11).
        let refused_here = self.lock_state().not_delivered.contains(&lease_id);
        let takes_work = !refused_here
            && match self.local_state.check_new_order(&lease_id.to_string()) {
                Ok(()) => true,
                Err(error @ LocalStateError::NotEnoughForFees(_)) => {
                    if self.mark_once(&WatcherSetsRef::DeliveryRefused, lease_id) {
                        warn!(lease_id, %error, "pull watcher: order not taken");
                    }
                    false
                }
                Err(_) => false,
            };
        if let Some(delivery) = self.delivery.as_ref().filter(|_| takes_work) {
            self.lock_state().delivering = Some(lease_id);
            let delivered = delivery.try_deliver(lease_id).await;
            self.lock_state().delivering = None;
            match delivered {
                Ok(DeliveryOutcome::Handed) => {
                    // PQ4: the deploy runs in its own task; the lease is settled when that task ends.
                    // PQ19: only a hand-off moves the scan's start. A lease that waits for a slot
                    // or a wait must not keep the scan where it is, or the free slot goes to the
                    // same lease on every pass.
                    outcome.specs_delivered += 1;
                    self.lock_state().last_scheduled_served = Some(lease_id);
                    return Ok(());
                }
                Ok(DeliveryOutcome::InFlight) | Ok(DeliveryOutcome::Backoff) => {
                    // A deploy of this lease is in its task, or every task slot is taken, or its
                    // last deploy failed and the wait is not over (PQ15).
                    return Ok(());
                }
                Ok(DeliveryOutcome::Refused(reason)) => {
                    outcome.delivery_refused += 1;
                    // Logged again only when the reason changes: the warning below
                    // prints once per lease, so a later, different reason would
                    // otherwise stay hidden.
                    let changed = self
                        .lock_state()
                        .last_refusal
                        .insert(lease_id, reason.to_string())
                        .as_deref()
                        != Some(reason.as_ref());
                    if changed {
                        info!(lease_id, %reason, "pull watcher: spec delivery refusal changed");
                    }
                    if self.mark_once(&WatcherSetsRef::DeliveryRefused, lease_id) {
                        warn!(
                            lease_id,
                            %reason,
                            "pull watcher: spec delivery refused -- the lease stays tracked; \
                             the DeploymentTimeout abandons it if no valid spec ever arrives"
                        );
                    }
                }
                Ok(DeliveryOutcome::Nothing) => {
                    if self.mark_once(&WatcherSetsRef::DeliveryPending, lease_id) {
                        info!(
                            lease_id,
                            "pull watcher: no envelope found yet at any candidate locator \
                             (on-chain locators plus configured mailboxes); still polling, \
                             and the DeploymentTimeout abandons the lease if none arrives"
                        );
                    }
                }
                Err(error) => {
                    // A chain read/decode failure inside the delivery
                    // component: retried every cycle (the next cycle's
                    // read is a fresh finalized view), logged once per
                    // lease per process lifetime -- never silent, never
                    // fatal to the cycle (the abandonment path below is
                    // unaffected).
                    if self.mark_once(&WatcherSetsRef::DeliveryFailed, lease_id) {
                        warn!(
                            lease_id,
                            %error,
                            "pull watcher: spec delivery attempt failed; retrying on the \
                             next cycle"
                        );
                    }
                }
            }
        }

        // "Newly" means newly: the counter increments only on the cycle
        // that FIRST observes the lease (mark_once's insert), so a re-scan
        // of the same awaiting lease does not inflate it.
        if self.mark_once(&WatcherSetsRef::AwaitingSpec, lease_id) {
            info!(
                lease_id,
                scheduled_at = record.scheduled_at,
                abandon_at,
                delivery = self.delivery.is_some(),
                "pull watcher: discovered finalized on-chain-scheduled lease naming this Agent \
                 -- awaiting spec (ADR-045 §4: polled from the lease's delivery locators and \
                 the operator-configured mailboxes when a delivery component is configured; \
                 the verified push path remains the deploy trigger for off-chain-path leases)"
            );
            outcome.newly_awaiting_spec += 1;
        }
        Ok(())
    }

    /// ADR-079 §4: starts again the kept container of a failed workload whose
    /// lease is confirmed and running. The mailbox drops the spec at
    /// confirmation (ADR-045 §4), so the finalized lease is checked against
    /// what the verified deploy recorded: the same commitment and the same
    /// tenant. No second confirmation is sent. Attempts are spaced further
    /// apart each time.
    async fn restart_kept_container(
        &self,
        lease_id: u64,
        head_number: u64,
    ) -> Result<(), ChainError> {
        let Some(actions) = self.actions.as_ref() else {
            return Ok(());
        };
        let records = match self.local_state.workloads_for_lease(&lease_id.to_string()) {
            Ok(records) => records,
            Err(error) => {
                warn!(lease_id, %error, "pull watcher: local-state read failed; no restart");
                return Ok(());
            }
        };
        let restartable: Vec<_> = records
            .iter()
            .filter(|record| {
                record.phase == WorkloadPhase::Failed
                    && record.container_id.is_some()
                    && record.verified_deploy.is_some()
                    // DP40: a database restarts only through the write gate and its epoch, never here.
                    && !agent_core::local_state::is_database_record_id(&record.workload_id)
            })
            .collect();
        if restartable.is_empty() {
            if records
                .iter()
                .any(|record| record.phase == WorkloadPhase::Running)
            {
                let mut state = self.lock_state();
                if state.restarts.get(&lease_id).is_some_and(|backoff| {
                    head_number.saturating_sub(backoff.last_attempt) >= RESTART_STEADY_BLOCKS
                }) {
                    state.restarts.remove(&lease_id);
                }
            }
            return Ok(());
        }
        if self
            .lock_state()
            .restarts
            .get(&lease_id)
            .is_some_and(|backoff| head_number < backoff.next_block)
        {
            return Ok(());
        }
        if self.verifier.read_confirmation(lease_id).await? == 0 {
            return Ok(());
        }
        let Some(lease) = self.verifier.read_lease(lease_id).await? else {
            return Ok(());
        };
        if !matches!(lease.state, LeaseState::Created | LeaseState::Active)
            || head_number >= u64::from(lease.end)
            || lease.provider != self.account
        {
            return Ok(());
        }
        let Some(record) = restartable.into_iter().find(|record| {
            record.verified_deploy.map(|deploy| deploy.commitment) == Some(lease.resource_hash)
                && record.tenant == Some(lease.consumer)
        }) else {
            return Ok(());
        };
        {
            let mut state = self.lock_state();
            let backoff = state.restarts.entry(lease_id).or_insert(RestartBackoff {
                last_attempt: head_number,
                next_block: 0,
                wait_blocks: RESTART_FIRST_WAIT_BLOCKS,
            });
            backoff.last_attempt = head_number;
            backoff.next_block = head_number.saturating_add(backoff.wait_blocks);
            backoff.wait_blocks = backoff
                .wait_blocks
                .saturating_mul(2)
                .min(RESTART_MAX_WAIT_BLOCKS);
        }
        match actions
            .restart_kept(&record.workload_id, lease.consumer)
            .await
        {
            Ok(true) => info!(
                lease_id,
                workload_id = %record.workload_id,
                "pull watcher: started the kept container of a failed workload again"
            ),
            Ok(false) => {}
            Err(error) => warn!(
                lease_id,
                workload_id = %record.workload_id,
                %error,
                "pull watcher: the kept container could not be started; retrying later"
            ),
        }
        Ok(())
    }

    /// One discovered off-chain lease (a `Leases` entry naming this Agent
    /// with no `ScheduledLeases` record): dedupe → awaiting-spec (or no
    /// future). Off-chain leases hold NO on-chain capacity (the reservation
    /// happens only inside `schedule_workload`), so `abandon_unstarted_lease`
    /// has no target for them (`UnknownLease`) -- their lifecycle belongs to
    /// the Control Plane's own ledger. The watcher tracks them; it does not
    /// and cannot release what was never committed on chain.
    fn process_offchain(
        &self,
        lease_id: u64,
        lease: &codec::Lease,
        head_number: u64,
        outcome: &mut ScanOutcome,
    ) {
        self.compare_with_lease(lease_id, lease);
        match self.local_record_state(lease_id) {
            LocalRecordState::Present => {
                outcome.deduped += 1;
                if self.mark_once(&WatcherSetsRef::Converged, lease_id) {
                    info!(
                        lease_id,
                        "pull watcher: lease already deployed locally -- push and pull converged \
                         on ONE deployment (dual-mode idempotence, ADR-044 §4/§6)"
                    );
                }
                return;
            }
            LocalRecordState::ReadFailed => {
                if self.mark_once(&WatcherSetsRef::ConfirmedNoRecord, lease_id) {
                    warn!(
                        lease_id,
                        "pull watcher: local-state read failed for this lease; treating it as \
                         already handled (fail closed -- no dispatch, no abandonment)"
                    );
                }
                return;
            }
            LocalRecordState::Absent => {}
        }

        // A lease that is terminal or past its term has no future to await a
        // spec for (debug-logged once: historical leases must not spam).
        if !matches!(lease.state, LeaseState::Created | LeaseState::Active)
            || head_number >= u64::from(lease.end)
        {
            if self.mark_once(&WatcherSetsRef::OffchainExpired, lease_id) {
                tracing::debug!(
                    lease_id,
                    state = ?lease.state,
                    end = lease.end,
                    "pull watcher: off-chain lease is terminal or past its term; no action"
                );
            }
            return;
        }

        if self.mark_once(&WatcherSetsRef::AwaitingOffchain, lease_id) {
            info!(
                lease_id,
                end = lease.end,
                "pull watcher: discovered finalized lease naming this Agent (off-chain path) -- \
                 awaiting spec; off-chain leases hold no on-chain capacity, so there is no \
                 abandon target (abandon_unstarted_lease would return UnknownLease); the \
                 Control Plane's own ledger owns that side (ADR-044 §4's off-chain clause)"
            );
            outcome.newly_awaiting_spec += 1;
        }
    }

    /// IL7b: a lease whose layers the delivery kept, and that ended without a ScheduledLeases
    /// record this watcher saw (cancelled by its tenant, or abandoned by someone else), gives them
    /// back. Only a lease that is gone or completed or expired counts: a disputed one stays reserved.
    async fn sweep_kept_layers(&self, head_number: u64) {
        let Some(delivery) = self.delivery.clone() else {
            return;
        };
        for lease_id in delivery.kept_leases().await {
            let ended = match self.verifier.read_lease(lease_id).await {
                Ok(None) => true,
                // A lease ended before it started stays Created, and its `end` moves to that block.
                Ok(Some(lease)) if lease.state == LeaseState::Created => {
                    head_number >= u64::from(lease.end)
                }
                Ok(Some(lease)) => {
                    matches!(lease.state, LeaseState::Completed | LeaseState::Expired)
                }
                Err(_) => false,
            };
            if ended {
                self.release_kept_layers(lease_id);
            }
        }
    }

    /// IL7/IL7b: a lease that will not be deployed gives back what the delivery kept for it.
    fn release_kept_layers(&self, lease_id: u64) {
        if let Some(delivery) = self.delivery.clone() {
            tokio::spawn(async move { delivery.abandoned(lease_id).await });
        }
    }

    /// Queues the abandonment of a lease past its deployment timeout, again and
    /// again until the chain shows it, with a growing wait after the first tries.
    fn maybe_enqueue_abandon(&self, lease_id: u64, head_number: u64, outcome: &mut ScanOutcome) {
        let mut state = self.lock_state();
        let (tries, not_before) = state.abandon_tries.entry(lease_id).or_default();
        // The submitter's single-flight dedupe: false = already in flight
        // (the worker owns it; the next cycle re-checks).
        if head_number < *not_before || !self.abandon.enqueue(lease_id) {
            return;
        }
        *tries += 1;
        let wait = match tries.checked_sub(ABANDON_TRIES_AT_ONCE) {
            None => 0,
            Some(waits) => ABANDON_FIRST_WAIT_BLOCKS
                .saturating_mul(1 << waits.min(16))
                .min(ABANDON_MAX_WAIT_BLOCKS),
        };
        *not_before = head_number + wait;
        outcome.abandon_enqueued += 1;
        // IL7: past the timeout nothing deploys this lease, so what the delivery kept for it
        // is given back now (the handler checks that no workload record holds it).
        if let Some(delivery) = self.delivery.clone() {
            tokio::spawn(async move { delivery.abandoned(lease_id).await });
        }
        info!(
            lease_id,
            attempt = *tries,
            next_try_in_blocks = wait,
            "pull watcher: no spec by DeploymentTimeout -- failing closed: abandoning the \
             lease to release its capacity (reusing the permissionless \
             abandon_unstarted_lease path, ADR-044 §2/§4)"
        );
    }

    fn compare_with_lease(&self, lease_id: u64, lease: &codec::Lease) {
        if let Err(error) = crate::chain_records::compare_with_lease(
            &self.local_state,
            &self.account,
            lease_id,
            lease,
        ) {
            warn!(lease_id, %error, "pull watcher: a local record could not be compared with its lease");
        }
    }

    /// The durable-record lookup's three outcomes. A sled read failure is
    /// NEVER silently "no record" (that would re-dispatch or re-abandon a
    /// lease the Agent already handled): it surfaces as [`LocalRecordState::ReadFailed`],
    /// which every caller treats as "already handled" -- fail closed.
    fn local_record_state(&self, lease_id: u64) -> LocalRecordState {
        match self.local_state.workloads_for_lease(&lease_id.to_string()) {
            Ok(records) if records.is_empty() => LocalRecordState::Absent,
            // PQ15: a record that failed before any container existed is not a deployment; the lease
            // is tried again (after the delivery's wait), not left tracked forever.
            Ok(records)
                if records.iter().all(|record| {
                    record.phase == WorkloadPhase::Failed
                        && record.container_id.is_none()
                        && record.vm_handle.is_none()
                }) =>
            {
                LocalRecordState::Absent
            }
            Ok(_) => LocalRecordState::Present,
            Err(error) => {
                warn!(
                    lease_id,
                    %error,
                    "pull watcher: local-state workload scan failed"
                );
                LocalRecordState::ReadFailed
            }
        }
    }

    /// The "log once" bookkeeping: true when this is the lease's first
    /// observation in its class this process lifetime.
    fn mark_once(&self, set: &WatcherSetsRef, lease_id: u64) -> bool {
        let mut state = self.lock_state();
        match set {
            WatcherSetsRef::AwaitingSpec => state.announced_awaiting.insert(lease_id),
            WatcherSetsRef::AwaitingOffchain => state.announced_offchain.insert(lease_id),
            WatcherSetsRef::Converged => state.converged.insert(lease_id),
            WatcherSetsRef::ConfirmedNoRecord => state.confirmed_no_record.insert(lease_id),
            WatcherSetsRef::NonAbandonable => state.non_abandonable.insert(lease_id),
            WatcherSetsRef::OffchainExpired => state.offchain_expired.insert(lease_id),
            WatcherSetsRef::DeliveryRefused => state.delivery_refused.insert(lease_id),
            WatcherSetsRef::DeliveryFailed => state.delivery_failed.insert(lease_id),
            WatcherSetsRef::DeliveryPending => state.delivery_pending.insert(lease_id),
        }
    }
}

/// Which "log once" set [`PullWatcher::mark_once`] addresses.
enum WatcherSetsRef {
    AwaitingSpec,
    AwaitingOffchain,
    Converged,
    ConfirmedNoRecord,
    NonAbandonable,
    OffchainExpired,
    DeliveryRefused,
    DeliveryFailed,
    DeliveryPending,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Lease, SchedulingRecord};
    use crate::testutil::TestChain;
    use agent_core::identity::{Ed25519IdentityManager, IdentityManager};

    /// The first numbers the chain gives to the leases it places.
    const PLACED: u64 = codec::LEASE_ID_SPACE_BASE;
    const LEASE_7: u64 = PLACED + 7;
    const LEASE_8: u64 = PLACED + 8;
    const LEASE_42: u64 = PLACED + 42;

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

    struct Fixture {
        chain: Arc<TestChain>,
        watcher: PullWatcher,
        abandon: Arc<AbandonSubmitter>,
        account: [u8; 32],
        local_state: Arc<LocalState>,
        _dir: tempfile::TempDir,
        _identity_dir: tempfile::TempDir,
    }

    fn fixture(seed_byte: u8) -> Fixture {
        let (identity, account, identity_dir) = test_identity(seed_byte);
        let chain = Arc::new(TestChain::new());
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state = Arc::new(LocalState::open(dir.path()).expect("open state"));
        let abandon = Arc::new(AbandonSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            crate::submit::SubmitTiming {
                finality_wait: Duration::from_millis(120),
                poll_interval: Duration::from_millis(10),
                max_attempts: 2,
                retry_backoff: Duration::from_millis(5),
            },
        ));
        let watcher = PullWatcher {
            verifier: Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            account,
            local_state: Arc::clone(&local_state),
            abandon: Arc::clone(&abandon),
            delivery: None,
            actions: None,
            state: Mutex::new(WatcherState::default()),
        };
        Fixture {
            chain,
            watcher,
            abandon,
            account,
            local_state,
            _dir: dir,
            _identity_dir: identity_dir,
        }
    }

    fn active_lease(provider: [u8; 32]) -> Lease {
        Lease {
            provider,
            consumer: [0x22; 32],
            resource_hash: [0x33; 32],
            start: 90,
            end: 5000,
            state: LeaseState::Active,
        }
    }

    fn scheduled_record(provider: [u8; 32], scheduled_at: u32) -> SchedulingRecord {
        SchedulingRecord {
            workload_id_hash: [0x44; 32],
            provider,
            cpu: 1000,
            ram: 512,
            storage: 10,
            scheduled_at,
        }
    }

    fn reserve_local(local_state: &LocalState, workload_id: &str, lease_id: u64) {
        local_state
            .reserve_workload(
                &agent_core::local_state::WorkloadRecord {
                    tenant: None,
                    tenant_network: false,
                    volume_uuid: None,
                    tenant_key: None,
                    gpu_devices: Vec::new(),
                    workload_id: workload_id.to_string(),
                    lease_id: lease_id.to_string(),
                    image: "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                    spec_hash: [0x42; 32],
                    container_id: Some(format!("container-{workload_id}")),
                    vm_handle: None,
                    runtime: agent_core::local_state::WorkloadRuntime::Container,
                    phase: agent_core::local_state::WorkloadPhase::Running,
                    egress_mbps: 0,
                    rate_limited: false,
                    lease_end: Some(17_000_003_600),
                    first_lease_end: None,
                    volume_mounts: Vec::new(),
                    security_group_rules: None,
                    security_groups_applied: false,
                    verified_deploy: None,
                    chain: None,
                },
                8,
            )
            .expect("reserve");
    }

    // --- discovery ---------------------------------------------------------

    #[tokio::test]
    async fn a_finalized_lease_naming_the_agent_is_discovered_and_awaited() {
        let fx = fixture(0x11);
        // An off-chain-path lease (Leases entry only -- the CP's current
        // path) naming this Agent, at the finalized head.
        fx.chain.with_lease(42, &active_lease(fx.account));
        // A lease of ANOTHER provider: never discovered by this watcher.
        fx.chain.with_lease(43, &active_lease([0x99; 32]));

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.leases_seen, 1, "only this Agent's lease is seen");
        assert_eq!(outcome.newly_awaiting_spec, 1);
        assert_eq!(outcome.deduped, 0);
        // A second scan at the same head: nothing new (the head did not
        // advance -- finalized-only, no re-scan of the same block).
        fx.chain
            .finalized_number
            .store(101, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.newly_awaiting_spec, 0, "no re-announcement");
    }

    /// F2 (PR #280 review): a `ScheduledLeases` record of ANOTHER provider is
    /// never seen or acted on by this Agent's watcher -- the on-chain-path
    /// provider filter (pull.rs's `record.provider != self.account`) holds on
    /// its own, not merely by analogy with the off-chain filter the discovery
    /// test above covers. The other provider's record is past the abandonment
    /// timeout AND unconfirmed, so a filter leak would abandon it -- the
    /// assertion pins that it is neither seen, tracked, nor abandoned.
    #[tokio::test]
    async fn another_provider_scheduled_lease_is_never_seen_nor_abandoned() {
        let fx = fixture(0x12);
        let other = [0x99; 32];
        // An on-chain-scheduled lease of ANOTHER provider, far past the
        // DeploymentTimeout and unconfirmed: exactly the shape this Agent
        // would abandon if its own lease -- so a provider-filter leak would
        // submit an abandonment for it.
        fx.chain
            .with_scheduled(LEASE_42, &scheduled_record(other, 90));
        fx.chain.with_lease(LEASE_42, &active_lease(other));
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
            std::sync::atomic::Ordering::SeqCst,
        );

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            outcome.scheduled_seen, 0,
            "another provider's record is never seen"
        );
        assert_eq!(outcome.leases_seen, 0, "nor its Leases entry");
        assert_eq!(outcome.newly_awaiting_spec, 0);
        assert_eq!(outcome.deduped, 0);
        assert_eq!(
            outcome.abandon_enqueued, 0,
            "never abandoned for another provider"
        );
        assert_eq!(fx.chain.submission_count(), 0, "no extrinsic submitted");
    }

    #[tokio::test]
    async fn a_forged_or_unfinalized_lease_is_never_discoverable() {
        // The mock's storage IS the finalized view: a lease that exists only
        // pre-finalization is simply not in it -- the watcher cannot see it.
        // (Suite 60's rows 1/2 carry the push-side half of this property.)
        let fx = fixture(0x22);
        // No leases at all.
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.leases_seen, 0);
        assert_eq!(outcome.scheduled_seen, 0);
        assert_eq!(outcome.newly_awaiting_spec, 0);
    }

    #[tokio::test]
    async fn the_readiness_gate_skips_the_cycle_on_a_stale_view() {
        // Slice 1's gates applied to the pull path (ADR-044 §5): a stale or
        // unverified view skips the cycle -- the watcher never acts on a
        // guess, even when leases name it.
        let fx = fixture(0x33);
        fx.chain
            .not_ready
            .store(true, std::sync::atomic::Ordering::SeqCst);
        fx.chain.with_lease(42, &active_lease(fx.account));
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert!(outcome.is_quiet(), "a stale view must skip the cycle");
        // The view recovers: the next cycle scans.
        fx.chain
            .not_ready
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.leases_seen, 1);
    }

    // --- dual-mode idempotence (the push+pull-once AC's watcher half) ------

    #[tokio::test]
    async fn a_lease_already_deployed_locally_is_deduped_never_redispatched() {
        let fx = fixture(0x44);
        fx.chain.with_lease(42, &active_lease(fx.account));
        // The durable record the push path's deploy left behind.
        reserve_local(&fx.local_state, "workload-42", 42);

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            outcome.deduped, 1,
            "the pull side converged on the push's deploy"
        );
        assert_eq!(outcome.newly_awaiting_spec, 0);
        assert_eq!(
            outcome.abandon_enqueued, 0,
            "a deployed lease is never abandoned"
        );
        // An on-chain-scheduled variant: same dedupe (no abandonment even
        // past the timeout -- the lease is deployed).
        let fx = fixture(0x45);
        reserve_local(&fx.local_state, "workload-42", LEASE_42);
        fx.chain
            .with_scheduled(LEASE_42, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(LEASE_42, &active_lease(fx.account));
        // Far past the DeploymentTimeout: the fail-closed path would fire
        // on an undeployed lease -- the dedupe must still win.
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS) + 1,
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.deduped, 1);
        assert_eq!(outcome.abandon_enqueued, 0);
    }

    // --- fail-closed abandonment (ADR-044 §4) ------------------------------

    #[tokio::test]
    async fn an_undeliverable_onchain_lease_is_abandoned_past_the_timeout() {
        let fx = fixture(0x55);
        // An on-chain-scheduled lease (ScheduledLeases record + live lease),
        // scheduled at block 90, unconfirmed, no spec, no local record.
        fx.chain
            .with_scheduled(LEASE_7, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(LEASE_7, &active_lease(fx.account));

        // Before the DeploymentTimeout elapses: awaiting spec, NO abandonment.
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.scheduled_seen, 1);
        assert_eq!(outcome.newly_awaiting_spec, 1);
        assert_eq!(outcome.abandon_enqueued, 0, "too early to abandon");

        // Past the timeout (scheduled_at 90 + 4096): fail closed.
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.abandon_enqueued, 1, "the lease is abandoned");
        // The submitter drives it: the extrinsic carries the abandon call.
        for _ in 0..200 {
            if fx.chain.submission_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            fx.chain.submitted_calls()[0],
            crate::abandon::abandon_unstarted_lease_call(LEASE_7)
        );
    }

    #[tokio::test]
    async fn an_abandonment_that_does_not_land_is_tried_again_after_a_growing_wait() {
        let fx = fixture(0x66);
        fx.chain
            .with_scheduled(LEASE_7, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(LEASE_7, &active_lease(fx.account));

        // The effect never lands on this chain. A pass runs only at a new head.
        let first = 91 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS);
        for (after, tried) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (3, 0),
            (201, 0),
            (202, 1),
            (601, 0),
            (602, 1),
        ] {
            fx.chain
                .finalized_number
                .store(first + after, std::sync::atomic::Ordering::SeqCst);
            // The queue is empty again, so only the wait can hold the next one back.
            for _ in 0..300 {
                if fx.abandon.pending() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let outcome = fx.watcher.scan_once().await.expect("scan");
            assert_eq!(outcome.abandon_enqueued, tried, "{after} blocks later");
        }
    }

    /// A view that isn't fresh, or a runtime this Agent wasn't built for, stops nothing.
    #[tokio::test]
    async fn no_workload_is_stopped_on_a_view_that_is_not_ready() {
        let fx = fixture(0x3b);
        reserve_local(&fx.local_state, "w-42", 42);
        let mut ended = active_lease(fx.account);
        ended.state = LeaseState::Completed;
        fx.chain.with_lease(42, &ended);
        let stop = Arc::new(RecordingStop::default());
        let watcher = PullWatcher {
            actions: Some(Arc::clone(&stop) as Arc<dyn LeaseActions>),
            ..fx.watcher
        };
        for (not_ready, stopped) in [(true, 0), (false, 1)] {
            fx.chain
                .not_ready
                .store(not_ready, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                watcher.stop_finished_leases().await.expect("sweep"),
                stopped
            );
        }
    }

    /// The log says once that the height went back, and the next higher head is read.
    #[tokio::test]
    async fn a_height_that_goes_back_is_noticed_until_it_rises_again() {
        let fx = fixture(0x3c);
        for (height, noticed) in [(100, false), (90, true), (100, true), (101, false)] {
            fx.chain
                .finalized_number
                .store(height, std::sync::atomic::Ordering::SeqCst);
            fx.watcher.scan_once().await.expect("scan");
            assert_eq!(
                fx.watcher.lock_state().height_went_back,
                noticed,
                "{height}"
            );
        }
    }

    #[derive(Default)]
    struct RecordingStop {
        stopped: Mutex<Vec<String>>,
        at_term: Mutex<Vec<String>>,
        disputed: Mutex<Vec<String>>,
        restarted: Mutex<Vec<(String, [u8; 32])>>,
        ended: Mutex<Vec<(String, u64)>>,
    }

    #[async_trait]
    impl LeaseActions for RecordingStop {
        async fn stop_workload(&self, workload_id: &str) -> Result<(), String> {
            self.stopped.lock().unwrap().push(workload_id.to_string());
            Ok(())
        }

        async fn stop_at_term(&self, workload_id: &str) -> Result<(), String> {
            self.at_term.lock().unwrap().push(workload_id.to_string());
            self.stop_workload(workload_id).await
        }

        async fn stop_disputed(&self, workload_id: &str) -> Result<(), String> {
            self.disputed.lock().unwrap().push(workload_id.to_string());
            Ok(())
        }

        fn record_lease_completed(&self, workload_id: &str, lease_id: u64) {
            self.ended
                .lock()
                .unwrap()
                .push((workload_id.to_string(), lease_id));
        }

        async fn restart_kept(
            &self,
            workload_id: &str,
            consumer: [u8; 32],
        ) -> Result<bool, String> {
            self.restarted
                .lock()
                .unwrap()
                .push((workload_id.to_string(), consumer));
            Err("start failed (test)".to_string())
        }
    }

    /// A failed workload on lease 7 whose deploy recorded `commitment`, and the
    /// watcher's calls to restart it.
    fn failed_workload(
        fx: Fixture,
        tenant: [u8; 32],
        commitment: Option<[u8; 32]>,
    ) -> (Fixture, Arc<RecordingStop>) {
        failed_workload_named(
            fx,
            "00000000-0000-4000-8000-000000000007",
            tenant,
            commitment,
        )
    }

    fn failed_workload_named(
        fx: Fixture,
        workload_id: &str,
        tenant: [u8; 32],
        commitment: Option<[u8; 32]>,
    ) -> (Fixture, Arc<RecordingStop>) {
        reserve_local(&fx.local_state, workload_id, LEASE_7);
        let mut record = fx.local_state.workload(workload_id).expect("record");
        record.phase = WorkloadPhase::Failed;
        record.tenant = Some(tenant);
        record.verified_deploy =
            commitment.map(|commitment| agent_core::local_state::VerifiedDeploy {
                commitment,
                cpu_millicores: 1000,
                ram_mb: 64,
                storage_gb: 0,
                network_mb_per_second: 0,
            });
        fx.local_state.store_workload(&record).expect("store");
        fx.chain
            .with_scheduled(LEASE_7, &scheduled_record(fx.account, 90));
        let actions = Arc::new(RecordingStop::default());
        let mut fx = fx;
        fx.watcher.actions = Some(Arc::clone(&actions) as Arc<dyn LeaseActions>);
        (fx, actions)
    }

    async fn scan_at(fx: &Fixture, head: u64) {
        fx.chain
            .finalized_number
            .store(head, std::sync::atomic::Ordering::SeqCst);
        fx.watcher.scan_once().await.expect("scan");
    }

    #[tokio::test]
    async fn a_failed_workload_of_a_confirmed_lease_is_restarted_with_growing_waits() {
        let fx = fixture(0x51);
        let lease = active_lease(fx.account);
        fx.chain
            .with_lease(LEASE_7, &lease)
            .with_confirmation(LEASE_7, 95);
        let (fx, actions) = failed_workload(fx, lease.consumer, Some(lease.resource_hash));
        let attempts = || actions.restarted.lock().unwrap().len();

        for (head, expected) in [(100, 1), (104, 1), (105, 2), (114, 2), (115, 3)] {
            scan_at(&fx, head).await;
            assert_eq!(attempts(), expected, "at block {head}");
        }
        assert_eq!(actions.restarted.lock().unwrap()[0].1, lease.consumer);
        assert_eq!(fx.abandon.pending(), 0);
    }

    /// DP40: a failed database with the same recorded commitment is not restarted here, while the
    /// same record as an ordinary workload is.
    #[tokio::test]
    async fn a_failed_database_is_not_restarted_by_the_pull_watcher() {
        let fx = fixture(0x51);
        let lease = active_lease(fx.account);
        fx.chain
            .with_lease(LEASE_7, &lease)
            .with_confirmation(LEASE_7, 95);
        let (fx, actions) = failed_workload_named(
            fx,
            "pgdb-00000000-0000-4000-8000-000000000007",
            lease.consumer,
            Some(lease.resource_hash),
        );
        scan_at(&fx, 100).await;
        assert!(actions.restarted.lock().unwrap().is_empty());

        // The same record under an ordinary name is restarted at the same block: the refusal is the name.
        let fx = fixture(0x51);
        fx.chain
            .with_lease(LEASE_7, &lease)
            .with_confirmation(LEASE_7, 95);
        let (fx, actions) = failed_workload_named(
            fx,
            "00000000-0000-4000-8000-000000000007",
            lease.consumer,
            Some(lease.resource_hash),
        );
        scan_at(&fx, 100).await;
        assert_eq!(actions.restarted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_workload_that_ran_well_starts_again_from_the_first_wait() {
        for (steady, next_wait) in [(RESTART_STEADY_BLOCKS - 1, 40), (RESTART_STEADY_BLOCKS, 5)] {
            let fx = fixture(0x51);
            let lease = active_lease(fx.account);
            fx.chain
                .with_lease(LEASE_7, &lease)
                .with_confirmation(LEASE_7, 95);
            let (fx, actions) = failed_workload(fx, lease.consumer, Some(lease.resource_hash));
            let attempts = || actions.restarted.lock().unwrap().len();
            let set_phase = |phase| {
                let mut record = fx.watcher.local_state.workloads().unwrap().remove(0);
                record.phase = phase;
                fx.watcher.local_state.store_workload(&record).unwrap();
            };
            for head in [100, 105, 115] {
                scan_at(&fx, head).await;
            }
            assert_eq!(attempts(), 3);

            set_phase(WorkloadPhase::Running);
            scan_at(&fx, 115 + steady).await;
            set_phase(WorkloadPhase::Failed);
            scan_at(&fx, 400).await;
            assert_eq!(attempts(), 4);
            scan_at(&fx, 400 + next_wait - 1).await;
            assert_eq!(attempts(), 4, "after {steady} blocks");
            scan_at(&fx, 400 + next_wait).await;
            assert_eq!(attempts(), 5, "after {steady} blocks");
        }
    }

    #[tokio::test]
    async fn a_failed_workload_is_not_restarted_without_the_checks_of_a_first_deploy() {
        /// Name, confirmation block, tenant, recorded commitment, lease change.
        type Case = (
            &'static str,
            u32,
            [u8; 32],
            Option<[u8; 32]>,
            fn(&mut Lease),
        );
        let same: fn(&mut Lease) = |_| {};
        let cases: [Case; 7] = [
            ("not confirmed", 0, [0x22; 32], Some([0x33; 32]), same),
            ("another tenant", 95, [0x23; 32], Some([0x33; 32]), same),
            ("another commitment", 95, [0x22; 32], Some([0x34; 32]), same),
            ("nothing recorded", 95, [0x22; 32], None, same),
            (
                "lease completed",
                95,
                [0x22; 32],
                Some([0x33; 32]),
                |lease| lease.state = LeaseState::Completed,
            ),
            ("term over", 95, [0x22; 32], Some([0x33; 32]), |lease| {
                lease.end = 100
            }),
            (
                "another provider",
                95,
                [0x22; 32],
                Some([0x33; 32]),
                |lease| lease.provider = [0x99; 32],
            ),
        ];
        for (name, confirmation, tenant, commitment, change) in cases {
            let fx = fixture(0x52);
            let mut lease = active_lease(fx.account);
            change(&mut lease);
            fx.chain
                .with_lease(LEASE_7, &lease)
                .with_confirmation(LEASE_7, confirmation);
            let (fx, actions) = failed_workload(fx, tenant, commitment);

            scan_at(&fx, 100).await;

            assert!(actions.restarted.lock().unwrap().is_empty(), "{name}");
        }
    }

    /// LEASE_COMPLETED is recorded only when the terminal block is set and at
    /// or before the finalized head. The stop itself still happens.
    #[tokio::test]
    async fn a_completed_stop_without_a_terminal_block_at_the_head_is_not_recorded() {
        for (lease_id, terminal) in [(20u64, None), (21, Some(101u32))] {
            let fx = fixture(0x79);
            let workload_id = format!("00000000-0000-4000-8000-00000000000{lease_id}");
            fx.local_state
                .reserve_workload(
                    &agent_core::local_state::WorkloadRecord {
                        tenant: None,
                        tenant_network: false,
                        volume_uuid: None,
                        tenant_key: None,
                        workload_id: workload_id.clone(),
                        lease_id: lease_id.to_string(),
                        image: "busybox:1.36".to_string(),
                        spec_hash: [0x42; 32],
                        container_id: Some(format!("container-{workload_id}")),
                        vm_handle: None,
                        runtime: agent_core::local_state::WorkloadRuntime::Container,
                        phase: WorkloadPhase::Running,
                        egress_mbps: 0,
                        rate_limited: false,
                        lease_end: Some(17_000_003_600),
                        first_lease_end: None,
                        volume_mounts: Vec::new(),
                        security_group_rules: None,
                        security_groups_applied: false,
                        verified_deploy: None,
                        chain: None,
                        gpu_devices: Vec::new(),
                    },
                    8,
                )
                .expect("reserve workload");
            fx.chain.with_lease(
                lease_id,
                &Lease {
                    state: LeaseState::Completed,
                    end: 5000,
                    ..active_lease(fx.account)
                },
            );
            if let Some(height) = terminal {
                let key = crate::codec::map_storage_key(
                    "Scheduling",
                    "TerminalLeaseBlocks",
                    &crate::codec::encode_u64_key(lease_id),
                );
                fx.chain
                    .storage
                    .lock()
                    .unwrap()
                    .insert(key, height.to_le_bytes().to_vec());
            }
            let stop = Arc::new(RecordingStop::default());
            let watcher = PullWatcher {
                verifier: Arc::clone(&fx.chain) as Arc<dyn ChainVerifier>,
                account: fx.account,
                local_state: Arc::clone(&fx.local_state),
                abandon: Arc::clone(&fx.abandon),
                delivery: None,
                actions: Some(Arc::clone(&stop) as Arc<dyn LeaseActions>),
                state: Mutex::new(WatcherState::default()),
            };
            assert_eq!(watcher.stop_finished_leases().await.expect("sweep"), 1);
            assert_eq!(
                stop.stopped.lock().unwrap().len(),
                1,
                "the container is stopped"
            );
            assert!(
                stop.ended.lock().unwrap().is_empty(),
                "terminal {terminal:?}: LEASE_COMPLETED must not be recorded"
            );
        }
    }

    #[tokio::test]
    async fn a_running_workload_whose_finalized_lease_ended_is_stopped_once() {
        // ADR-043 K5: Completed, Expired and a
        // Created lease at or past its end (abandoned) stop the container; a lease still in its term keeps
        // it running. A stopped record is never stopped again. The mock's
        // finalized head is block 100.
        for (lease_id, state, end, expect_stop) in [
            (7u64, LeaseState::Completed, 5000, true),
            (8, LeaseState::Expired, 5000, true),
            (9, LeaseState::Active, 5000, false),
            (6, LeaseState::Created, 100, true),
            (5, LeaseState::Created, 101, false),
        ] {
            let fx = fixture(0x78);
            let workload_id = format!("00000000-0000-4000-8000-00000000000{lease_id}");
            fx.local_state
                .reserve_workload(
                    &agent_core::local_state::WorkloadRecord {
                        tenant: None,
                        tenant_network: false,
                        volume_uuid: None,
                        tenant_key: None,
                        workload_id: workload_id.clone(),
                        lease_id: lease_id.to_string(),
                        image: "busybox:1.36".to_string(),
                        spec_hash: [0x42; 32],
                        container_id: Some(format!("container-{workload_id}")),
                        vm_handle: None,
                        runtime: agent_core::local_state::WorkloadRuntime::Container,
                        phase: WorkloadPhase::Running,
                        egress_mbps: 0,
                        rate_limited: false,
                        lease_end: Some(17_000_003_600),
                        first_lease_end: None,
                        volume_mounts: Vec::new(),
                        security_group_rules: None,
                        security_groups_applied: false,
                        verified_deploy: None,
                        chain: None,
                        gpu_devices: Vec::new(),
                    },
                    8,
                )
                .expect("reserve workload");
            fx.chain.with_lease(
                lease_id,
                &Lease {
                    state,
                    end,
                    ..active_lease(fx.account)
                },
            );
            if state == LeaseState::Completed {
                let key = crate::codec::map_storage_key(
                    "Scheduling",
                    "TerminalLeaseBlocks",
                    &crate::codec::encode_u64_key(lease_id),
                );
                fx.chain
                    .storage
                    .lock()
                    .unwrap()
                    .insert(key, 50u32.to_le_bytes().to_vec());
            }
            let stop = Arc::new(RecordingStop::default());
            let watcher = PullWatcher {
                verifier: Arc::clone(&fx.chain) as Arc<dyn ChainVerifier>,
                account: fx.account,
                local_state: Arc::clone(&fx.local_state),
                abandon: Arc::clone(&fx.abandon),
                delivery: None,
                actions: Some(Arc::clone(&stop) as Arc<dyn LeaseActions>),
                state: Mutex::new(WatcherState::default()),
            };

            let first = watcher.stop_finished_leases().await.expect("sweep");
            let second = watcher.stop_finished_leases().await.expect("sweep again");
            let stopped = stop.stopped.lock().unwrap().clone();
            let ended = stop.ended.lock().unwrap().clone();
            if expect_stop {
                assert_eq!(first, 1, "{state:?} lease: one container stopped");
                assert_eq!(stopped, vec![workload_id.clone()]);
                let want_ended = if state == LeaseState::Completed {
                    vec![(workload_id.clone(), lease_id)]
                } else {
                    Vec::new()
                };
                assert_eq!(
                    ended, want_ended,
                    "{state:?} lease: LEASE_COMPLETED recorded only for Completed, once"
                );
                assert_eq!(
                    fx.local_state.workload(&workload_id).expect("record").phase,
                    WorkloadPhase::Stopped
                );
                assert_eq!(second, 0, "a stopped record is not stopped again");
                assert_eq!(
                    stop.at_term.lock().unwrap().len(),
                    usize::from(state == LeaseState::Expired),
                    "{state:?} lease: only an expired one stops because its term ended"
                );
            } else {
                assert_eq!(first, 0, "{state:?} lease keeps its container");
                assert!(stopped.is_empty());
                assert!(ended.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn a_note_that_cannot_be_written_stops_no_other_stop() {
        let fx = fixture(0x79);
        fx.local_state.enable_term_end_marks();
        for lease_id in [7u64, 8] {
            let workload_id = format!("00000000-0000-4000-8000-00000000000{lease_id}");
            reserve_local(&fx.local_state, &workload_id, lease_id);
            let mut record = fx.local_state.workload(&workload_id).expect("record");
            record.phase = WorkloadPhase::Running;
            fx.local_state.store_workload(&record).expect("store");
            fx.chain.with_lease(
                lease_id,
                &Lease {
                    state: LeaseState::Expired,
                    ..active_lease(fx.account)
                },
            );
        }
        fx.local_state.drop_tree_for_tests("terms-seen-over-v1");
        assert!(fx.local_state.note_term_over("w", 1).is_err());
        let stop = Arc::new(RecordingStop::default());
        let mut watcher = fx.watcher;
        watcher.actions = Some(Arc::clone(&stop) as Arc<dyn LeaseActions>);
        assert_eq!(watcher.stop_finished_leases().await.expect("sweep"), 2);
        assert_eq!(stop.at_term.lock().unwrap().len(), 2);
    }

    /// No record can be written any more once a container is stopped.
    struct RecordsLostAtStop(Arc<LocalState>, Mutex<usize>);

    #[async_trait]
    impl LeaseActions for RecordsLostAtStop {
        async fn stop_workload(&self, _workload_id: &str) -> Result<(), String> {
            let mut stops = self.1.lock().unwrap();
            if *stops == 0 {
                self.0.drop_tree_for_tests("workloads-v1");
            }
            *stops += 1;
            Ok(())
        }

        async fn stop_disputed(&self, _workload_id: &str) -> Result<(), String> {
            unreachable!("no lease is disputed")
        }
    }

    #[tokio::test]
    async fn a_record_that_cannot_be_written_stops_no_other_stop() {
        let fx = fixture(0x7a);
        for lease_id in [7u64, 8] {
            let workload_id = format!("00000000-0000-4000-8000-00000000000{lease_id}");
            reserve_local(&fx.local_state, &workload_id, lease_id);
            let mut record = fx.local_state.workload(&workload_id).expect("record");
            record.phase = WorkloadPhase::Running;
            fx.local_state.store_workload(&record).expect("store");
            fx.chain.with_lease(
                lease_id,
                &Lease {
                    state: LeaseState::Expired,
                    ..active_lease(fx.account)
                },
            );
        }
        let stop = Arc::new(RecordsLostAtStop(
            Arc::clone(&fx.local_state),
            Mutex::new(0),
        ));
        let mut watcher = fx.watcher;
        watcher.actions = Some(Arc::clone(&stop) as Arc<dyn LeaseActions>);
        assert_eq!(watcher.stop_finished_leases().await.expect("sweep"), 0);
        assert_eq!(*stop.1.lock().unwrap(), 2, "both containers are stopped");
    }

    #[tokio::test]
    async fn a_running_workload_whose_lease_is_disputed_is_stopped_and_keeps_its_data() {
        let fx = fixture(0x79);
        reserve_local(&fx.local_state, "w1", 42);
        let mut record = fx.local_state.workload("w1").expect("record");
        record.phase = WorkloadPhase::Running;
        fx.local_state.store_workload(&record).expect("store");
        let disputed = Lease {
            state: LeaseState::Disputed,
            ..active_lease(fx.account)
        };
        fx.chain.with_lease(42, &disputed);
        let stop = Arc::new(RecordingStop::default());
        let watcher = PullWatcher {
            actions: Some(Arc::clone(&stop) as Arc<dyn LeaseActions>),
            ..fx.watcher
        };

        assert_eq!(watcher.stop_finished_leases().await.expect("sweep"), 1);
        assert_eq!(*stop.disputed.lock().unwrap(), ["w1"]);
        assert!(
            stop.stopped.lock().unwrap().is_empty(),
            "nothing is removed"
        );
        assert!(stop.ended.lock().unwrap().is_empty());
    }

    /// The first look at the chain is after the lease ended, as for an Agent
    /// that was away.
    #[tokio::test]
    async fn kept_data_goes_only_when_the_tenant_ended_its_own_lease() {
        let tenant = [0x22; 32];
        let other = [0x23; 32];
        for (phase, state, signer, removed) in [
            (
                WorkloadPhase::Failed,
                LeaseState::Completed,
                Some(tenant),
                true,
            ),
            (
                WorkloadPhase::Lost,
                LeaseState::Completed,
                Some(tenant),
                true,
            ),
            // Pushed by a Control Plane, whose account holds the lease.
            (WorkloadPhase::Failed, LeaseState::Completed, None, false),
            (
                WorkloadPhase::Failed,
                LeaseState::Completed,
                Some(other),
                false,
            ),
            (
                WorkloadPhase::Failed,
                LeaseState::Disputed,
                Some(tenant),
                false,
            ),
            (
                WorkloadPhase::Failed,
                LeaseState::Active,
                Some(tenant),
                false,
            ),
            // The recorded term removes it, with its own clock tolerance.
            (
                WorkloadPhase::Failed,
                LeaseState::Expired,
                Some(tenant),
                false,
            ),
        ] {
            let fx = fixture(0x7a);
            for id in ["w1", "pgdb-00000000-0000-4000-8000-000000000001"] {
                reserve_local(&fx.local_state, id, 42);
                let mut record = fx.local_state.workload(id).expect("record");
                record.phase = phase;
                record.tenant = signer;
                fx.local_state.store_workload(&record).expect("store");
            }
            fx.chain.with_lease(
                42,
                &Lease {
                    state,
                    ..active_lease(fx.account)
                },
            );
            let stop = Arc::new(RecordingStop::default());
            let watcher = PullWatcher {
                actions: Some(Arc::clone(&stop) as Arc<dyn LeaseActions>),
                ..fx.watcher
            };

            watcher.stop_finished_leases().await.expect("sweep");

            let expected: &[&str] = if removed { &["w1"] } else { &[] };
            assert_eq!(
                *stop.stopped.lock().unwrap(),
                expected,
                "{phase:?} {state:?} {signer:?}"
            );
            assert!(stop.disputed.lock().unwrap().is_empty());
        }
    }

    /// The closing of its escrow ended that lease, not the tenant.
    #[tokio::test]
    async fn a_retired_workload_is_left_to_the_closer() {
        let fx = fixture(0x7b);
        reserve_local(&fx.local_state, "w1", 42);
        let mut record = fx.local_state.workload("w1").expect("record");
        record.phase = WorkloadPhase::Failed;
        record.tenant = Some([0x22; 32]);
        fx.local_state.store_workload(&record).expect("store");
        fx.local_state.retire_workload("w1").expect("retire");
        fx.chain.with_lease(
            42,
            &Lease {
                state: LeaseState::Completed,
                ..active_lease(fx.account)
            },
        );
        let stop = Arc::new(RecordingStop::default());
        let watcher = PullWatcher {
            actions: Some(Arc::clone(&stop) as Arc<dyn LeaseActions>),
            ..fx.watcher
        };

        watcher.stop_finished_leases().await.expect("sweep");

        assert!(stop.stopped.lock().unwrap().is_empty());
    }

    /// The other chain has a lease of the same number for this provider, and is
    /// far past the end block of any lease: neither its state nor its height
    /// says anything about a workload that is not known to be its own.
    #[tokio::test]
    async fn another_chains_height_ends_no_workload() {
        use agent_core::local_state::RecordChain;
        for named in [None, Some(RecordChain::Genesis([0xaa; 32]))] {
            for state in [LeaseState::Created, LeaseState::Completed] {
                let fx = fixture(0x57);
                fx.chain
                    .finalized_number
                    .store(50_000_000, std::sync::atomic::Ordering::SeqCst);
                reserve_local(&fx.local_state, "w1", 42);
                if let Some(chain) = named {
                    fx.local_state
                        .settle_workload_chain("w1", chain)
                        .expect("settle");
                }
                fx.local_state.bind_chain([0xbb; 32]).expect("bind");
                let ended = Lease {
                    state,
                    ..active_lease(fx.account)
                };
                fx.chain.with_lease(42, &ended);
                let stop = Arc::new(RecordingStop::default());
                let watcher = PullWatcher {
                    actions: Some(Arc::clone(&stop) as Arc<dyn LeaseActions>),
                    ..fx.watcher
                };
                assert_eq!(watcher.stop_finished_leases().await.expect("sweep"), 0);
                assert!(stop.stopped.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn a_terminal_or_disputed_lease_is_never_abandoned() {
        // The state guard: terminal leases' capacity is the terminal hook's
        // to release; disputed leases stay reserved. Abandoning either would
        // double-dip the release paths.
        for (lease_id, state) in [
            (LEASE_7, LeaseState::Completed),
            (LEASE_8, LeaseState::Expired),
            (LEASE_42, LeaseState::Disputed),
        ] {
            let fx = fixture(0x77);
            fx.chain
                .with_scheduled(lease_id, &scheduled_record(fx.account, 90));
            fx.chain.with_lease(
                lease_id,
                &Lease {
                    state,
                    ..active_lease(fx.account)
                },
            );
            fx.chain.finalized_number.store(
                90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
                std::sync::atomic::Ordering::SeqCst,
            );
            let outcome = fx.watcher.scan_once().await.expect("scan");
            assert_eq!(
                outcome.abandon_enqueued, 0,
                "a {state:?} lease is never abandoned"
            );
            assert_eq!(outcome.newly_awaiting_spec, 0);
        }
    }

    #[tokio::test]
    async fn a_confirmed_lease_is_never_abandoned() {
        // The runtime would refuse AlreadyDeployConfirmed; the watcher does
        // not even try (and logs check 4's lost-state class).
        let fx = fixture(0x88);
        fx.chain
            .with_scheduled(LEASE_7, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(LEASE_7, &active_lease(fx.account));
        fx.chain.with_confirmation(LEASE_7, 95);
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.abandon_enqueued, 0);
        assert_eq!(fx.chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn an_offchain_lease_has_no_abandon_target() {
        // The off-chain path (Leases entry, no ScheduledLeases record): no
        // on-chain capacity was ever committed, so there is nothing to
        // release -- the watcher tracks, never abandons, even far past any
        // timeout.
        let fx = fixture(0x99);
        fx.chain.with_lease(42, &active_lease(fx.account));
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS) * 2,
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.leases_seen, 1);
        assert_eq!(outcome.abandon_enqueued, 0);
        assert_eq!(fx.chain.submission_count(), 0);
    }

    // --- the walk of the lease map ------------------------------------------

    #[tokio::test]
    async fn malformed_keys_are_skipped_loudly_not_fatal() {
        let fx = fixture(0xbb);
        fx.chain.with_lease(42, &active_lease(fx.account));
        // A malformed key under the Leases prefix (wrong length): the cycle
        // survives it and still discovers the real lease.
        let mut malformed = codec::leases_map_prefix().to_vec();
        malformed.extend_from_slice(&[0xde; 8]);
        fx.chain
            .storage
            .lock()
            .unwrap()
            .insert(malformed, vec![0u8; 105]);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            outcome.leases_seen, 1,
            "the malformed key did not kill the cycle"
        );
    }

    // --- leases read by their number (ADR-044 Amendment 12) ------------------

    const OTHER: [u8; 32] = [0x99; 32];

    /// Places a lease of `provider` on the chain.
    fn place(chain: &TestChain, lease_id: u64, provider: [u8; 32]) {
        chain.with_scheduled(lease_id, &scheduled_record(provider, 90));
        chain.with_lease(lease_id, &active_lease(provider));
    }

    /// How often this lease's scheduling record was read since the last call.
    fn records_read(chain: &TestChain) -> HashMap<u64, usize> {
        let mut count = HashMap::new();
        for key in chain.reads.lock().unwrap().drain(..) {
            if key.starts_with(&codec::scheduled_leases_map_prefix()) {
                *count
                    .entry(codec::lease_id_from_map_key(&key).expect("lease key"))
                    .or_default() += 1;
            }
        }
        count
    }

    fn open_leases(watcher: &PullWatcher) -> Vec<u64> {
        let state = watcher.lock_state();
        state
            .index
            .iter()
            .flat_map(|index| index.open.clone())
            .collect()
    }

    /// The same Agent after a restart: a new watcher on the same local state.
    fn restarted(fx: &Fixture) -> PullWatcher {
        PullWatcher {
            verifier: Arc::clone(&fx.chain) as Arc<dyn ChainVerifier>,
            account: fx.account,
            local_state: Arc::clone(&fx.local_state),
            abandon: Arc::clone(&fx.abandon),
            delivery: None,
            actions: None,
            state: Mutex::new(WatcherState::default()),
        }
    }

    fn next_block(chain: &TestChain) {
        chain
            .finalized_number
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The numbers and the first value are the runtime's.
    #[test]
    fn the_lease_numbers_match_the_pallet_source() {
        let read = |relative: &str| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
            std::fs::read_to_string(&path).expect("pallet source")
        };
        let scheduling = read("../../../blockchain/pallets/scheduling/src/lib.rs");
        assert!(scheduling
            .contains("pub type NextLeaseId<T: Config> = StorageValue<_, u64, ValueQuery>;"));
        assert!(scheduling.contains(
            "pub const LEASE_ID_SPACE_BASE: u64 = pallet_openinfra_lease::RESERVED_ID_BASE;"
        ));
        let lease = read("../../../blockchain/pallets/lease/src/lib.rs");
        assert!(lease.contains("pub const RESERVED_ID_BASE: u64 = 1u64 << 32;"));
        assert_eq!(codec::LEASE_ID_SPACE_BASE, 1u64 << 32);
    }

    /// 5,000 leases, three of them ours, the last one included: all are found, and another
    /// provider's is read once, also across a restart.
    #[tokio::test]
    async fn every_lease_of_a_long_list_is_found_and_the_others_are_read_once() {
        let fx = fixture(0x31);
        let ours = [PLACED, PLACED + 2_500, PLACED + 4_999];
        for lease_id in PLACED..PLACED + 5_000 {
            place(&fx.chain, lease_id, OTHER);
        }
        for lease_id in ours {
            place(&fx.chain, lease_id, fx.account);
        }
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!((outcome.scheduled_seen, outcome.behind), (3, false));
        assert_eq!(open_leases(&fx.watcher), ours);
        assert_eq!(records_read(&fx.chain).len(), 5_000);
        let requests = fx
            .chain
            .grouped_reads
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            requests,
            5_000usize.div_ceil(256) + ours.len(),
            "256 leases a request, and one request for each of ours"
        );

        next_block(&fx.chain);
        fx.watcher.scan_once().await.expect("scan");
        assert_eq!(records_read(&fx.chain).len(), 3, "only ours are read again");

        let watcher = restarted(&fx);
        place(&fx.chain, PLACED + 5_000, OTHER);
        place(&fx.chain, PLACED + 5_001, fx.account);
        next_block(&fx.chain);
        let outcome = watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.scheduled_seen, 4);
        assert_eq!(
            records_read(&fx.chain).len(),
            5,
            "ours and the two new ones, not the list"
        );
    }

    /// The lease numbers never stop at a lease whose records are gone, but they do stop at one that is
    /// not there yet at the head that was read.
    #[tokio::test]
    async fn a_released_lease_is_passed_over_and_one_not_there_yet_is_waited_for() {
        let fx = fixture(0x32);
        for lease_id in [LEASE_7, LEASE_8, LEASE_42] {
            place(&fx.chain, lease_id, fx.account);
        }
        // Cancelled by its customer: the scheduling record is gone, and the lease stays with its
        // end at that block.
        fx.chain.abandon_lands(LEASE_7);
        let mut cancelled = active_lease(fx.account);
        (cancelled.state, cancelled.end) = (LeaseState::Created, 95);
        fx.chain.with_lease(LEASE_7, &cancelled);
        // An older head: the next number is known, this lease isn't.
        let hidden: Vec<_> = [
            codec::scheduled_leases_storage_key(LEASE_8),
            codec::leases_storage_key(LEASE_8),
        ]
        .into_iter()
        .map(|key| {
            let value = fx.chain.storage.lock().unwrap().remove(&key);
            (key, value.expect("stored"))
        })
        .collect();
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert!(outcome.behind);
        assert_eq!(outcome.scheduled_seen, 0);

        // The same finalized head number: a pass that is behind goes on without a new block.
        fx.chain.storage.lock().unwrap().extend(hidden);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert!(!outcome.behind);
        assert_eq!(open_leases(&fx.watcher), [LEASE_8, LEASE_42]);
    }

    /// The scheduling record was read at an older head than the lease: the lease still runs, so it is
    /// neither passed over nor dropped.
    #[tokio::test]
    async fn a_running_lease_whose_record_is_not_seen_yet_is_kept() {
        let fx = fixture(0x39);
        place(&fx.chain, LEASE_7, fx.account);
        let key = codec::scheduled_leases_storage_key(LEASE_7);
        let record = fx.chain.storage.lock().unwrap().remove(&key);
        fx.watcher.scan_once().await.expect("scan");
        assert_eq!(open_leases(&fx.watcher), [LEASE_7]);

        fx.chain
            .storage
            .lock()
            .unwrap()
            .insert(key, record.expect("stored"));
        next_block(&fx.chain);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.scheduled_seen, 1);
        assert_eq!(open_leases(&fx.watcher), [LEASE_7]);
    }

    /// Fewer leases than were read: the chain started over, so everything is read again.
    #[tokio::test]
    async fn a_chain_that_started_over_is_read_from_its_first_lease() {
        let fx = fixture(0x33);
        place(&fx.chain, LEASE_42, fx.account);
        fx.watcher.scan_once().await.expect("scan");
        fx.chain.storage.lock().unwrap().clear();
        place(&fx.chain, LEASE_7, fx.account);
        next_block(&fx.chain);
        fx.watcher.scan_once().await.expect("scan");
        assert_eq!(open_leases(&fx.watcher), [LEASE_7]);
    }

    /// A lease is read as long as something can still be done for it, and no longer.
    #[tokio::test]
    async fn an_open_lease_is_dropped_only_once_nothing_is_left_to_do() {
        for (state, end, confirmed, kept) in [
            (LeaseState::Active, 5_000, true, true),
            (LeaseState::Disputed, 5_000, true, true),
            (LeaseState::Completed, 5_000, true, false),
            (LeaseState::Expired, 100, true, false),
            // Past its end: a confirmed one can't be abandoned, an unconfirmed one can.
            (LeaseState::Active, 100, true, false),
            (LeaseState::Created, 100, false, true),
        ] {
            let fx = fixture(0x34);
            place(&fx.chain, LEASE_7, fx.account);
            let mut lease = active_lease(fx.account);
            (lease.state, lease.end) = (state, end);
            fx.chain.with_lease(LEASE_7, &lease);
            if confirmed {
                fx.chain.with_confirmation(LEASE_7, 95);
            }
            fx.watcher.scan_once().await.expect("scan");
            assert_eq!(
                !open_leases(&fx.watcher).is_empty(),
                kept,
                "{state:?} ending at {end}, confirmed: {confirmed}"
            );
        }
    }

    /// One record that can't be decoded hides neither the next leases nor the open ones.
    #[tokio::test]
    async fn a_lease_that_cannot_be_read_does_not_stop_the_others() {
        let fx = fixture(0x35);
        for lease_id in [LEASE_7, LEASE_8] {
            place(&fx.chain, lease_id, fx.account);
        }
        fx.chain
            .storage
            .lock()
            .unwrap()
            .insert(codec::scheduled_leases_storage_key(LEASE_7), vec![1, 2, 3]);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!((outcome.scheduled_seen, outcome.behind), (1, true));
        assert_eq!(open_leases(&fx.watcher), [LEASE_7, LEASE_8]);
    }

    /// On a chain with many placed leases, the walk goes through the map in slices, and still reads
    /// each key once per turn.
    #[tokio::test]
    async fn a_large_lease_map_is_walked_in_slices() {
        let map = codec::leases_map_prefix().to_vec();
        for (placed, bytes) in [(0, 0), (4_096, 0), (4_097, 1), (100_000, 1), (2_000_000, 2)] {
            assert_eq!(map_slice(None, placed).len(), map.len() + bytes, "{placed}");
        }
        let after = |bytes: &[u8]| slice_after([&map, bytes].concat());
        assert_eq!(after(&[]), None);
        assert_eq!(after(&[4]), Some([&map[..], &[5]].concat()));
        assert_eq!(after(&[4, 255]), Some([&map[..], &[5]].concat()));
        assert_eq!(after(&[255, 255]), None);

        let fx = fixture(0x3a);
        for lease_id in 1..=600 {
            fx.chain.with_lease(lease_id, &active_lease(OTHER));
        }
        for lease_id in [601, 602] {
            fx.chain.with_lease(lease_id, &active_lease(fx.account));
        }
        let mut index = LeaseIndex {
            next_unread: PLACED + 100_000,
            ..LeaseIndex::default()
        };
        let mut outcome = ScanOutcome::default();
        for step in 1..=256 {
            fx.watcher
                .walk_lease_map(&mut index, 100, &mut outcome)
                .await
                .expect("walk");
            assert_eq!(index.map_cursor.is_none(), step == 256, "step {step}");
        }
        assert_eq!(outcome.leases_seen, 2);
        assert_eq!(fx.chain.reads.lock().unwrap().len(), 602);
    }

    /// Never answers, and records what it was asked.
    #[derive(Default)]
    struct HangingResolver(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl crate::delivery::HostResolver for HangingResolver {
        async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<std::net::IpAddr>, String> {
            self.0.lock().unwrap().push(host.to_string());
            std::future::pending().await
        }
    }

    /// Eight new leases whose mailboxes never answer.
    fn with_hanging_mailboxes(fx: &mut Fixture) -> Arc<HangingResolver> {
        for lease_id in PLACED..PLACED + 8 {
            place(&fx.chain, lease_id, fx.account);
            let mut value = codec::compact_encode(1);
            let mut locator = [0u8; 128];
            let url = format!("http://m{}.example", lease_id - PLACED);
            locator[..url.len()].copy_from_slice(url.as_bytes());
            value.extend_from_slice(&locator);
            let key = codec::delivery_locators_storage_key(lease_id);
            fx.chain.storage.lock().unwrap().insert(key, value);
        }
        let resolver = Arc::new(HangingResolver::default());
        let delivery = SpecDelivery::with_options(
            Arc::clone(&fx.chain) as Arc<dyn ChainVerifier>,
            crate::hybridkem::PrivateKey::from_seed(&[0x36; 32]).expect("test seed"),
            Vec::new(),
            Arc::new(KeptHandler {
                kept: Mutex::new(Vec::new()),
                abandoned: Mutex::new(Vec::new()),
            }),
            crate::delivery::DeliveryOptions {
                resolver: Some(Arc::clone(&resolver) as Arc<dyn crate::delivery::HostResolver>),
                ..Default::default()
            },
        );
        fx.watcher.delivery = Some(Arc::new(delivery.expect("delivery")));
        resolver
    }

    /// A pass ends after its time limit, and the next one starts at the first lease it had no time for.
    #[tokio::test(start_paused = true)]
    async fn a_pass_has_a_time_limit_and_every_lease_gets_its_turn() {
        let mut fx = fixture(0x36);
        let resolver = with_hanging_mailboxes(&mut fx);
        let attempt = crate::delivery::DELIVERY_ATTEMPT_TIMEOUT;
        for pass in 1..=4 {
            let started = tokio::time::Instant::now();
            let outcome = fx.watcher.scan_once().await.expect("scan");
            assert!(started.elapsed() < OPEN_LEASES_LIMIT + attempt);
            assert!(outcome.behind, "the next pass comes without a new block");
            assert_eq!(resolver.0.lock().unwrap().len(), 2 * pass);
        }
        let asked: HashSet<String> = resolver.0.lock().unwrap().drain(..).collect();
        assert_eq!(asked.len(), 8, "each lease was asked for once: {asked:?}");
    }

    /// While a scan waits for mailboxes, a finished workload is still stopped.
    #[tokio::test(start_paused = true)]
    async fn a_long_scan_delays_no_stop() {
        let mut fx = fixture(0x37);
        with_hanging_mailboxes(&mut fx);
        reserve_local(&fx.local_state, "w-42", 42);
        let mut ended = active_lease(fx.account);
        ended.state = LeaseState::Completed;
        fx.chain.with_lease(42, &ended);
        let stop = Arc::new(RecordingStop::default());
        fx.watcher.actions = Some(Arc::clone(&stop) as Arc<dyn LeaseActions>);
        let run = tokio::spawn(Arc::new(fx.watcher).run());
        tokio::time::sleep(WATCH_POLL_INTERVAL + Duration::from_secs(1)).await;
        run.abort();
        assert_eq!(*stop.stopped.lock().unwrap(), ["w-42"]);
    }

    /// Leases created without the chain's placement: the walk reads one page per pass, goes on after
    /// a restart, and starts over at the end of the map.
    #[tokio::test]
    async fn the_lease_map_is_walked_page_by_page_across_a_restart() {
        let fx = fixture(0x38);
        for lease_id in 1..=600 {
            let provider = if lease_id % 100 == 0 {
                fx.account
            } else {
                OTHER
            };
            fx.chain.with_lease(lease_id, &active_lease(provider));
        }
        let page = SCAN_PAGE_COUNT as usize;
        let lease_reads = || {
            let reads = std::mem::take(&mut *fx.chain.reads.lock().unwrap());
            reads
                .iter()
                .filter(|key| key.starts_with(&codec::leases_map_prefix()))
                .count()
        };
        let mut ours = fx.watcher.scan_once().await.expect("scan").leases_seen;
        assert_eq!(lease_reads(), page);
        let watcher = restarted(&fx);
        for expected in [page, 600 - 2 * page] {
            next_block(&fx.chain);
            ours += watcher.scan_once().await.expect("scan").leases_seen;
            assert_eq!(lease_reads(), expected);
        }
        assert_eq!(ours, 6, "all of ours were seen in one turn");
        // The next turn reads again only what was not settled: here, what the first process read.
        next_block(&fx.chain);
        watcher.scan_once().await.expect("scan");
        assert_eq!(lease_reads(), page);
        for _ in 0..3 {
            next_block(&fx.chain);
            watcher.scan_once().await.expect("scan");
        }
        assert!(
            lease_reads() < 10,
            "another provider's lease is not read again"
        );
    }

    // --- ADR-045 §4 delivery (issue #229 slice 2) --------------------------
    //
    // The delivery component over a REAL loopback mailbox (a minimal HTTP/1.1
    // responder), REAL TestChain storage (the codec's own keys/decoders), and
    // REAL HPKE envelopes (the committed vectors' construction): the whole
    // poll → open → verify → hook path, with the deploy hook recorded.

    /// The mailbox's answer mode for a test.
    #[derive(Clone)]
    enum MailboxMode {
        Envelope(Vec<u8>),
        NotFound,
        Gone,
    }

    /// Records every VerifiedSpec the hook receives (and optionally fails,
    /// via the flag a test flips after the fixture is built).
    struct RecordingHandler {
        specs: Mutex<Vec<crate::delivery::VerifiedSpec>>,
        fail: std::sync::atomic::AtomicBool,
        /// PQ18: refuses with "come back soon" instead of a failure, while set.
        later: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl crate::delivery::VerifiedSpecHandler for RecordingHandler {
        async fn on_verified_spec(
            &self,
            verified: crate::delivery::VerifiedSpec,
        ) -> Result<(), crate::delivery::DeployRefusal> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::delivery::DeployRefusal::Failed(
                    "hook refusal (test)".to_string(),
                ));
            }
            if self.later.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::delivery::DeployRefusal::Later(
                    "come back soon (test)".to_string(),
                ));
            }
            self.specs.lock().unwrap().push(verified);
            Ok(())
        }
    }

    struct DeliveryFixture {
        chain: Arc<TestChain>,
        watcher: PullWatcher,
        handler: Arc<RecordingHandler>,
        /// The Agent's X-Wing seed (the "tenant" seals to its public half).
        seed: [u8; 32],
        _mailbox: tokio::task::JoinHandle<()>,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
    }

    /// Builds a watcher WITH a delivery component over a loopback mailbox
    /// answering per `mode`, a scheduled on-chain lease (id 7) naming the
    /// Agent, the lease's on-chain delivery locator pointing at the mailbox,
    /// and the chain clock set. Returns the fixture (the mailbox task runs
    /// until the channel drops; the returned mode setter steers it).
    async fn delivery_fixture(
        seed_byte: u8,
        modes: Vec<MailboxMode>,
    ) -> (
        DeliveryFixture,
        Vec<tokio::sync::watch::Sender<MailboxMode>>,
    ) {
        let (fx, mut senders) =
            delivery_fixture_for_leases(seed_byte, vec![(LEASE_7, modes)]).await;
        (fx, senders.remove(0))
    }

    /// PQ19: the fixture with several scheduled leases of this provider. Each lease has its own
    /// loopback mailboxes, one per mode, and its own on-chain locators. Returns one list of mode
    /// setters per lease, in the order given.
    async fn delivery_fixture_for_leases(
        seed_byte: u8,
        leases: Vec<(u64, Vec<MailboxMode>)>,
    ) -> (
        DeliveryFixture,
        Vec<Vec<tokio::sync::watch::Sender<MailboxMode>>>,
    ) {
        let (identity, account, identity_dir) = test_identity(seed_byte);
        let chain = Arc::new(TestChain::new());
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state = Arc::new(LocalState::open(dir.path()).expect("open state"));
        let abandon = Arc::new(AbandonSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            identity,
            account,
            crate::submit::SubmitTiming {
                finality_wait: Duration::from_millis(120),
                poll_interval: Duration::from_millis(10),
                max_attempts: 2,
                retry_backoff: Duration::from_millis(5),
            },
        ));

        // The Agent's X-Wing key pair (fixed seed: deterministic envelopes;
        // the tests seal to its public half via seal_for_fixture).
        let seed = [seed_byte; 32];
        let private = crate::hybridkem::PrivateKey::from_seed(&seed).expect("test seed parses");

        // The spec and the lease that commits to it. Every lease here commits to the same spec.
        let spec = {
            // The pinned serialization's payload must scan as proto3 (a valid
            // top-level field), and the lease commits to its v2 hash.
            let mut spec = vec![0xa5u8; 32];
            spec.extend_from_slice(&[0x0a, 0x04, b't', b'e', b's', b't']);
            spec
        };
        let mut lease = active_lease(account);
        lease.resource_hash = codec::spec_hash_v2(&spec);
        chain.storage.lock().unwrap().insert(
            codec::timestamp_now_storage_key(),
            1_700_000_000_000u64.to_le_bytes().to_vec(),
        );

        // One loopback mailbox per mode, per lease: a minimal HTTP/1.1 responder (the
        // request line's path decides nothing -- the mode does). Each mailbox
        // has its own mode channel, so a test can steer them independently
        // (the owner review's DoS tests: one mailbox mismatches or 410s while
        // another holds the correct envelope).
        let mut all_senders = Vec::with_capacity(leases.len());
        let mut mailbox_handles = Vec::new();
        for (lease_id, modes) in leases {
            assert!(
                !modes.is_empty() && modes.len() <= 2,
                "the on-chain DeliveryLocators bound is 2 (the codec refuses more)"
            );
            let mut mode_senders = Vec::with_capacity(modes.len());
            let mut mailbox_urls = Vec::with_capacity(modes.len());
            for mode in modes {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind mailbox");
                let addr = listener.local_addr().expect("mailbox addr");
                mailbox_urls.push(format!("http://{addr}"));
                let (mode_tx, mode_rx) = tokio::sync::watch::channel(mode);
                mode_senders.push(mode_tx);
                mailbox_handles.push(tokio::spawn(async move {
                    let mut mode_rx = mode_rx;
                    loop {
                        let Ok((mut socket, _)) = listener.accept().await else {
                            return;
                        };
                        let mode = mode_rx.borrow_and_update().clone();
                        tokio::spawn(async move {
                            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                            let mut buf = vec![0u8; 4096];
                            let read = socket.read(&mut buf).await.unwrap_or(0);
                            let request = String::from_utf8_lossy(&buf[..read]).to_string();
                            let (status, body): (&str, Vec<u8>) = match mode {
                                MailboxMode::Envelope(envelope) => ("200 OK", envelope),
                                MailboxMode::NotFound => ("404 Not Found", Vec::new()),
                                MailboxMode::Gone => ("410 Gone", Vec::new()),
                            };
                            let mut response = format!(
                                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                            .into_bytes();
                            response.extend_from_slice(&body);
                            let _ = socket.write_all(&response).await;
                            let _ = socket.shutdown().await;
                            tracing::debug!(%request, "loopback mailbox answered");
                        });
                    }
                }));
            }
            all_senders.push(mode_senders);

            // The lease + its scheduled record + the on-chain delivery locators pointing at its
            // mailboxes (the tenant named them in schedule_workload; the codec's bound is 2).
            chain.with_lease(lease_id, &lease);
            chain.with_scheduled(lease_id, &scheduled_record(account, 90));
            let mut locator_value = codec::compact_encode(mailbox_urls.len() as u64);
            for url in &mailbox_urls {
                let mut locator = [0u8; 128];
                locator[..url.len()].copy_from_slice(url.as_bytes());
                locator_value.extend_from_slice(&locator);
            }
            chain.storage.lock().unwrap().insert(
                codec::delivery_locators_storage_key(lease_id),
                locator_value,
            );
        }
        let mailbox = tokio::spawn(async move {
            for handle in mailbox_handles {
                let _ = handle.await;
            }
        });

        // The delivery component + the watcher wired to it.
        let handler = Arc::new(RecordingHandler {
            specs: Mutex::new(Vec::new()),
            fail: std::sync::atomic::AtomicBool::new(false),
            later: std::sync::atomic::AtomicBool::new(false),
        });
        let delivery = Arc::new(
            crate::delivery::SpecDelivery::with_options(
                Arc::clone(&chain) as Arc<dyn ChainVerifier>,
                private.clone(),
                Vec::new(),
                Arc::clone(&handler) as Arc<dyn crate::delivery::VerifiedSpecHandler>,
                crate::delivery::DeliveryOptions {
                    // The fixture's mailboxes are loopback test servers named
                    // as on-chain locators -- the dev/E2E opt-in's exact case
                    // (#300: strict-by-default refuses non-public on-chain
                    // locators; this fixture IS the documented dev/E2E
                    // scenario, and the per-dial warning still fires).
                    allow_non_public_locators_dev: true,
                    ..Default::default()
                },
            )
            .expect("delivery builds"),
        );
        let watcher = PullWatcher {
            verifier: Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            account,
            local_state: Arc::clone(&local_state),
            abandon: Arc::clone(&abandon),
            delivery: Some(delivery),
            actions: None,
            state: Mutex::new(WatcherState::default()),
        };
        (
            DeliveryFixture {
                chain,
                watcher,
                handler,
                seed,
                _mailbox: mailbox,
                _dirs: (dir, identity_dir),
            },
            all_senders,
        )
    }

    /// Seals `spec` to the fixture's Agent key under the chain's genesis
    /// (TestChain binds [0xaa; 32]) and the lease id -- the tenant's side of
    /// the flow, with the committed construction.
    #[allow(dead_code)]
    fn seal_for_fixture(fx: &DeliveryFixture, lease_id: u64, spec: &[u8]) -> Vec<u8> {
        let private = crate::hybridkem::PrivateKey::from_seed(&fx.seed).expect("test seed parses");
        let info = crate::hybridkem::envelope_info(&[0xaa; 32], lease_id);
        crate::hybridkem::seal(&private.public_key(), &info, spec).expect("seal with the test key")
    }

    fn delivery_spec_bytes() -> Vec<u8> {
        let mut spec = vec![0xa5u8; 32];
        spec.extend_from_slice(&[0x0a, 0x04, b't', b'e', b's', b't']);
        spec
    }

    /// PQ4: waits until the deploy task of `lease_id` has ended, so the hook has run.
    async fn until_settled(watcher: &PullWatcher, lease_id: u64) {
        for _ in 0..500 {
            let deploying = watcher
                .delivery
                .as_ref()
                .is_some_and(|delivery| delivery.is_deploying(lease_id));
            if !deploying {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the deploy task of lease {lease_id} did not end");
    }

    #[tokio::test]
    async fn a_delivered_and_verified_spec_deploys_through_the_hook() {
        let spec = delivery_spec_bytes();
        let envelope = {
            // Seal BEFORE the fixture exists: the fixture's seed is 0x11.
            let private = crate::hybridkem::PrivateKey::from_seed(&[0x11; 32]).expect("test seed");
            let info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_7);
            crate::hybridkem::seal(&private.public_key(), &info, &spec).expect("seal")
        };
        let (fx, _senders) = delivery_fixture(0x11, vec![MailboxMode::Envelope(envelope)]).await;

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.scheduled_seen, 1);
        assert_eq!(
            outcome.specs_delivered, 1,
            "the verified spec reached the hook"
        );
        assert_eq!(outcome.delivery_refused, 0);
        assert_eq!(
            outcome.abandon_enqueued, 0,
            "a delivered lease is never abandoned"
        );

        until_settled(&fx.watcher, LEASE_7).await;
        let specs = fx.handler.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].lease_id, LEASE_7);
        assert_eq!(
            specs[0].spec_bytes, spec,
            "the hook receives the exact committed bytes"
        );
        assert_eq!(specs[0].chain_now_ms, 1_700_000_000_000);
        assert_eq!(
            specs[0].head_number,
            fx.chain
                .finalized_number
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        assert_eq!(specs[0].scheduled.cpu, 1000);
    }

    /// ADR-044 Amendment 11: short of fees, an order is not fetched. It is once
    /// the account is funded, or abandoned at its timeout.
    #[tokio::test]
    async fn an_order_waits_while_the_account_cannot_pay_to_end_it() {
        let envelope = {
            let private = crate::hybridkem::PrivateKey::from_seed(&[0x44; 32]).expect("test seed");
            let info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_7);
            crate::hybridkem::seal(&private.public_key(), &info, &delivery_spec_bytes())
                .expect("seal")
        };
        let (fx, _senders) = delivery_fixture(0x44, vec![MailboxMode::Envelope(envelope)]).await;
        let short = agent_core::fees::NEW_ORDER_FEES - 1;
        let state = &fx.watcher.local_state;
        state.record_fees(short, Default::default()).expect("fees");
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 0);
        assert!(fx.handler.specs.lock().unwrap().is_empty());

        state.record_fees(1_000, Default::default()).expect("fees");
        // A pass reads the leases again at a new finalized head.
        fx.chain
            .finalized_number
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 1, "taken once funded");
        until_settled(&fx.watcher, LEASE_7).await;

        let (fx, _senders) = delivery_fixture(0x44, vec![MailboxMode::NotFound]).await;
        fx.watcher
            .local_state
            .record_fees(short, Default::default())
            .expect("fees");
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.abandon_enqueued, 1, "its capacity is released");
    }

    #[tokio::test]
    async fn a_mismatched_spec_is_refused_by_name_and_never_deployed() {
        // The AC's "mismatched spec refused": the envelope opens (right key,
        // right info) but its bytes' v2 hash does NOT match the finalized
        // lease's resource_hash -- the delivery component refuses it by name
        // and the hook never runs. The lease stays tracked; the timeout
        // remains the fail-closed path's owner.
        let wrong_spec = b"a spec that does not match the commitment".to_vec();
        let private = crate::hybridkem::PrivateKey::from_seed(&[0x22; 32]).expect("test seed");
        let info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_7);
        let envelope =
            crate::hybridkem::seal(&private.public_key(), &info, &wrong_spec).expect("seal");
        let (fx, _senders) = delivery_fixture(0x22, vec![MailboxMode::Envelope(envelope)]).await;

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            outcome.specs_delivered, 0,
            "a mismatched spec never deploys"
        );
        assert_eq!(
            outcome.delivery_refused, 1,
            "the refusal is named + counted"
        );
        assert_eq!(outcome.newly_awaiting_spec, 1, "the lease stays tracked");
        assert!(
            fx.handler.specs.lock().unwrap().is_empty(),
            "the hook never ran"
        );

        // And the fail-closed path still owns the timeout: past
        // DeploymentTimeout with no valid spec, the lease is abandoned.
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.abandon_enqueued, 1, "the timeout still abandons");
    }

    #[tokio::test]
    async fn a_withheld_spec_is_awaited_and_the_timeout_still_abandons() {
        // The AC's "withheld spec releases capacity": the mailbox 404s, the
        // watcher keeps awaiting, and past the DeploymentTimeout the
        // fail-closed abandonment fires exactly as Phase B merged.
        let (fx, _senders) = delivery_fixture(0x33, vec![MailboxMode::NotFound]).await;
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 0);
        assert_eq!(outcome.newly_awaiting_spec, 1, "still awaiting");
        assert_eq!(outcome.abandon_enqueued, 0, "too early to abandon");

        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            outcome.abandon_enqueued, 1,
            "the withheld spec fails closed"
        );
        assert!(fx.handler.specs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_envelope_for_another_lease_or_chain_is_refused_not_deployed() {
        // The replay protection, end to end through the watcher: an envelope
        // sealed for ANOTHER lease (different info) does not open under this
        // lease's info -- the delivery component logs the open failure, tries
        // the next locator (none), and nothing deploys.
        let spec = delivery_spec_bytes();
        let private = crate::hybridkem::PrivateKey::from_seed(&[0x44; 32]).expect("test seed");
        let wrong_info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_8); // lease 8, not 7
        let envelope =
            crate::hybridkem::seal(&private.public_key(), &wrong_info, &spec).expect("seal");
        let (fx, _senders) = delivery_fixture(0x44, vec![MailboxMode::Envelope(envelope)]).await;

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 0);
        assert!(fx.handler.specs.lock().unwrap().is_empty());
        // The lease is still tracked as awaiting (the open failure is not a
        // named refusal class -- it is "nothing usable at any locator").
        assert_eq!(outcome.newly_awaiting_spec, 1);
    }

    #[tokio::test]
    async fn a_hook_refusal_is_reported_and_the_lease_stays_tracked() {
        // The deploy-side refusal class (executor error, over-commitment,
        // check 4 …): the delivery component reports it as a named refusal,
        // the hook's own record stays empty, and the lease stays tracked --
        // the timeout remains the fail-closed path's owner.
        let spec = delivery_spec_bytes();
        let private = crate::hybridkem::PrivateKey::from_seed(&[0x55; 32]).expect("test seed");
        let info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_7);
        let envelope = crate::hybridkem::seal(&private.public_key(), &info, &spec).expect("seal");
        let (fx, _senders) = delivery_fixture(0x55, vec![MailboxMode::Envelope(envelope)]).await;
        fx.handler
            .fail
            .store(true, std::sync::atomic::Ordering::SeqCst);

        // PQ4: the spec is handed to the deploy task; the refusal is the task's, logged there.
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 1, "handed to the hook");
        until_settled(&fx.watcher, LEASE_7).await;
        assert!(fx.handler.specs.lock().unwrap().is_empty());

        // The hook recovering makes the next cycle deliver (the refusal is
        // per-attempt, not a latched state). PQ15: after a failed deploy the lease waits, so the
        // next cycle is still a backoff, and the retry comes once the first wait is over.
        fx.handler
            .fail
            .store(false, std::sync::atomic::Ordering::SeqCst);
        fx.chain
            .finalized_number
            .store(101, std::sync::atomic::Ordering::SeqCst);
        let early = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            early.specs_delivered, 0,
            "a failed lease waits before its next try"
        );
        tokio::time::sleep(crate::delivery::RETRY_FIRST + Duration::from_millis(200)).await;
        fx.chain
            .finalized_number
            .store(102, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 1, "the next cycle delivers");
        until_settled(&fx.watcher, LEASE_7).await;
        assert_eq!(fx.handler.specs.lock().unwrap().len(), 1);
    }

    /// PQ18: a "come back soon" refusal waits 5 s before its next try, and the refusal after
    /// that waits longer (a failure doubles its wait; the test above covers that).
    #[tokio::test]
    async fn a_come_back_soon_refusal_waits_five_seconds_then_longer() {
        let spec = delivery_spec_bytes();
        let private = crate::hybridkem::PrivateKey::from_seed(&[0x88; 32]).expect("test seed");
        let info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_7);
        let envelope = crate::hybridkem::seal(&private.public_key(), &info, &spec).expect("seal");
        let (fx, _senders) = delivery_fixture(0x88, vec![MailboxMode::Envelope(envelope)]).await;
        let short = crate::delivery::RETRY_FIRST + Duration::from_millis(200);

        fx.handler
            .later
            .store(true, std::sync::atomic::Ordering::SeqCst);
        fx.chain
            .finalized_number
            .store(101, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 1, "handed to the hook");
        until_settled(&fx.watcher, LEASE_7).await;

        // The first "come back soon" waits 5 s.
        fx.chain
            .finalized_number
            .store(102, std::sync::atomic::Ordering::SeqCst);
        let early = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            early.specs_delivered, 0,
            "the lease waits 5 s before its next try"
        );

        tokio::time::sleep(short).await;
        fx.chain
            .finalized_number
            .store(103, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 1, "the second try comes after 5 s");
        until_settled(&fx.watcher, LEASE_7).await;

        // The second "come back soon" waits longer: 5 s later it is still waiting.
        tokio::time::sleep(short).await;
        fx.chain
            .finalized_number
            .store(104, std::sync::atomic::Ordering::SeqCst);
        let waiting = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            waiting.specs_delivered, 0,
            "the second refusal waits longer than the first"
        );
        assert!(fx.handler.specs.lock().unwrap().is_empty());
    }

    /// PQ19: the scan's start follows the last lease handed off, across passes. Lease 7 has its
    /// envelope; lease 8 has none yet. Pass 1 hands lease 7 off (the hook refuses "come back
    /// soon", so 7 waits 5 s), and the start must then be 7, not 8: 8 was read but not handed off.
    /// Pass 2 starts after 7, so 8 goes first and 7 is handed off last. With the old code the start
    /// moved on every lease read, so pass 1 ended at 8 and the check below fails.
    #[tokio::test]
    async fn the_scan_start_follows_the_last_hand_off_across_passes() {
        let spec = delivery_spec_bytes();
        let private = crate::hybridkem::PrivateKey::from_seed(&[0x99; 32]).expect("test seed");
        let seal_for = |lease_id: u64| {
            let info = crate::hybridkem::envelope_info(&[0xaa; 32], lease_id);
            crate::hybridkem::seal(&private.public_key(), &info, &spec).expect("seal")
        };
        let (fx, senders) = delivery_fixture_for_leases(
            0x99,
            vec![
                (LEASE_7, vec![MailboxMode::Envelope(seal_for(LEASE_7))]),
                (LEASE_8, vec![MailboxMode::NotFound]),
            ],
        )
        .await;

        // Pass 1: lease 7 is handed off and refused "come back soon"; lease 8 has nothing yet.
        fx.handler
            .later
            .store(true, std::sync::atomic::Ordering::SeqCst);
        fx.chain
            .finalized_number
            .store(101, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 1, "pass 1 hands off lease 7 only");
        until_settled(&fx.watcher, LEASE_7).await;
        assert_eq!(
            fx.watcher.lock_state().last_scheduled_served,
            Some(LEASE_7),
            "pass 1 ends at its last hand-off, not at the last lease it read"
        );

        // Pass 2, once lease 7's 5 s wait is over and lease 8's envelope has arrived.
        tokio::time::sleep(crate::delivery::RETRY_FIRST + Duration::from_millis(200)).await;
        fx.handler
            .later
            .store(false, std::sync::atomic::Ordering::SeqCst);
        senders[1][0]
            .send(MailboxMode::Envelope(seal_for(LEASE_8)))
            .expect("mailbox mode channel live");
        fx.chain
            .finalized_number
            .store(102, std::sync::atomic::Ordering::SeqCst);
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 2, "pass 2 hands off both leases");
        until_settled(&fx.watcher, LEASE_7).await;
        until_settled(&fx.watcher, LEASE_8).await;
        assert_eq!(
            fx.watcher.lock_state().last_scheduled_served,
            Some(LEASE_7),
            "pass 2 began after lease 7, so lease 8 went first and lease 7 was handed off last"
        );
    }

    #[tokio::test]
    async fn a_gone_mailbox_is_a_per_mailbox_nothing_not_a_lease_wide_stop() {
        // ADR-045 §4/§6: the mailbox deletes the envelope when the lease is
        // confirmed or terminal; its 410 answer is a PER-MAILBOX "nothing
        // here" (the owner review's second veto): with no other candidate,
        // the attempt is `Nothing` (the withholding state the timeout owns)
        // and nothing deploys. The lease-LEVEL decision (confirmed/terminal)
        // belongs to the chain, read by the watcher's state guard -- not to
        // any mailbox's answer.
        let (fx, senders) = delivery_fixture(0x66, vec![MailboxMode::NotFound]).await;
        senders[0]
            .send(MailboxMode::Gone)
            .expect("mailbox mode channel live");

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 0);
        assert!(fx.handler.specs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_attacker_sealed_envelope_at_one_locator_does_not_veto_the_next() {
        // The owner review's blocking DoS, test (a): HPKE base mode is
        // unauthenticated -- anyone can seal ANY spec_bytes to the
        // provider's on-chain key under the public info, and the mailbox
        // accepts first-write-wins from anyone. Locator 1 holds an
        // attacker-sealed envelope (valid HPKE under the correct key + info,
        // WRONG spec bytes -> the commitment check mismatches); locator 2
        // holds the tenant's correct envelope. The mismatch must NOT veto
        // locator 2: the spec is DELIVERED (the loop moves to the next
        // candidate, the correct envelope opens + matches, the hook runs).
        let spec = delivery_spec_bytes();
        let attacker_spec = b"an attacker-chosen spec, sealed under the public info".to_vec();
        let (fx, senders) =
            delivery_fixture(0x77, vec![MailboxMode::NotFound, MailboxMode::NotFound]).await;
        // Locator 1 (senders[0]): the attacker's envelope -- sealed by the
        // ATTACKER (anyone with the public key + info), valid HPKE, wrong
        // spec. Locator 2 (senders[1]): the tenant's correct envelope.
        let attacker_private =
            crate::hybridkem::PrivateKey::from_seed(&[0x77; 32]).expect("test seed parses");
        let info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_7);
        let attacker_envelope =
            crate::hybridkem::seal(&attacker_private.public_key(), &info, &attacker_spec)
                .expect("attacker seal");
        let correct_envelope = seal_for_fixture(&fx, LEASE_7, &spec);
        senders[0]
            .send(MailboxMode::Envelope(attacker_envelope))
            .expect("mailbox 1 mode channel live");
        senders[1]
            .send(MailboxMode::Envelope(correct_envelope))
            .expect("mailbox 2 mode channel live");

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            outcome.specs_delivered, 1,
            "the correct envelope at locator 2 must still be read despite locator 1's \
             attacker-sealed mismatch (the no-veto loop)"
        );
        assert_eq!(
            outcome.delivery_refused, 0,
            "a mismatch at one candidate is not a refusal"
        );
        until_settled(&fx.watcher, LEASE_7).await;
        let specs = fx.handler.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].spec_bytes, spec,
            "the hook must receive the CORRECT spec (locator 2's), never the attacker's"
        );
    }

    #[tokio::test]
    async fn a_gone_mailbox_does_not_veto_another_that_holds_the_envelope() {
        // The owner review's blocking DoS, test (b): one mailbox answers 410
        // (hostile or buggy), another holds the correct envelope -- the spec
        // is DELIVERED (the 410 is a per-mailbox "nothing here", never a
        // lease-wide stop).
        let spec = delivery_spec_bytes();
        let (fx, senders) =
            delivery_fixture(0x88, vec![MailboxMode::Gone, MailboxMode::NotFound]).await;
        let correct_envelope = seal_for_fixture(&fx, LEASE_7, &spec);
        senders[1]
            .send(MailboxMode::Envelope(correct_envelope))
            .expect("mailbox 2 mode channel live");
        // Mailbox 1 stays Gone (its constructor mode).

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(
            outcome.specs_delivered, 1,
            "the 410 at mailbox 1 must not suppress mailbox 2's correct envelope"
        );
        until_settled(&fx.watcher, LEASE_7).await;
        let specs = fx.handler.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].spec_bytes, spec);
    }

    #[tokio::test]
    async fn a_mismatch_everywhere_refuses_with_the_per_candidate_list() {
        // The owner review's audit requirement: when NO candidate delivers a
        // matching spec and at least one mismatched, the outcome is a named
        // Refused listing EVERY candidate's failure. Here: locator 1 holds
        // an attacker-sealed mismatch, locator 2 holds a foreign envelope
        // that fails to open (sealed to another key) -- both failures are
        // listed, nothing deploys, and the lease stays tracked (the timeout
        // still abandons it).
        let (fx, senders) =
            delivery_fixture(0x99, vec![MailboxMode::NotFound, MailboxMode::NotFound]).await;
        let attacker_private =
            crate::hybridkem::PrivateKey::from_seed(&[0x99; 32]).expect("test seed parses");
        let info = crate::hybridkem::envelope_info(&[0xaa; 32], LEASE_7);
        let attacker_envelope = crate::hybridkem::seal(
            &attacker_private.public_key(),
            &info,
            b"attacker spec, wrong hash",
        )
        .expect("attacker seal");
        // A foreign envelope: sealed to ANOTHER key under the same info --
        // it fails to open at this locator.
        let foreign_private =
            crate::hybridkem::PrivateKey::from_seed(&[0x9a; 32]).expect("foreign seed");
        let foreign_envelope =
            crate::hybridkem::seal(&foreign_private.public_key(), &info, b"foreign spec")
                .expect("foreign seal");
        senders[0]
            .send(MailboxMode::Envelope(attacker_envelope))
            .expect("mailbox 1 mode channel live");
        senders[1]
            .send(MailboxMode::Envelope(foreign_envelope))
            .expect("mailbox 2 mode channel live");

        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.specs_delivered, 0);
        // The refusal is named + enumerated (the watcher counts it; the hook
        // never runs).
        assert_eq!(outcome.delivery_refused, 1);
        assert!(fx.handler.specs.lock().unwrap().is_empty());

        // The lease stays tracked: past the DeploymentTimeout the timeout
        // still abandons it (fail closed, unchanged).
        fx.chain.finalized_number.store(
            90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS),
            std::sync::atomic::Ordering::SeqCst,
        );
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert_eq!(outcome.abandon_enqueued, 1, "the timeout still abandons");
    }

    /// Panics on one name, refuses the others, and records what it was asked.
    struct PanickingResolver(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl crate::delivery::HostResolver for PanickingResolver {
        async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<std::net::IpAddr>, String> {
            self.0.lock().unwrap().push(host.to_string());
            assert_ne!(host, "panics.example", "the panic of this test");
            Err("no such host".into())
        }
    }

    #[tokio::test]
    async fn a_panic_in_one_lease_stops_neither_the_watcher_nor_the_other_leases() {
        let mut fx = fixture(0x18);
        for (lease_id, host) in [(LEASE_7, "panics.example"), (LEASE_8, "other.example")] {
            let mut lease = active_lease(fx.account);
            lease.state = LeaseState::Created;
            fx.chain.with_lease(lease_id, &lease);
            fx.chain
                .with_scheduled(lease_id, &scheduled_record(fx.account, 90));
            let mut value = codec::compact_encode(1);
            let mut locator = [0u8; 128];
            let url = format!("http://{host}");
            locator[..url.len()].copy_from_slice(url.as_bytes());
            value.extend_from_slice(&locator);
            fx.chain
                .storage
                .lock()
                .unwrap()
                .insert(codec::delivery_locators_storage_key(lease_id), value);
        }
        let resolver = Arc::new(PanickingResolver(Mutex::new(Vec::new())));
        let delivery = crate::delivery::SpecDelivery::with_options(
            Arc::clone(&fx.chain) as Arc<dyn ChainVerifier>,
            crate::hybridkem::PrivateKey::from_seed(&[0x18; 32]).expect("test seed"),
            Vec::new(),
            Arc::new(KeptHandler {
                kept: Mutex::new(Vec::new()),
                abandoned: Mutex::new(Vec::new()),
            }),
            crate::delivery::DeliveryOptions {
                resolver: Some(Arc::clone(&resolver) as Arc<dyn crate::delivery::HostResolver>),
                ..Default::default()
            },
        )
        .expect("delivery");
        fx.watcher.delivery = Some(Arc::new(delivery));
        tokio::time::pause();
        let run = tokio::spawn(Arc::new(fx.watcher).run());
        tokio::time::sleep(WATCH_POLL_INTERVAL * 5).await;
        assert!(!run.is_finished(), "the watcher ended");
        run.abort();
        let asked = resolver.0.lock().unwrap().clone();
        let count = |name: &str| asked.iter().filter(|host| *host == name).count();
        assert_eq!(count("panics.example"), 1, "{asked:?}");
        assert!(count("other.example") >= 1, "{asked:?}");
    }

    /// IL7b: records what the sweep reports and what the delivery gives back.
    struct KeptHandler {
        kept: Mutex<Vec<u64>>,
        abandoned: Mutex<Vec<u64>>,
    }

    #[async_trait::async_trait]
    impl crate::delivery::VerifiedSpecHandler for KeptHandler {
        async fn on_verified_spec(
            &self,
            _verified: crate::delivery::VerifiedSpec,
        ) -> Result<(), crate::delivery::DeployRefusal> {
            Ok(())
        }
        async fn on_abandoned(&self, lease_id: u64) {
            self.abandoned.lock().unwrap().push(lease_id);
        }
        async fn kept_leases(&self) -> Vec<u64> {
            self.kept.lock().unwrap().clone()
        }
    }

    /// IL7b: a lease whose layers the delivery kept and that is gone from the chain (cancelled
    /// by its tenant: no ScheduledLeases record the watcher saw) gives them back, and a live
    /// lease keeps them. Without the sweep nothing calls the delivery for lease 9.
    #[tokio::test]
    async fn il7b_a_kept_lease_that_ended_by_another_way_gives_its_layers_back() {
        let mut fx = fixture(0x17);
        fx.chain.with_lease(10, &active_lease(fx.account));
        // Ended by its customer before it started: it stays Created, and its end is that block.
        let mut cancelled = active_lease(fx.account);
        (cancelled.state, cancelled.end) = (LeaseState::Created, 50);
        fx.chain.with_lease(11, &cancelled);
        cancelled.end = 51;
        fx.chain.with_lease(12, &cancelled);
        let handler = Arc::new(KeptHandler {
            kept: Mutex::new(vec![9, 10, 11, 12]),
            abandoned: Mutex::new(Vec::new()),
        });
        let private = crate::hybridkem::PrivateKey::from_seed(&[0x17; 32]).expect("test seed");
        let delivery = Arc::new(
            crate::delivery::SpecDelivery::with_options(
                Arc::clone(&fx.chain) as Arc<dyn ChainVerifier>,
                private,
                Vec::new(),
                Arc::clone(&handler) as Arc<dyn crate::delivery::VerifiedSpecHandler>,
                crate::delivery::DeliveryOptions::default(),
            )
            .expect("delivery"),
        );
        fx.watcher.delivery = Some(delivery);
        fx.watcher.sweep_kept_layers(50).await;
        // The release is spawned; give it a moment to run.
        for _ in 0..50 {
            if handler.abandoned.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut released = handler.abandoned.lock().unwrap().clone();
        released.sort_unstable();
        assert_eq!(released, vec![9, 11]);
    }
}
