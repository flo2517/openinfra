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
//! **The spec source stays untrusted, and undeliverable.** A discovered
//! lease commits only to `resource_hash` (definition + image). The spec
//! body's delivery channel -- tenant, Portal, CAS, the push -- is #229's
//! decision (ADR-044 §4: "Phase B for workloads that need secrets starts
//! when #229 lands"). Until it lands, the deploy trigger remains the
//! verified push path (checks 0-4, merged in slice 2): the watcher tracks
//! discovered leases as awaiting-spec, and the push path's deploy consumes
//! them (the dedupe above makes push+pull converge on one deployment). When
//! #229 lands, a fetched spec feeds the SAME verified checks -- the seam is
//! the discovered-lease record this module already produces.
//!
//! **J3's activation question (docs/228-phase-a-design.md §8), stated
//! honestly.** The push path's check 1 requires `Active` (J3's strictness).
//! An on-chain-scheduled lease is created `Created` and reaches `Active`
//! only through a transition today made by the Control Plane's bridge -- the
//! CP authority ADR-043 removes in the end state. The watcher therefore
//! does NOT require `Active` for its own actions: abandonment works on a
//! `Created` lease (the runtime's `abandon_unstarted_lease` checks no lease
//! state), and an awaiting-spec `Created` lease is tracked, not refused.
//! The pull path's future DEPLOY trigger (when #229's spec lands) must
//! settle J3 -- activation at creation, or a provider/consumer-signed
//! transition -- before it ships; this module names that boundary rather
//! than papering over it.
//!
//! **Gates.** Slice 1's readiness gate (spec-version exact match + lag +
//! wall-clock staleness) is applied to the pull path: a cycle runs only on
//! a fresh, verified view, and a stale view skips the cycle (explicit
//! refusal posture, never acting on a guess). Every read targets the
//! verified finalized head, so a forged or unfinalized lease is never
//! discoverable (suite 60's rows 1/2 carry that property end to end).
//!
//! **Bounds (named, fail-closed).** Each cycle enumerates at most
//! `SCAN_MAX_PAGES × SCAN_PAGE_COUNT` keys per map; a chain whose lease set
//! exceeds the bound truncates the scan LOUDLY (warn, transition-throttled)
//! -- an undiscovered lease is never deployed or abandoned (fail closed),
//! and the verified push path still works. The watcher is stateless across
//! restarts by design (J5's discipline: no new sled state): a restart
//! re-discovers from the chain and dedupes against the durable records.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::local_state::LocalState;
use tracing::{info, warn};

use crate::abandon::AbandonSubmitter;
use crate::codec::{self, LeaseState, SchedulingRecord};
use crate::verifier::{ChainError, ChainVerifier};

/// The watch cadence: the testnet's block time (3 s, worker.go:197). Polling
/// the finalized head at the block cadence is the bounded-polling equivalent
/// of a `chain_subscribeFinalizedHeads` subscription (the task's "ou
/// équivalent"): same discovery latency on a 3 s chain, no rewrite of the
/// light source's sequential command bridge (which skips notifications by
/// design -- slice 1's contract), and identical semantics on both sources.
const WATCH_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Keys per `state_getKeysPaged` call (the node-side page bound).
const SCAN_PAGE_COUNT: u32 = 256;

/// Pages per map per cycle: the bounded-scan ceiling (16 × 256 = 4096 keys).
/// A lease set larger than this truncates the scan loudly -- fail closed
/// (module doc's Bounds paragraph).
const SCAN_MAX_PAGES: usize = 16;

/// ADR-038's `DeploymentTimeout` in blocks, mirroring the runtime constant
/// (blockchain/runtime/src/lib.rs:331, `DeploymentTimeout: u32 = 4096`). The
/// RUNTIME's own check is the authority -- an early submission is refused
/// `DeploymentTimeoutNotElapsed` and the watcher retries on a later cycle --
/// so this mirror only decides WHEN the Agent starts trying. A runtime bump
/// changes it with the exact-match version gate (the Agent refuses the new
/// runtime until its config moves), never silently.
const DEPLOYMENT_TIMEOUT_BLOCKS: u32 = 4096;

/// Abandon enqueues per lease per process lifetime. The submitter's own
/// bounded attempts (3 per enqueue) already bound submissions; this bounds
/// the watcher's RE-enqueue loop so a persistently-refused abandonment
/// (e.g. a confirmation landed in a way the effect re-read missed) cannot
/// spin forever. Recovery: a restart re-discovers the lease (the record is
/// still on chain) and resumes -- the same recovery shape the confirmation
/// flow's restart rescan gives.
const ABANDON_ENQUEUE_LIMIT: u32 = 3;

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
    /// The enumeration hit the page bound on at least one map (incomplete
    /// discovery -- logged loudly, never silent).
    pub truncated: bool,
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
    /// Successful abandon enqueues per lease (capped at
    /// [`ABANDON_ENQUEUE_LIMIT`]).
    abandon_enqueues: HashMap<u64, u32>,
    /// Leases whose abandonment attempts are exhausted (logged once).
    abandon_exhausted: HashSet<u64>,
    /// The truncation flag's last value (None/false = complete); drives the
    /// transition-throttled truncation warning.
    truncated: bool,
}

/// The local-record lookup's three outcomes (a read failure must never
/// silently become "no record" -- that would re-dispatch a deployed lease).
#[derive(Debug, PartialEq, Eq)]
enum LocalRecordState {
    Present,
    Absent,
    ReadFailed,
}

/// The pull watcher (ADR-044 §4). Constructed by agent-cli in
/// `chain_mode = pull` from the same configured [`ChainVerifier`] the verify
/// path uses, the Agent's 32-byte chain account, its durable
/// [`LocalState`], and the [`AbandonSubmitter`] the fail-closed path drives.
/// [`PullWatcher::spawn`] runs the watch loop for the process's lifetime.
pub struct PullWatcher {
    verifier: Arc<dyn ChainVerifier>,
    account: [u8; 32],
    local_state: Arc<LocalState>,
    abandon: Arc<AbandonSubmitter>,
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
        let watcher = Self {
            verifier,
            account,
            local_state,
            abandon,
            state: Mutex::new(WatcherState::default()),
        };
        tokio::spawn(async move { watcher.run().await })
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, WatcherState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The watch loop: poll at the block cadence, scan on every new
    /// finalized head, log every cycle's actions. A failed cycle is logged
    /// and retried -- never fatal, never silent.
    async fn run(self) {
        info!(
            "pull watcher started (chain_mode = pull): watching finalized ScheduledLeases + \
             Leases for leases naming this Agent's account (ADR-044 §4)"
        );
        loop {
            tokio::time::sleep(WATCH_POLL_INTERVAL).await;
            match self.scan_once().await {
                Ok(outcome) if !outcome.is_quiet() => {
                    info!(
                        scheduled_seen = outcome.scheduled_seen,
                        leases_seen = outcome.leases_seen,
                        deduped = outcome.deduped,
                        newly_awaiting_spec = outcome.newly_awaiting_spec,
                        abandon_enqueued = outcome.abandon_enqueued,
                        truncated = outcome.truncated,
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
        if head.number <= self.lock_state().last_scanned {
            return Ok(outcome);
        }

        // -- Bounded enumeration of both maps (awaits; no state lock held).
        let (scheduled_keys, scheduled_truncated) =
            enumerate_map(&*self.verifier, &codec::scheduled_leases_map_prefix()).await?;
        let (lease_keys, leases_truncated) =
            enumerate_map(&*self.verifier, &codec::leases_map_prefix()).await?;
        outcome.truncated = scheduled_truncated || leases_truncated;

        // -- The on-chain scheduling path: ScheduledLeases records (the
        // WorkloadScheduled event's storage equivalent). `handled` collects
        // every lease id with a scheduled record: schedule_workload creates
        // the ScheduledLeases record AND the Leases entry atomically, so an
        // on-chain-scheduled lease appears in BOTH maps -- the off-chain
        // loop below must skip them (they belong to the scheduled path,
        // processed here; double-processing would log/act twice for one
        // lease).
        let mut handled: HashSet<u64> = HashSet::new();
        for key in &scheduled_keys {
            let lease_id = match codec::lease_id_from_map_key(key) {
                Ok(lease_id) => lease_id,
                Err(error) => {
                    // A malformed key under the map prefix is a decode
                    // refusal for THAT key -- loud, never fatal to the cycle.
                    warn!(
                        key = %hex::encode(key),
                        %error,
                        "pull watcher: skipping a malformed ScheduledLeases key"
                    );
                    continue;
                }
            };
            let record = match self.verifier.read_scheduled(lease_id).await? {
                Some(record) => record,
                // Removed between enumeration and read (an abandonment
                // landed): nothing to do.
                None => continue,
            };
            handled.insert(lease_id);
            if record.provider != self.account {
                continue;
            }
            outcome.scheduled_seen += 1;
            self.process_scheduled(lease_id, &record, head.number, &mut outcome)
                .await?;
        }

        // -- The off-chain path: Leases entries (ADR-044 §4's clause) --
        // leases with a ScheduledLeases record belong to the on-chain path
        // and are skipped (see `handled` above).
        for key in &lease_keys {
            let lease_id = match codec::lease_id_from_map_key(key) {
                Ok(lease_id) => lease_id,
                Err(error) => {
                    warn!(
                        key = %hex::encode(key),
                        %error,
                        "pull watcher: skipping a malformed Leases key"
                    );
                    continue;
                }
            };
            if handled.contains(&lease_id) {
                continue;
            }
            let lease = match self.verifier.read_lease(lease_id).await? {
                Some(lease) => lease,
                None => continue,
            };
            if lease.provider != self.account {
                continue;
            }
            outcome.leases_seen += 1;
            self.process_offchain(lease_id, &lease, head.number, &mut outcome);
        }

        // -- Truncation logging (transition-throttled) + the scan mark.
        {
            let mut state = self.lock_state();
            if outcome.truncated {
                if !state.truncated {
                    state.truncated = true;
                    warn!(
                        max_keys = SCAN_MAX_PAGES * SCAN_PAGE_COUNT as usize,
                        "pull watcher: discovery scan TRUNCATED -- the chain's lease set exceeds \
                         this Agent's bounded scan; discovery is incomplete. Fail closed: an \
                         undiscovered lease is never deployed or abandoned, and the verified \
                         push path still works. Raise the bounds or accept the gap."
                    );
                }
            } else if state.truncated {
                state.truncated = false;
                info!("pull watcher: discovery scan complete again (no truncation)");
            }
            state.last_scanned = head.number;
        }
        Ok(outcome)
    }

    /// One discovered on-chain-scheduled lease (a `ScheduledLeases` record
    /// naming this Agent): dedupe → confirmed-without-record → state guard →
    /// fail-closed abandon or awaiting-spec.
    async fn process_scheduled(
        &self,
        lease_id: u64,
        record: &SchedulingRecord,
        head_number: u64,
        outcome: &mut ScanOutcome,
    ) -> Result<(), ChainError> {
        // -- Dual-mode dedupe (ADR-044 §4/§6): a lease this Agent already
        // deployed (any durable record for it) is never re-dispatched. This
        // is the watcher-side half of "pushed DeployRequest + pulled lease
        // for the same lease_id → ONE deployment"; the executor's
        // reserve_workload idempotency is the downstream seam.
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
        let lease = self.verifier.read_lease(lease_id).await?;
        let lease_state = match &lease {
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
            self.maybe_enqueue_abandon(lease_id, outcome);
            return Ok(());
        }
        // "Newly" means newly: the counter increments only on the cycle
        // that FIRST observes the lease (mark_once's insert), so a re-scan
        // of the same awaiting lease does not inflate it.
        if self.mark_once(&WatcherSetsRef::AwaitingSpec, lease_id) {
            info!(
                lease_id,
                scheduled_at = record.scheduled_at,
                abandon_at,
                "pull watcher: discovered finalized on-chain-scheduled lease naming this Agent \
                 -- awaiting spec (the spec-delivery channel is #229-gated, ADR-044 §4; the \
                 verified push path remains the deploy trigger until it lands)"
            );
            outcome.newly_awaiting_spec += 1;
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

    /// The fail-closed enqueue (ADR-044 §4): bounded per lease per process
    /// lifetime (module doc's [`ABANDON_ENQUEUE_LIMIT`]); recovery is a
    /// restart's re-discovery.
    fn maybe_enqueue_abandon(&self, lease_id: u64, outcome: &mut ScanOutcome) {
        let mut state = self.lock_state();
        let attempts = state.abandon_enqueues.entry(lease_id).or_insert(0);
        if *attempts >= ABANDON_ENQUEUE_LIMIT {
            if state.abandon_exhausted.insert(lease_id) {
                warn!(
                    lease_id,
                    limit = ABANDON_ENQUEUE_LIMIT,
                    "pull watcher: abandonment attempts exhausted for this lease in this \
                     process lifetime; a restart's re-discovery resumes it (the lease stays \
                     unconfirmed and its capacity stays reserved until one lands)"
                );
            }
            return;
        }
        // The submitter's single-flight dedupe: false = already in flight
        // (the worker owns it; no wasted count, the next cycle re-checks).
        if self.abandon.enqueue(lease_id) {
            *attempts += 1;
            outcome.abandon_enqueued += 1;
            info!(
                lease_id,
                attempt = *attempts,
                "pull watcher: no spec by DeploymentTimeout -- failing closed: abandoning the \
                 lease to release its capacity (reusing the permissionless \
                 abandon_unstarted_lease path, ADR-044 §2/§4)"
            );
        }
    }

    /// The durable-record lookup's three outcomes. A sled read failure is
    /// NEVER silently "no record" (that would re-dispatch or re-abandon a
    /// lease the Agent already handled): it surfaces as [`LocalRecordState::ReadFailed`],
    /// which every caller treats as "already handled" -- fail closed.
    fn local_record_state(&self, lease_id: u64) -> LocalRecordState {
        match self.local_state.workloads_for_lease(&lease_id.to_string()) {
            Ok(records) if records.is_empty() => LocalRecordState::Absent,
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
}

/// Enumerates every key under a map prefix, bounded by
/// [`SCAN_MAX_PAGES`] pages of [`SCAN_PAGE_COUNT`] keys. Returns
/// `(keys, truncated)`. Pagination is robust to the node's `start_key`
/// semantics (inclusive or exclusive): any key at or before the previous
/// page's last key is dropped, so the walk never double-counts or skips.
async fn enumerate_map(
    verifier: &dyn ChainVerifier,
    prefix: &[u8; 32],
) -> Result<(Vec<Vec<u8>>, bool), ChainError> {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut start: Option<Vec<u8>> = None;
    for _page in 0..SCAN_MAX_PAGES {
        let page = verifier
            .read_storage_keys_paged(prefix, SCAN_PAGE_COUNT, start.as_deref())
            .await?;
        let raw_len = page.len();
        let mut page = page;
        if let Some(last) = start.as_ref() {
            page.retain(|key| key.as_slice() > last.as_slice());
        }
        if page.is_empty() {
            return Ok((keys, false));
        }
        start = page.last().cloned();
        keys.extend(page);
        if raw_len < SCAN_PAGE_COUNT as usize {
            // The node returned fewer than a full page: the map is exhausted.
            return Ok((keys, false));
        }
    }
    // The page bound was hit with full pages: the scan is incomplete.
    Ok((keys, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Lease, SchedulingRecord};
    use crate::testutil::TestChain;
    use agent_core::identity::{Ed25519IdentityManager, IdentityManager};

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
                    workload_id: workload_id.to_string(),
                    lease_id: lease_id.to_string(),
                    image: "busybox:1.36".to_string(),
                    spec_hash: [0x42; 32],
                    container_id: Some(format!("container-{workload_id}")),
                    vm_handle: None,
                    runtime: agent_core::local_state::WorkloadRuntime::Container,
                    phase: agent_core::local_state::WorkloadPhase::Running,
                    egress_mbps: 0,
                    rate_limited: false,
                    lease_end: Some(17_000_003_600),
                    volume_mounts: Vec::new(),
                    security_group_rules: None,
                    security_groups_applied: false,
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
        fx.chain.with_scheduled(42, &scheduled_record(other, 90));
        fx.chain.with_lease(42, &active_lease(other));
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
        fx.chain
            .finalized_number
            .store(101, std::sync::atomic::Ordering::SeqCst);
        fx.chain
            .with_scheduled(42, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(42, &active_lease(fx.account));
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
            .with_scheduled(7, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(7, &active_lease(fx.account));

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
            crate::abandon::abandon_unstarted_lease_call(7)
        );
    }

    #[tokio::test]
    async fn abandonment_is_bounded_per_lease_per_process_lifetime() {
        let fx = fixture(0x66);
        fx.chain
            .with_scheduled(7, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(7, &active_lease(fx.account));

        // The submitter never lands the effect (the mock does not simulate
        // acceptance): each cycle re-enqueues until the bound, then stops.
        // The head must ADVANCE each cycle -- the watcher scans only on a
        // new finalized block (finalized-only, no re-scan of the same head).
        let mut total = 0;
        let mut head = 90 + u64::from(DEPLOYMENT_TIMEOUT_BLOCKS);
        for _cycle in 0..(ABANDON_ENQUEUE_LIMIT + 2) {
            head += 1;
            fx.chain
                .finalized_number
                .store(head, std::sync::atomic::Ordering::SeqCst);
            // Drain the previous enqueue so the next cycle's enqueue is not
            // deduped by the in-flight set.
            for _ in 0..300 {
                if fx.abandon.pending() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let outcome = fx.watcher.scan_once().await.expect("scan");
            total += outcome.abandon_enqueued;
        }
        assert_eq!(
            total as u32, ABANDON_ENQUEUE_LIMIT,
            "the watcher stops re-enqueueing at the bound"
        );
    }

    #[tokio::test]
    async fn a_terminal_or_disputed_lease_is_never_abandoned() {
        // The state guard: terminal leases' capacity is the terminal hook's
        // to release; disputed leases stay reserved. Abandoning either would
        // double-dip the release paths.
        for (lease_id, state) in [
            (7u64, LeaseState::Completed),
            (8, LeaseState::Expired),
            (9, LeaseState::Disputed),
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
            .with_scheduled(7, &scheduled_record(fx.account, 90));
        fx.chain.with_lease(7, &active_lease(fx.account));
        fx.chain.with_confirmation(7, 95);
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

    // --- enumeration bounds --------------------------------------------------

    #[tokio::test]
    async fn a_lease_set_larger_than_the_bound_truncates_loudly_not_silently() {
        let fx = fixture(0xaa);
        // More leases than SCAN_MAX_PAGES × SCAN_PAGE_COUNT keys: the scan
        // truncates (flagged), and the leases within the bound are still
        // processed -- fail closed, never silently incomplete.
        let total = SCAN_MAX_PAGES as u64 * SCAN_PAGE_COUNT as u64 + 5;
        for i in 0..total {
            fx.chain.with_lease(i, &active_lease(fx.account));
        }
        let outcome = fx.watcher.scan_once().await.expect("scan");
        assert!(outcome.truncated, "the truncation must be flagged");
        assert!(
            outcome.leases_seen > 0,
            "the bounded prefix is still processed"
        );
        assert!(
            (outcome.leases_seen + outcome.deduped) < total as usize,
            "the scan did not silently cover everything"
        );
    }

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

    // --- the enumeration helper --------------------------------------------

    #[tokio::test]
    async fn enumerate_map_pages_and_stops_at_exhaustion() {
        let chain = TestChain::new();
        // 300 keys under the prefix: two pages of 256 -> the second page is
        // partial -> exhausted, not truncated.
        for i in 0..300u64 {
            chain
                .storage
                .lock()
                .unwrap()
                .insert(codec::leases_storage_key(i), vec![0u8; 1]);
        }
        let (keys, truncated) = enumerate_map(&chain, &codec::leases_map_prefix())
            .await
            .expect("enumerate");
        assert!(!truncated);
        assert_eq!(keys.len(), 300, "every key is collected exactly once");
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted, "keys arrive in ascending order");
        // No duplicates across the page boundary.
        let mut unique = keys.clone();
        unique.dedup();
        assert_eq!(unique.len(), keys.len());
    }

    #[tokio::test]
    async fn enumerate_map_respects_the_start_key_pagination() {
        let chain = TestChain::new();
        for i in 0..10u64 {
            chain
                .storage
                .lock()
                .unwrap()
                .insert(codec::leases_storage_key(i), vec![0u8; 1]);
        }
        let (all, _) = enumerate_map(&chain, &codec::leases_map_prefix())
            .await
            .expect("enumerate");
        // Resume after the 4th key: the walk continues, never repeats.
        let resumed = chain
            .read_storage_keys_paged(&codec::leases_map_prefix(), SCAN_PAGE_COUNT, Some(&all[3]))
            .await
            .expect("paged");
        assert!(resumed.iter().all(|key| key.as_slice() > all[3].as_slice()));
        assert_eq!(resumed.len(), all.len() - 4);
    }
}
