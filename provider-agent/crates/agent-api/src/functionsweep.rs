//! Keeps the function table in step with finalized lease state (ADR-061 Stage 1).
//!
//! Each pass reads every stored function's lease at the finalized head. A lease
//! that is Created or Active marks its function live, which is what lets calls
//! run. A lease that has ended for any reason (completed, expired, disputed, or
//! no longer on chain) removes its function from the table and the store at once.
//! A read that fails leaves the function as it is: the liveness bound in
//! agent-core refuses calls once the last live read is older than it.

use std::collections::BTreeMap;

use agent_chain::codec::LeaseState;
use agent_chain::verifier::ChainVerifier;
use agent_core::function_tie::{FunctionFetchError, FunctionImageFetch};
use agent_core::invocation_service::{FunctionDeclaration, FunctionRegistry, InvocationService};
use agent_core::local_state::LocalState;
use agent_core::TenantAccount;

/// What one pass did, for the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub live: Vec<u64>,
    pub removed: Vec<u64>,
    pub unreadable: Vec<u64>,
}

/// One pass at unix second `now`.
pub async fn sweep_once(
    service: &InvocationService,
    store: &LocalState,
    chain: &dyn ChainVerifier,
    now: u64,
) -> Result<SweepReport, String> {
    let stored = store
        .functions()
        .map_err(|error| format!("local state read failed: {error}"))?;
    let mut report = SweepReport::default();
    for function in stored {
        let lease_id = function.lease_id;
        match chain.read_lease(lease_id).await {
            Ok(Some(lease)) if matches!(lease.state, LeaseState::Created | LeaseState::Active) => {
                // FN18: a function not yet tied (a restored one waiting for its image) is not made live.
                if service.is_tied(lease_id) {
                    service.mark_live(lease_id, now);
                    report.live.push(lease_id);
                }
            }
            // The runtime never removes a lease: a missing one is a node that is behind, or another
            // chain, and says nothing about the end before the end the function was delivered with.
            Ok(None) if now < function.lease_end_unix => report.unreadable.push(lease_id),
            Ok(_) => {
                service.remove(lease_id);
                store
                    .remove_function(lease_id)
                    .map_err(|error| format!("removing lease {lease_id} failed: {error}"))?;
                store
                    .clear_function_refusal(lease_id)
                    .map_err(|error| format!("clearing lease {lease_id} failed: {error}"))?;
                report.removed.push(lease_id);
            }
            Err(_) => report.unreadable.push(lease_id),
        }
    }
    Ok(report)
}

/// A function waiting for its tenant's image: delivered (new) or restored after a restart
/// (ADR-077 I2). It is registered only once its image is fetched and pulled (FN7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTie {
    pub declaration: FunctionDeclaration,
    pub lease_end_unix: u64,
    /// Pulls that failed so far. A failed pull is retried after a growing wait.
    pub failed_pulls: u32,
    /// The earliest unix second of the next attempt.
    pub next_attempt_unix: u64,
    /// Fetches that answered NotYet so far. Each one waits longer, and the function is refused
    /// only once the deployment's own deadline (its lease's end) has passed (LY11).
    pub not_yet: u32,
    /// Passes deferred for a reason that is not about the image (FN19): each one waits longer.
    pub deferred: u32,
    /// The last NotYet reason logged for this function. A reason is logged when it changes, not
    /// on every pass, so a long wait is visible without flooding the log.
    pub last_not_yet_reason: Option<String>,
}

impl PendingTie {
    pub fn new(declaration: FunctionDeclaration, lease_end_unix: u64) -> Self {
        Self {
            declaration,
            lease_end_unix,
            failed_pulls: 0,
            next_attempt_unix: 0,
            not_yet: 0,
            deferred: 0,
            last_not_yet_reason: None,
        }
    }
}

/// LY11: the deployment's own deadline has passed when the lease's end has come, or when the
/// chain would abandon the unstarted lease (the watcher's rule: scheduled_at plus the deployment
/// timeout, in finalized blocks). A missing record or a failed chain read is not a passed deadline.
pub async fn start_deadline_passed(
    chain: &dyn ChainVerifier,
    lease_id: u64,
    lease_end_unix: u64,
    now: u64,
) -> bool {
    if now >= lease_end_unix {
        return true;
    }
    let Ok(scheduled) = chain.read_scheduled(lease_id).await else {
        return false;
    };
    // No record: the lease is not scheduled on chain. An ended lease is handled by its own path,
    // so this does not end the wait by itself.
    let Some(record) = scheduled else {
        return false;
    };
    // LY11b: a deployment already confirmed on chain is past its start. Only the lease's end
    // (checked above) can end its wait. A failed read keeps waiting.
    let Ok(confirmed_at) = chain.read_confirmation(lease_id).await else {
        return false;
    };
    if confirmed_at != 0 {
        return false;
    }
    let Ok(head) = chain.finalized_head().await else {
        return false;
    };
    let abandon_at =
        u64::from(record.scheduled_at) + u64::from(agent_chain::pull::DEPLOYMENT_TIMEOUT_BLOCKS);
    head.number >= abandon_at
}

/// How many functions are prepared (fetched and pulled) at once. At most one per tenant runs at a
/// time, so a slow image holds one slot and never the other tenants (FN10).
pub const FUNCTION_PREPARE_AT_ONCE: usize = 4;

/// A fetch that answers NotYet this many times refuses its function: the image never arrived (FN14).
pub const MAX_NOT_YET_TRIES: u32 = 72;

/// A pull that fails this many times refuses its function for good.
pub const MAX_FAILED_PULLS: u32 = 6;
/// The longest wait between two tries of a failed pull, in seconds.
pub const MAX_PULL_WAIT_SECS: u64 = 600;

/// The wait after the `failed`-th failed pull: 15 seconds, doubling, capped at ten minutes.
/// Records the NotYet reason of a function. Returns true when the reason differs from the last
/// one logged, so the caller logs it once per change.
pub fn note_not_yet_reason(pending: &mut PendingTie, reason: &str) -> bool {
    if pending.last_not_yet_reason.as_deref() == Some(reason) {
        return false;
    }
    pending.last_not_yet_reason = Some(reason.to_string());
    true
}

pub fn pull_wait_secs(failed: u32) -> u64 {
    15u64
        .saturating_mul(1u64 << failed.min(16))
        .min(MAX_PULL_WAIT_SECS)
}

/// Why a pull did not give the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullError {
    /// The daemon holds a different image under this reference: final, the function is refused.
    Mismatch(String),
    /// The pull failed or timed out: retried after a wait, and counted.
    Failed(String),
    /// The daemon or the mirror could not be reached: retried after a wait, and not counted (FN16).
    Unavailable(String),
}

/// Pulls a fetched function's serving reference into the Docker daemon and checks it (FN7).
#[async_trait::async_trait]
pub trait FunctionImagePull: Send + Sync {
    async fn pull(
        &self,
        tenant: TenantAccount,
        lease_id: u64,
        digest: &str,
    ) -> Result<(), PullError>;

    /// Removes the reference this pass pulled for a lease, once the lease is gone or refused (FN11b).
    /// A pull that never happened has nothing to remove.
    async fn forget(&self, _lease_id: u64) {}

    /// The leases whose pulled reference is still held, so the task can forget those no longer needed.
    fn held(&self) -> Vec<u64> {
        Vec::new()
    }
}

/// The pull used while no image layers mirror is configured: every pull fails. The fetch is
/// NotYet in that case, so a pull is never reached in production.
pub struct NotWiredPull;

#[async_trait::async_trait]
impl FunctionImagePull for NotWiredPull {
    async fn pull(
        &self,
        _tenant: TenantAccount,
        _lease_id: u64,
        _digest: &str,
    ) -> Result<(), PullError> {
        Err(PullError::Failed(
            "the image layers mirror is off".to_string(),
        ))
    }
}

/// Functions waiting for their image. A delivery adds one and wakes the pass at once. The pass
/// takes them all at the start of each round, and a newer entry for the same lease replaces it.
/// The sweep's view of the leases it holds: whether a lease is waiting or being prepared.
pub type SweepView = std::sync::Arc<dyn Fn(u64) -> bool + Send + Sync>;

#[derive(Default)]
pub struct PendingTies {
    queue: std::sync::Mutex<BTreeMap<u64, PendingTie>>,
    wake: tokio::sync::Notify,
    /// The sweep's own view of the leases it holds (waiting, or being prepared). Set by the sweep.
    sweep_view: std::sync::Mutex<Option<SweepView>>,
}

impl PendingTies {
    pub fn enqueue(&self, lease_id: u64, pending: PendingTie) {
        if let Ok(mut queue) = self.queue.lock() {
            queue.insert(lease_id, pending);
        }
        self.wake.notify_one();
    }

    /// Whether a delivered function of `lease_id` is held here: queued for its image, or in the
    /// sweep's waiting or preparing set (IL13). A lock that cannot be read counts as holding, so
    /// nothing is given back by mistake.
    pub fn holds(&self, lease_id: u64) -> bool {
        let queued = self
            .queue
            .lock()
            .map(|queue| queue.contains_key(&lease_id))
            .unwrap_or(true);
        if queued {
            return true;
        }
        match self.sweep_view.lock() {
            Ok(view) => view.as_ref().is_some_and(|sees| sees(lease_id)),
            Err(_) => true,
        }
    }

    /// Sets the sweep's view of the leases it holds. Its waiting and preparing sets are read under their
    /// own locks, never nested here.
    pub fn set_sweep_view(&self, view: SweepView) {
        if let Ok(mut slot) = self.sweep_view.lock() {
            *slot = Some(view);
        }
    }

    /// Takes every queued entry, leaving the queue empty.
    pub fn take(&self) -> BTreeMap<u64, PendingTie> {
        self.queue
            .lock()
            .map(|mut queue| std::mem::take(&mut *queue))
            .unwrap_or_default()
    }

    /// Waits for a delivery or for `period`, whichever comes first.
    pub async fn wait(&self, period: std::time::Duration) {
        tokio::select! {
            _ = self.wake.notified() => {}
            _ = tokio::time::sleep(period) => {}
        }
    }
}

/// What one recovery pass did, for the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TieReport {
    /// Tied: the function is registered with its tenant and serves again.
    pub tied: Vec<u64>,
    /// Still waiting for the fetch or the pull (not yet, a failed pull, or the chain could not be
    /// read); tried again.
    pub waiting: Vec<u64>,
    /// The chain could not be read for these leases; they stay refused and are tried again.
    pub unreadable: Vec<u64>,
    /// The lease ended: the function is gone.
    pub ended: Vec<u64>,
    /// A newer delivery or a removed store entry replaced the pending one (FN5): dropped here.
    pub superseded: Vec<u64>,
    /// Refused for good: the function stays refused, with the reason.
    pub refused: Vec<(u64, String)>,
    /// Already tied from an earlier pass (a repeated delivery): nothing is fetched or registered again.
    pub already_tied: Vec<u64>,
}

/// FN21: the next `take` leases of `all`, starting at `offset` and wrapping round, with the offset
/// for the next round. A list longer than `take` is walked round, so no lease is always skipped.
pub fn rotate_window(all: &[u64], offset: usize, take: usize) -> (Vec<u64>, usize) {
    if all.is_empty() || take == 0 {
        return (Vec::new(), 0);
    }
    let start = offset % all.len();
    let window: Vec<u64> = all
        .iter()
        .cycle()
        .skip(start)
        .take(take.min(all.len()))
        .copied()
        .collect();
    (window, (start + take) % all.len())
}

/// FN22: a preparation that ends puts its entry back in the waiting map before it leaves the
/// preparing map, so a delivery landing between the two cannot reset its count.
pub fn finish_preparation(
    waiting: &mut BTreeMap<u64, PendingTie>,
    preparing: &mut BTreeMap<u64, FunctionDeclaration>,
    lease: u64,
    kept: Option<PendingTie>,
) {
    if let Some(entry) = kept {
        waiting.entry(lease).or_insert(entry);
    }
    preparing.remove(&lease);
}

/// FN9b: merges the deliveries taken from the inbox into the waiting entries. A delivery of the
/// same declaration (digest and limits) as a waiting or a preparing entry is dropped, so its count
/// and wait are kept; the lease end is an estimate and is not compared. Any other delivery replaces
/// the waiting entry.
pub fn merge_delivery(
    waiting: &mut BTreeMap<u64, PendingTie>,
    preparing: &BTreeMap<u64, FunctionDeclaration>,
    incoming: BTreeMap<u64, PendingTie>,
) {
    fn same(a: &FunctionDeclaration, b: &FunctionDeclaration) -> bool {
        a.image_digest == b.image_digest
            && a.memory_mb == b.memory_mb
            && a.max_duration_ms == b.max_duration_ms
    }
    for (lease, entry) in incoming {
        if preparing
            .get(&lease)
            .is_some_and(|p| same(p, &entry.declaration))
        {
            continue;
        }
        if waiting
            .get(&lease)
            .is_some_and(|w| same(&w.declaration, &entry.declaration))
        {
            continue;
        }
        waiting.insert(lease, entry);
    }
}

/// The next function to prepare at unix second `now`: among the due entries whose tenant is known
/// and not already being prepared, the one that is due first, lowest lease on a tie (FN14). A
/// function that is not due yet takes no place, and a tenant holds at most one place.
pub fn next_due(
    waiting: &BTreeMap<u64, PendingTie>,
    busy: &std::collections::BTreeSet<TenantAccount>,
    now: u64,
) -> Option<u64> {
    waiting
        .iter()
        .filter(|(_, entry)| entry.next_attempt_unix <= now)
        .filter_map(|(lease, entry)| {
            let tenant = entry.declaration.tenant?;
            (!busy.contains(&tenant)).then_some((entry.next_attempt_unix, *lease))
        })
        .min()
        .map(|(_, lease)| lease)
}

/// One recovery pass at unix second `now`. A lease is read from the finalized chain, so the
/// tenant comes from the chain (`consumer`), never from a local file. Each pending function is
/// fetched for its lease, then pulled into the daemon, and only then registered and live. The
/// store must still hold the pending declaration before anything is fetched (FN5). `tied` runs
/// for each function that is tied.
/// Drops a function whose lease has ended, from the table, the store and the pending queue, and
/// forgets the reference pulled for it (FN11b). The refusal record, if any, is cleared by the caller.
async fn drop_function(
    pending: &mut BTreeMap<u64, PendingTie>,
    service: &InvocationService,
    store: &LocalState,
    pull: &dyn FunctionImagePull,
    lease_id: u64,
) {
    pending.remove(&lease_id);
    service.remove(lease_id);
    let _ = store.remove_function(lease_id);
    pull.forget(lease_id).await;
}

/// FN19: a pass that could not finish for a reason that is not about the image (the chain could
/// not be read, or the function could not be registered) waits a growing time before it is tried
/// again, so it does not stay first in line.
fn defer(pending: &mut BTreeMap<u64, PendingTie>, lease_id: u64, now: u64) {
    if let Some(entry) = pending.get_mut(&lease_id) {
        entry.deferred = entry.deferred.saturating_add(1);
        entry.next_attempt_unix = now + pull_wait_secs(entry.deferred);
    }
}

/// A final refusal (FN12, FN15): the function leaves the table and the store, its pulled reference
/// is forgotten, and the refusal is kept on disk until the lease ends. The layers are released by
/// the caller, which gets the lease in the report.
async fn refuse_for_good(
    pending: &mut BTreeMap<u64, PendingTie>,
    service: &InvocationService,
    store: &LocalState,
    pull: &dyn FunctionImagePull,
    report: &mut TieReport,
    lease_id: u64,
    reason: String,
) {
    drop_function(pending, service, store, pull, lease_id).await;
    let _ = store.refuse_function(lease_id, &reason);
    report.refused.push((lease_id, reason));
}

/// One recovery pass at unix second `now`. A lease is read from the finalized chain, so the
/// tenant comes from the chain (`consumer`), never from a local file. Each pending function is
/// fetched for its lease, then pulled into the daemon, and only then registered and live. The
/// store must still hold the pending declaration before anything is fetched (FN5). `tied` runs
/// for each function that is tied.
#[allow(clippy::too_many_arguments)]
pub async fn recover_ties(
    pending: &mut BTreeMap<u64, PendingTie>,
    service: &InvocationService,
    store: &LocalState,
    chain: &dyn ChainVerifier,
    fetch: &dyn FunctionImageFetch,
    pull: &dyn FunctionImagePull,
    registry: &dyn FunctionRegistry,
    tied: &dyn Fn(u64),
    now: u64,
) -> TieReport {
    let mut report = TieReport::default();
    let stored = store.functions();
    let lease_ids: Vec<u64> = pending.keys().copied().collect();
    for lease_id in lease_ids {
        let read = chain.read_lease(lease_id).await;
        let before_its_end = |lease_id| {
            pending
                .get(&lease_id)
                .is_some_and(|entry: &PendingTie| now < entry.lease_end_unix)
        };
        let lease = match read {
            // No such lease: not its end, as in `sweep_once`.
            Ok(None) if before_its_end(lease_id) => {
                defer(pending, lease_id, now);
                report.unreadable.push(lease_id);
                continue;
            }
            Err(_) => {
                defer(pending, lease_id, now);
                report.unreadable.push(lease_id);
                continue;
            }
            Ok(Some(lease)) if matches!(lease.state, LeaseState::Created | LeaseState::Active) => {
                lease
            }
            Ok(_) => {
                // The lease ended (or is gone): its function is removed, as the sweep does.
                drop_function(pending, service, store, pull, lease_id).await;
                let _ = store.clear_function_refusal(lease_id);
                report.ended.push(lease_id);
                continue;
            }
        };
        let tenant = TenantAccount::from_committed_lease(lease.consumer);
        let Some(entry) = pending.get(&lease_id).cloned() else {
            continue;
        };
        // FN5: the store is the truth for the declaration. An entry it no longer matches is stale.
        let stored_now = match &stored {
            Ok(all) => all.iter().find(|f| f.lease_id == lease_id),
            Err(_) => {
                report.waiting.push(lease_id);
                continue;
            }
        };
        let current = stored_now.is_some_and(|f| {
            f.image_digest == entry.declaration.image_digest
                && f.memory_mb == entry.declaration.memory_mb
                && f.max_duration_ms == entry.declaration.max_duration_ms
        });
        if !current {
            pending.remove(&lease_id);
            report.superseded.push(lease_id);
            continue;
        }
        // FN9b: already tied by an earlier pass (its confirmation is queued): nothing again.
        if service.is_tied(lease_id) {
            pending.remove(&lease_id);
            report.already_tied.push(lease_id);
            continue;
        }
        if now < entry.next_attempt_unix {
            report.waiting.push(lease_id);
            continue;
        }
        match fetch.fetch_for_function(tenant, lease_id, &entry.declaration.image_digest) {
            // IL34: the fetch's hold (its room on Docker's disk and its blobs) lives until the pull ends.
            Ok(_hold) => match pull
                .pull(tenant, lease_id, &entry.declaration.image_digest)
                .await
            {
                Ok(()) => {
                    // FN11: the lease is read again after the download. It must still be live and still
                    // belong to the tenant the image was fetched for. Only this pass registers, one lease at
                    // a time, so the check and the registration cannot interleave with another.
                    let fresh = chain.read_lease(lease_id).await;
                    let fresh_ok = match &fresh {
                        Ok(Some(l)) => {
                            matches!(l.state, LeaseState::Created | LeaseState::Active)
                                && l.consumer == lease.consumer
                        }
                        _ => false,
                    };
                    if !fresh_ok {
                        if !matches!(fresh, Ok(Some(_))) {
                            defer(pending, lease_id, now);
                            report.waiting.push(lease_id);
                            continue;
                        }
                        // The lease ended during the pull: its reference is forgotten too (FN11b).
                        drop_function(pending, service, store, pull, lease_id).await;
                        let _ = store.clear_function_refusal(lease_id);
                        report.ended.push(lease_id);
                        continue;
                    }
                    let mut declaration = entry.declaration.clone();
                    declaration.tenant = Some(tenant);
                    match registry.register(lease_id, &declaration, entry.lease_end_unix) {
                        Ok(()) => {
                            pending.remove(&lease_id);
                            service.mark_tied(lease_id);
                            service.mark_live(lease_id, now);
                            tied(lease_id);
                            report.tied.push(lease_id);
                        }
                        Err(_) => {
                            defer(pending, lease_id, now);
                            report.waiting.push(lease_id);
                        }
                    }
                }
                Err(PullError::Mismatch(reason)) => {
                    refuse_for_good(
                        pending,
                        service,
                        store,
                        pull,
                        &mut report,
                        lease_id,
                        format!("the pulled image is not the one declared: {reason}"),
                    )
                    .await;
                }
                Err(PullError::Unavailable(_)) => {
                    // FN16: an outage of the daemon or the mirror says nothing about the image: no count.
                    if let Some(waiting) = pending.get_mut(&lease_id) {
                        waiting.next_attempt_unix = now + pull_wait_secs(waiting.failed_pulls);
                    }
                    report.waiting.push(lease_id);
                }
                Err(PullError::Failed(reason)) => {
                    let failed = entry.failed_pulls + 1;
                    if failed >= MAX_FAILED_PULLS {
                        refuse_for_good(
                            pending,
                            service,
                            store,
                            pull,
                            &mut report,
                            lease_id,
                            format!("the image pull kept failing ({failed} tries): {reason}"),
                        )
                        .await;
                    } else if let Some(waiting) = pending.get_mut(&lease_id) {
                        waiting.failed_pulls = failed;
                        waiting.next_attempt_unix = now + pull_wait_secs(failed);
                        report.waiting.push(lease_id);
                    }
                }
            },
            Err(FunctionFetchError::NotYet(reason)) => {
                // LY11: a missing image (a mailbox down, a part not published yet) waits longer each
                // time and is retried until the deployment's own deadline. FN14: after
                // MAX_NOT_YET_TRIES tries it is refused whatever the deadline, so one stuck image never
                // holds a place for good. Whichever comes first refuses.
                let Some(waiting) = pending.get_mut(&lease_id) else {
                    continue;
                };
                waiting.not_yet += 1;
                if note_not_yet_reason(waiting, &reason) {
                    tracing::warn!(
                        lease_id,
                        reason = reason.as_str(),
                        tries = waiting.not_yet,
                        "function waits for its image: not tied yet"
                    );
                }
                if waiting.not_yet >= MAX_NOT_YET_TRIES
                    || start_deadline_passed(chain, lease_id, waiting.lease_end_unix, now).await
                {
                    let tries = waiting.not_yet;
                    refuse_for_good(
                        pending,
                        service,
                        store,
                        pull,
                        &mut report,
                        lease_id,
                        format!(
                            "the image did not arrive before the deployment's end ({tries} tries): {reason}"
                        ),
                    )
                    .await;
                } else if let Some(waiting) = pending.get_mut(&lease_id) {
                    waiting.next_attempt_unix = now + pull_wait_secs(waiting.not_yet);
                    report.waiting.push(lease_id);
                }
            }
            Err(FunctionFetchError::LeaseEnded) => {
                drop_function(pending, service, store, pull, lease_id).await;
                let _ = store.clear_function_refusal(lease_id);
                report.ended.push(lease_id);
            }
            Err(FunctionFetchError::Refused(reason)) => {
                refuse_for_good(pending, service, store, pull, &mut report, lease_id, reason).await;
            }
        }
    }
    report
}

/// Whether the sweep still wants a lease's pulled reference after its task ends: the lease is still
/// waiting for its image, or tied (registered). A pull that ends after its lease was released is
/// forgotten when this is false, instead of staying in Docker until a restart.
pub fn pull_still_wanted(waiting: bool, tied: bool) -> bool {
    waiting || tied
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use agent_chain::codec::Lease;

    #[test]
    fn a_pull_is_forgotten_once_the_sweep_wants_neither_the_wait_nor_the_tie() {
        assert!(pull_still_wanted(true, false));
        assert!(pull_still_wanted(false, true));
        assert!(!pull_still_wanted(false, false));
    }

    #[test]
    fn the_sweeps_own_view_counts_as_holding() {
        let ties = PendingTies::default();
        assert!(!ties.holds(9));
        let waiting = std::sync::Arc::new(std::sync::Mutex::new(vec![9u64]));
        let view = std::sync::Arc::clone(&waiting);
        ties.set_sweep_view(std::sync::Arc::new(move |lease| {
            view.lock().map(|v| v.contains(&lease)).unwrap_or(true)
        }));
        assert!(ties.holds(9));
        assert!(!ties.holds(10));
    }
    use agent_chain::verifier::ChainError;
    use agent_core::invocation_service::{InvocationTarget, ReservedFunction};
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    struct Target;

    #[async_trait]
    impl InvocationTarget for Target {
        async fn run(&self, _lease_id: u64, _body: &[u8]) -> Result<Vec<u8>, String> {
            Ok(Vec::new())
        }
    }

    /// Chain doubles: a lease per id, or the chain unreachable.
    struct Chain {
        leases: Mutex<BTreeMap<u64, Lease>>,
        reachable: Mutex<bool>,
        scheduled: Mutex<Option<agent_chain::codec::SchedulingRecord>>,
        head: Mutex<u64>,
        confirmed: Mutex<u32>,
    }

    #[async_trait]
    impl ChainVerifier for Chain {
        fn source_name(&self) -> &'static str {
            "mock"
        }
        async fn finalized_head(&self) -> Result<agent_chain::verifier::FinalizedHead, ChainError> {
            Ok(agent_chain::verifier::FinalizedHead {
                hash: [0; 32],
                number: *self.head.lock().unwrap(),
            })
        }
        async fn read_scheduled(
            &self,
            _lease_id: u64,
        ) -> Result<Option<agent_chain::codec::SchedulingRecord>, ChainError> {
            Ok(self.scheduled.lock().unwrap().clone())
        }
        async fn runtime_version(
            &self,
        ) -> Result<agent_chain::verifier::RuntimeVersionInfo, ChainError> {
            unimplemented!()
        }
        async fn lag_status(&self) -> Result<agent_chain::verifier::LagStatus, ChainError> {
            unimplemented!()
        }
        async fn read_confirmation(&self, _lease_id: u64) -> Result<u32, ChainError> {
            Ok(*self.confirmed.lock().unwrap())
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(None)
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            Ok(Vec::new())
        }
        async fn read_lease(&self, lease_id: u64) -> Result<Option<Lease>, ChainError> {
            if !*self.reachable.lock().unwrap() {
                return Err(ChainError::Rpc("the chain is not reachable".into()));
            }
            Ok(self.leases.lock().unwrap().get(&lease_id).cloned())
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            unimplemented!()
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!()
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!()
        }
        fn expected_runtime_version(&self) -> agent_chain::verifier::ExpectedRuntimeVersion {
            agent_chain::verifier::ExpectedRuntimeVersion {
                spec_version: 0,
                transaction_version: 0,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
    }

    fn lease(consumer: u8, state: LeaseState) -> Lease {
        Lease {
            provider: [1; 32],
            consumer: [consumer; 32],
            resource_hash: [0; 32],
            start: 0,
            end: 1_000,
            state,
        }
    }

    /// A pull double: the daemon has the image, or the scripted refusal.
    struct Pull {
        script: Mutex<std::collections::VecDeque<Result<(), PullError>>>,
        forgotten: Mutex<Vec<u64>>,
    }

    impl Pull {
        fn scripted(outcomes: Vec<Result<(), PullError>>) -> Pull {
            Pull {
                script: Mutex::new(outcomes.into()),
                forgotten: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl FunctionImagePull for Pull {
        async fn pull(
            &self,
            _tenant: TenantAccount,
            _lease: u64,
            _digest: &str,
        ) -> Result<(), PullError> {
            self.script.lock().unwrap().pop_front().unwrap_or(Ok(()))
        }

        async fn forget(&self, lease: u64) {
            self.forgotten.lock().unwrap().push(lease);
        }
    }

    fn pull_ok() -> Pull {
        Pull::scripted(Vec::new())
    }

    /// A fetch double with a scripted outcome, recording who it was asked for.
    struct Fetch {
        outcome: Mutex<Result<(), FunctionFetchError>>,
        asked: Mutex<Vec<(TenantAccount, u64)>>,
    }

    impl FunctionImageFetch for Fetch {
        fn fetch_for_function(
            &self,
            tenant: TenantAccount,
            lease: u64,
            _manifest_digest: &str,
        ) -> Result<agent_core::function_tie::PullHold, FunctionFetchError> {
            self.asked.lock().unwrap().push((tenant, lease));
            self.outcome
                .lock()
                .unwrap()
                .clone()
                .map(|()| agent_core::function_tie::PullHold::none())
        }
    }

    /// The registry double: records each registration and the tenant it carried.
    #[derive(Default)]
    struct Registry {
        registered: Mutex<Vec<(u64, Option<TenantAccount>)>>,
    }

    impl FunctionRegistry for Registry {
        fn register(
            &self,
            lease_id: u64,
            declaration: &FunctionDeclaration,
            _lease_end_unix: u64,
        ) -> Result<(), String> {
            self.registered
                .lock()
                .unwrap()
                .push((lease_id, declaration.tenant));
            Ok(())
        }
        fn mark_live(&self, _lease_id: u64, _now_unix: u64) {}
    }

    /// A restart: the function is in the store and in the table, untied, and pending.
    fn restarted(
        lease_id: u64,
    ) -> (
        InvocationService,
        LocalState,
        BTreeMap<u64, PendingTie>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalState::open(dir.path()).unwrap();
        store
            .store_function(&agent_core::local_state::StoredFunction {
                lease_id,
                image_digest: DIGEST.to_string(),
                memory_mb: 128,
                max_duration_ms: 1_000,
                lease_end_unix: 1_000,
            })
            .unwrap();
        let service =
            InvocationService::new(vec![
                ReservedFunction::new(lease_id, 128, Arc::new(Target)).unwrap()
            ]);
        let mut pending = BTreeMap::new();
        pending.insert(
            lease_id,
            PendingTie {
                declaration: FunctionDeclaration {
                    image_digest: DIGEST.to_string(),
                    memory_mb: 128,
                    max_duration_ms: 1_000,
                    tenant: None,
                },
                lease_end_unix: 1_000,
                failed_pulls: 0,
                next_attempt_unix: 0,
                not_yet: 0,
                last_not_yet_reason: None,
                deferred: 0,
            },
        );
        (service, store, pending, dir)
    }

    fn chain_with(lease_id: u64, lease: Lease) -> Chain {
        let mut leases = BTreeMap::new();
        leases.insert(lease_id, lease);
        Chain {
            leases: Mutex::new(leases),
            reachable: Mutex::new(true),
            scheduled: Mutex::new(None),
            head: Mutex::new(0),
            confirmed: Mutex::new(0),
        }
    }

    /// LY11: the deployment's start limit is the watcher's rule, scheduled_at plus the timeout in
    /// blocks; the lease's end is the other limit.
    #[tokio::test]
    async fn the_start_limit_passes_at_the_abandonment_block_or_the_lease_end() {
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let timeout = u64::from(agent_chain::pull::DEPLOYMENT_TIMEOUT_BLOCKS);
        *chain.scheduled.lock().unwrap() = Some(agent_chain::codec::SchedulingRecord {
            workload_id_hash: [0; 32],
            provider: [1; 32],
            cpu: 1,
            ram: 1,
            storage: 1,
            scheduled_at: 100,
        });
        *chain.head.lock().unwrap() = 100 + timeout - 1;
        assert!(!start_deadline_passed(&chain, 7, u64::MAX, 0).await);
        *chain.head.lock().unwrap() = 100 + timeout;
        assert!(start_deadline_passed(&chain, 7, u64::MAX, 0).await);
        *chain.head.lock().unwrap() = 0;
        assert!(
            start_deadline_passed(&chain, 7, 5, 5).await,
            "the lease's end passes it"
        );
        assert!(!start_deadline_passed(&chain, 7, 5, 4).await);
    }

    /// LY11b: a deployment already confirmed on chain is not abandoned at the start limit after an
    /// Agent restart. Its lease end still ends the wait, and the confirmation is read per call.
    #[tokio::test]
    async fn a_confirmed_deployment_is_not_abandoned_at_the_start_limit() {
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let timeout = u64::from(agent_chain::pull::DEPLOYMENT_TIMEOUT_BLOCKS);
        *chain.scheduled.lock().unwrap() = Some(agent_chain::codec::SchedulingRecord {
            workload_id_hash: [0; 32],
            provider: [1; 32],
            cpu: 1,
            ram: 1,
            storage: 1,
            scheduled_at: 100,
        });
        *chain.head.lock().unwrap() = 100 + timeout + 10;
        *chain.confirmed.lock().unwrap() = 0;
        assert!(start_deadline_passed(&chain, 7, u64::MAX, 0).await);
        *chain.confirmed.lock().unwrap() = 99 + timeout as u32;
        assert!(
            !start_deadline_passed(&chain, 7, u64::MAX, 0).await,
            "confirmed: still waiting"
        );
        assert!(
            start_deadline_passed(&chain, 7, 5, 5).await,
            "the lease end still passes it"
        );
    }

    fn fetch_with(outcome: Result<(), FunctionFetchError>) -> Fetch {
        Fetch {
            outcome: Mutex::new(outcome),
            asked: Mutex::new(Vec::new()),
        }
    }

    #[tokio::test]
    async fn restart_then_recovery_ties_the_function_to_the_chain_tenant() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.tied, vec![7]);
        assert!(pending.is_empty());
        // The tenant came from the finalized lease's consumer.
        assert_eq!(
            *registry.registered.lock().unwrap(),
            vec![(7, Some(TenantAccount::from_committed_lease([5; 32])))]
        );
        assert_eq!(
            *fetch.asked.lock().unwrap(),
            vec![(TenantAccount::from_committed_lease([5; 32]), 7)]
        );
    }

    /// The runtime never removes a lease: a node that shows none is behind. The function waits, for its
    /// calls and for its image, until the end it was delivered with.
    #[tokio::test]
    async fn a_lease_the_node_does_not_show_ends_a_function_only_at_its_own_end() {
        let (service, store, mut pending, _dir) = restarted(8);
        let chain = chain_with(9, lease(5, LeaseState::Active));
        let end = pending[&8].lease_end_unix;
        let registry = Registry::default();

        let swept = sweep_once(&service, &store, &chain, end - 1).await.unwrap();
        assert_eq!((swept.unreadable, swept.removed), (vec![8], vec![]));
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch_with(Ok(())),
            &pull_ok(),
            &registry,
            &|_: u64| {},
            end - 1,
        )
        .await;
        assert_eq!((report.unreadable, report.ended), (vec![8], vec![]));
        assert!(pending.contains_key(&8));

        let swept = sweep_once(&service, &store, &chain, end).await.unwrap();
        assert_eq!(swept.removed, vec![8]);
        assert!(store.functions().unwrap().is_empty());
    }

    #[tokio::test]
    async fn restart_with_the_lease_ended_removes_the_function() {
        let (service, store, mut pending, _dir) = restarted(8);
        // The lease completed while the Agent was down: the sweep removes it, then recovery
        // finds nothing live to tie.
        let chain = chain_with(8, lease(5, LeaseState::Completed));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        crate::functionsweep::sweep_once(&service, &store, &chain, 10)
            .await
            .unwrap();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.ended, vec![8]);
        assert!(pending.is_empty());
        assert!(
            store.functions().unwrap().is_empty(),
            "the store no longer holds it"
        );
        assert!(
            fetch.asked.lock().unwrap().is_empty(),
            "no fetch for an ended lease"
        );
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn restart_with_the_chain_unreachable_refuses_and_retries_until_it_answers() {
        let (service, store, mut pending, _dir) = restarted(9);
        let chain = chain_with(9, lease(5, LeaseState::Active));
        *chain.reachable.lock().unwrap() = false;
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.unreadable, vec![9]);
        assert_eq!(pending.len(), 1, "the function stays pending, refused");
        assert!(fetch.asked.lock().unwrap().is_empty());
        // FN19: the unreadable chain waits a growing time before it is read again.
        assert_eq!(pending[&9].next_attempt_unix, 10 + pull_wait_secs(1));
        // The chain answers after that wait: the function is tied then.
        *chain.reachable.lock().unwrap() = true;
        let retry_at = 10 + pull_wait_secs(1);
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            retry_at,
        )
        .await;
        assert_eq!(report.tied, vec![9]);
        assert!(pending.is_empty());
    }

    #[tokio::test]
    async fn a_fetch_not_yet_done_keeps_the_function_waiting() {
        let (service, store, mut pending, _dir) = restarted(10);
        let chain = chain_with(10, lease(5, LeaseState::Active));
        let fetch = fetch_with(Err(FunctionFetchError::NotYet(
            "the copy is not there yet".into(),
        )));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.waiting, vec![10]);
        assert_eq!(pending.len(), 1);
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refused_fetch_is_permanent_and_carries_its_reason() {
        let (service, store, mut pending, _dir) = restarted(11);
        let chain = chain_with(11, lease(5, LeaseState::Active));
        let fetch = fetch_with(Err(FunctionFetchError::Refused(
            "the manifest is not canonical".into(),
        )));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(
            report.refused,
            vec![(11, "the manifest is not canonical".to_string())]
        );
        assert!(pending.is_empty(), "not retried");
        assert!(registry.registered.lock().unwrap().is_empty(), "never tied");
    }

    #[test]
    fn the_fail_closed_fetch_never_ties() {
        let outcome = agent_core::function_tie::NotWiredFetch.fetch_for_function(
            TenantAccount::from_committed_lease([5; 32]),
            7,
            DIGEST,
        );
        assert!(matches!(outcome, Err(FunctionFetchError::NotYet(_))));
    }

    /// A registry that registers into a real service, so a call can be answered.
    struct ServiceRegistry {
        service: Arc<InvocationService>,
    }

    /// Answers every call with a fixed body.
    struct Answer;

    #[async_trait]
    impl InvocationTarget for Answer {
        async fn run(&self, _lease_id: u64, _body: &[u8]) -> Result<Vec<u8>, String> {
            Ok(b"answer".to_vec())
        }
    }

    impl FunctionRegistry for ServiceRegistry {
        fn register(
            &self,
            lease_id: u64,
            declaration: &FunctionDeclaration,
            lease_end_unix: u64,
        ) -> Result<(), String> {
            let function = ReservedFunction::new(lease_id, declaration.memory_mb, Arc::new(Answer))
                .map_err(|error| error.to_string())?
                .with_bounds(declaration.max_duration_ms, Some(lease_end_unix));
            self.service.register(function);
            Ok(())
        }
        fn mark_live(&self, lease_id: u64, now_unix: u64) {
            self.service.mark_live(lease_id, now_unix);
        }
    }

    fn agent_api_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0)
    }

    fn declared(tenant: u8) -> FunctionDeclaration {
        FunctionDeclaration {
            image_digest: DIGEST.to_string(),
            memory_mb: 128,
            max_duration_ms: 1_000,
            tenant: Some(TenantAccount::from_committed_lease([tenant; 32])),
        }
    }

    #[tokio::test]
    async fn a_delivered_function_answers_only_after_its_image_is_pulled_and_tied() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalState::open(dir.path()).unwrap();
        store
            .store_function(&agent_core::local_state::StoredFunction {
                lease_id: 9,
                image_digest: DIGEST.to_string(),
                memory_mb: 128,
                max_duration_ms: 1_000,
                lease_end_unix: 1_000,
            })
            .unwrap();
        let service = Arc::new(InvocationService::new(Vec::new()));
        let registry = ServiceRegistry {
            service: service.clone(),
        };
        let chain = chain_with(9, lease(6, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        // A delivery only queues the function (FN7): nothing is registered yet.
        let queue = PendingTies::default();
        queue.enqueue(9, PendingTie::new(declared(6), 4_000_000_000));
        assert!(service.invoke([6; 32], 9, [1; 16], b"", 100).await.is_err());
        let mut pending = queue.take();
        let tied = Mutex::new(Vec::new());
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|lease: u64| tied.lock().unwrap().push(lease),
            agent_api_now(),
        )
        .await;
        assert_eq!(report.tied, vec![9]);
        assert_eq!(*tied.lock().unwrap(), vec![9]);
        let answer = service.invoke([6; 32], 9, [2; 16], b"", 100).await;
        assert_eq!(answer.unwrap(), b"answer".to_vec());
    }

    #[tokio::test]
    async fn a_pull_that_differs_from_the_declared_digest_refuses_for_good() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let pull = Pull::scripted(vec![Err(PullError::Mismatch("another image".into()))]);
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull,
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert!(pending.is_empty());
        assert_eq!(report.refused.len(), 1);
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_pull_waits_its_growing_wait_and_is_retried_then() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let pull = Pull::scripted(vec![Err(PullError::Failed("slow".into())), Ok(())]);
        let first = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull,
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(first.waiting, vec![7]);
        assert_eq!(pending[&7].failed_pulls, 1);
        // Before the wait is over, the pass does not fetch or pull again.
        let early = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull,
            &registry,
            &|_: u64| {},
            20,
        )
        .await;
        assert_eq!(early.waiting, vec![7]);
        assert_eq!(fetch.asked.lock().unwrap().len(), 1);
        let later = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull,
            &registry,
            &|_: u64| {},
            10 + pull_wait_secs(1),
        )
        .await;
        assert_eq!(later.tied, vec![7]);
    }

    #[tokio::test]
    async fn a_pull_that_keeps_failing_is_refused_at_the_limit() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let pull = Pull::scripted(
            (0..MAX_FAILED_PULLS)
                .map(|_| Err(PullError::Failed("down".into())))
                .collect(),
        );
        let mut now = 10;
        let mut last = TieReport::default();
        for _ in 0..MAX_FAILED_PULLS {
            last = recover_ties(
                &mut pending,
                &service,
                &store,
                &chain,
                &fetch,
                &pull,
                &registry,
                &|_: u64| {},
                now,
            )
            .await;
            now += MAX_PULL_WAIT_SECS;
        }
        assert!(pending.is_empty());
        assert_eq!(last.refused.len(), 1);
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_newer_store_entry_supersedes_the_pending_declaration_before_any_fetch() {
        let (service, store, mut pending, _dir) = restarted(7);
        store
            .store_function(&agent_core::local_state::StoredFunction {
                lease_id: 7,
                image_digest: DIGEST.to_string(),
                memory_mb: 256,
                max_duration_ms: 1_000,
                lease_end_unix: 1_000,
            })
            .unwrap();
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.superseded, vec![7]);
        assert!(pending.is_empty());
        assert!(fetch.asked.lock().unwrap().is_empty());
    }

    fn waiting_entry(lease_id: u64, tenant: Option<u8>, next_attempt_unix: u64) -> PendingTie {
        let mut entry = PendingTie::new(
            FunctionDeclaration {
                image_digest: DIGEST.to_string(),
                memory_mb: 128,
                max_duration_ms: 1_000,
                tenant: tenant.map(|t| TenantAccount::from_committed_lease([t; 32])),
            },
            1_000,
        );
        entry.next_attempt_unix = next_attempt_unix;
        let _ = lease_id;
        entry
    }

    #[test]
    fn next_due_takes_the_due_entry_first_and_skips_busy_or_unknown_tenants() {
        let busy_tenant = TenantAccount::from_committed_lease([1; 32]);
        let mut waiting = BTreeMap::new();
        // Lease 1 is not due yet: it takes no place.
        waiting.insert(1, waiting_entry(1, Some(2), 500));
        // Lease 2 has a busy tenant: skipped.
        waiting.insert(2, waiting_entry(2, Some(1), 0));
        // Lease 3 has no tenant yet: skipped until it is read from the chain.
        waiting.insert(3, waiting_entry(3, None, 0));
        // Leases 4 and 5 are due with a free tenant: the earlier due one first.
        waiting.insert(4, waiting_entry(4, Some(4), 300));
        waiting.insert(5, waiting_entry(5, Some(5), 200));
        let busy = std::collections::BTreeSet::from([busy_tenant]);
        assert_eq!(next_due(&waiting, &busy, 600), Some(5));
        assert_eq!(next_due(&waiting, &busy, 250), Some(5));
        assert_eq!(next_due(&waiting, &busy, 100), None);
    }

    #[test]
    fn a_repeated_delivery_keeps_the_waiting_entry_and_its_count() {
        let mut waiting = BTreeMap::new();
        let mut first = waiting_entry(9, Some(3), 500);
        first.failed_pulls = 3;
        first.not_yet = 4;
        waiting.insert(9, first.clone());
        // The same declaration again, with an estimated lease end that moved: count and wait stay.
        let mut again = waiting_entry(9, Some(3), 0);
        again.lease_end_unix = 2_000;
        let incoming = BTreeMap::from([(9, again)]);
        merge_delivery(&mut waiting, &BTreeMap::new(), incoming);
        assert_eq!(waiting[&9].failed_pulls, 3);
        assert_eq!(waiting[&9].not_yet, 4);
        assert_eq!(waiting[&9].next_attempt_unix, 500);
        // A delivery of a function being prepared right now is dropped the same way.
        let preparing = BTreeMap::from([(9, first.declaration.clone())]);
        let incoming = BTreeMap::from([(9, waiting_entry(9, Some(3), 0))]);
        let mut empty = BTreeMap::new();
        merge_delivery(&mut empty, &preparing, incoming);
        assert!(empty.is_empty());
        // A different declaration replaces the waiting entry.
        let mut other = waiting_entry(9, Some(3), 0);
        other.declaration.memory_mb = 256;
        merge_delivery(
            &mut waiting,
            &BTreeMap::new(),
            BTreeMap::from([(9, other.clone())]),
        );
        assert_eq!(waiting[&9], other);
    }

    /// FN18 (reproduced by security): a restored function waits for its image past one sweep. The
    /// sweep must not make it live, and the next pass must still fetch and tie it.
    #[tokio::test]
    async fn a_restored_function_waiting_past_a_sweep_is_still_tied_later() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let registry = Registry::default();
        let first = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch_with(Err(FunctionFetchError::NotYet(
                "the image is still coming".into(),
            ))),
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(first.waiting, vec![7]);
        sweep_once(&service, &store, &chain, 11).await.unwrap();
        assert!(!service.is_tied(7));
        // The image arrives; the function is fetched, pulled, tied and registered.
        pending.get_mut(&7).unwrap().next_attempt_unix = 0;
        let later = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch_with(Ok(())),
            &pull_ok(),
            &registry,
            &|_: u64| {},
            12,
        )
        .await;
        assert_eq!(later.tied, vec![7]);
        assert!(service.is_tied(7));
        assert_eq!(registry.registered.lock().unwrap().len(), 1);
    }

    /// FN19: a register that fails waits a growing time, so the function does not stay first.
    #[tokio::test]
    async fn a_failed_registration_waits_a_growing_time() {
        struct FailingRegistry;
        impl FunctionRegistry for FailingRegistry {
            fn register(
                &self,
                _lease_id: u64,
                _declaration: &FunctionDeclaration,
                _lease_end_unix: u64,
            ) -> Result<(), String> {
                Err("the registry is busy".into())
            }
            fn mark_live(&self, _lease_id: u64, _now_unix: u64) {}
        }
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch_with(Ok(())),
            &pull_ok(),
            &FailingRegistry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.waiting, vec![7]);
        assert_eq!(pending[&7].deferred, 1);
        assert_eq!(pending[&7].next_attempt_unix, 10 + pull_wait_secs(1));
        assert!(!service.is_tied(7));
    }

    #[tokio::test]
    async fn a_missing_image_waits_longer_each_time_and_is_refused_only_at_the_deployment_end() {
        let (service, store, mut pending, _dir) = restarted(7);
        pending.get_mut(&7).unwrap().lease_end_unix = 1_000_000;
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Err(FunctionFetchError::NotYet("no source".into())));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.waiting, vec![7]);
        assert_eq!(pending[&7].not_yet, 1);
        assert_eq!(pending[&7].next_attempt_unix, 10 + pull_wait_secs(1));
        // Past the deployment's end, the function is refused and its record is kept (LY11).
        let entry = pending.get_mut(&7).unwrap();
        entry.lease_end_unix = 10;
        entry.next_attempt_unix = 0;
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.refused.len(), 1);
        assert!(pending.is_empty());
        assert!(store.function_refusal(7).unwrap().is_some());
    }

    #[tokio::test]
    async fn an_outage_of_the_daemon_is_not_counted_against_the_function() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let pull = Pull::scripted(vec![Err(PullError::Unavailable("daemon down".into()))]);
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull,
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.waiting, vec![7]);
        assert!(report.refused.is_empty());
        assert_eq!(pending[&7].failed_pulls, 0);
        assert_eq!(pending[&7].next_attempt_unix, 10 + pull_wait_secs(0));
    }

    #[tokio::test]
    async fn a_refused_function_forgets_its_pulled_reference() {
        let (service, store, mut pending, _dir) = restarted(7);
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let pull = Pull::scripted(vec![Err(PullError::Mismatch("another image".into()))]);
        recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull,
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(*pull.forgotten.lock().unwrap(), vec![7]);
    }

    #[tokio::test]
    async fn a_function_already_tied_is_not_fetched_or_registered_again() {
        let (service, store, mut pending, _dir) = restarted(7);
        assert!(service.mark_tied(7));
        let chain = chain_with(7, lease(5, LeaseState::Active));
        let fetch = fetch_with(Ok(()));
        let registry = Registry::default();
        let report = recover_ties(
            &mut pending,
            &service,
            &store,
            &chain,
            &fetch,
            &pull_ok(),
            &registry,
            &|_: u64| {},
            10,
        )
        .await;
        assert_eq!(report.already_tied, vec![7]);
        assert!(pending.is_empty());
        assert!(fetch.asked.lock().unwrap().is_empty());
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[test]
    fn a_rotating_window_reaches_every_refused_lease() {
        let all: Vec<u64> = (1..=20).collect();
        let mut offset = 0;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..4 {
            let (window, next) = rotate_window(&all, offset, 16);
            assert!(window.len() <= 16);
            seen.extend(window);
            offset = next;
        }
        assert_eq!(seen.len(), 20, "every lease is reached within a few rounds");
        assert_eq!(rotate_window(&[], 3, 16), (Vec::new(), 0));
    }

    #[test]
    fn a_finished_preparation_is_back_in_waiting_before_it_leaves_preparing() {
        let entry = waiting_entry(5, Some(2), 40);
        let mut waiting = BTreeMap::new();
        let mut preparing = BTreeMap::from([(5, entry.declaration.clone())]);
        finish_preparation(&mut waiting, &mut preparing, 5, Some(entry.clone()));
        assert_eq!(waiting[&5], entry);
        assert!(preparing.is_empty());
        // A tied function leaves nothing behind.
        let mut waiting = BTreeMap::new();
        let mut preparing = BTreeMap::from([(6, entry.declaration.clone())]);
        finish_preparation(&mut waiting, &mut preparing, 6, None);
        assert!(waiting.is_empty() && preparing.is_empty());
    }

    #[test]
    fn a_not_yet_reason_is_logged_once_per_change() {
        let mut entry = waiting_entry(7, None, 0);
        assert!(note_not_yet_reason(
            &mut entry,
            "the lease's copy does not serve the image yet"
        ));
        assert!(!note_not_yet_reason(
            &mut entry,
            "the lease's copy does not serve the image yet"
        ));
        assert!(note_not_yet_reason(
            &mut entry,
            "the layer copy is not there yet"
        ));
    }
}
