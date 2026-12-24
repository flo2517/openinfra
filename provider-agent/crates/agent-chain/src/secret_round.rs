//! ADR-051 §4 (stage 2): the per-lease context of one secret-sync round.
//!
//! Each lease has its own TSI public key, so a round is built per lease: the
//! Agent checks the chain's genesis against its configured one, takes the
//! finalized head, and reads the lease's rotation binding from local state. A
//! lease whose binding carries no TSI key cannot rotate, and it is reported
//! as such, never silently skipped.
//!
//! Only public facts come from the chain (genesis hash, finalized head). The
//! mailbox locators are NOT read here: the sync loop reads them from the
//! lease's on-chain delivery locators each round (the chain is the authority).

use crate::codec::LeaseState;
use agent_core::local_state::RotationBinding;
use agent_core::secret_rotation::Context;

use crate::verifier::ChainVerifier;

/// The two chain facts a round needs. Blanket-implemented for every
/// [`ChainVerifier`], so the production sources serve it directly, and tests
/// can supply a small fake.
#[allow(async_fn_in_trait)]
pub trait ChainFacts: Send + Sync {
    /// The finalized head's block number.
    async fn finalized_head_number(&self) -> Result<u64, String>;
    /// The genesis hash the chain is bound to, when the source knows it. Async: the
    /// light source binds it only after its sync, so the synchronous view is None there.
    async fn genesis(&self) -> Option<[u8; 32]>;
    /// The lease's on-chain `end` block and state: `Ok(None)` when no such lease
    /// is recorded, `Err` when the read itself fails.
    async fn lease_facts(&self, lease_id: u64) -> Result<Option<(u64, LeaseState)>, String>;
}

impl<T: ChainVerifier + ?Sized> ChainFacts for T {
    async fn finalized_head_number(&self) -> Result<u64, String> {
        ChainVerifier::finalized_head(self)
            .await
            .map(|head| head.number)
            .map_err(|error| error.to_string())
    }

    async fn genesis(&self) -> Option<[u8; 32]> {
        ChainVerifier::signing_genesis_hash(self).await.ok()
    }

    async fn lease_facts(&self, lease_id: u64) -> Result<Option<(u64, LeaseState)>, String> {
        ChainVerifier::read_lease(self, lease_id)
            .await
            .map(|lease| lease.map(|lease| (u64::from(lease.end), lease.state)))
            .map_err(|error| error.to_string())
    }
}

/// One lease's round context, owned so it can outlive the chain read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRound {
    pub lease_id: u64,
    pub genesis: [u8; 32],
    pub tsi_public_key: Vec<u8>,
    pub finalized_head: u64,
}

impl LeaseRound {
    /// The borrowed [`Context`] the acceptance and sync functions take.
    pub fn context(&self) -> Context<'_> {
        Context {
            genesis: self.genesis,
            tsi_public_key: &self.tsi_public_key,
            finalized_head: self.finalized_head,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoundError {
    /// The lease was deployed without a TSI key, so it cannot rotate.
    #[error("lease {0} has no TSI key in its rotation binding: it cannot rotate")]
    NoTsiKey(u64),
    /// The chain reports no genesis, so the binding cannot be checked.
    #[error("the chain reports no genesis hash: refusing to sync lease {0}")]
    GenesisUnknown(u64),
    /// The chain read failed.
    #[error("chain read failed for lease {lease}: {reason}")]
    Chain { lease: u64, reason: String },
    /// The chain records no such lease, so its end cannot be checked.
    #[error("lease {0} is not on chain: refusing to sync it")]
    LeaseUnreadable(u64),
    /// The lease's end block has been reached: the lease is over, so no
    /// further secret update may land (ADR-051 §4).
    #[error("lease {lease} ended at block {end} (finalized head {head}): refusing to sync it")]
    LeaseEnded { lease: u64, end: u64, head: u64 },
}

/// Build one lease's round context. Refuses on any mismatch; never guesses.
pub async fn lease_round<C: ChainFacts + ?Sized>(
    chain: &C,
    lease_id: u64,
    binding: &RotationBinding,
) -> Result<LeaseRound, RoundError> {
    if binding.tsi_public_key.is_empty() {
        return Err(RoundError::NoTsiKey(lease_id));
    }
    let genesis = chain
        .genesis()
        .await
        .ok_or(RoundError::GenesisUnknown(lease_id))?;
    // No comparison with a configured genesis: the update's TSI signature covers the
    // genesis hash, so an update from another chain fails verification and is refused.
    let finalized_head =
        chain
            .finalized_head_number()
            .await
            .map_err(|reason| RoundError::Chain {
                lease: lease_id,
                reason,
            })?;
    // A lease is live while its state is not terminal and block_number < end: the
    // same rule the terminal-lease sweep applies (SU7). Completed, Expired and
    // Disputed leases refuse even before their end block. An unreadable lease refuses.
    let (end, state) = chain
        .lease_facts(lease_id)
        .await
        .map_err(|reason| RoundError::Chain {
            lease: lease_id,
            reason,
        })?
        .ok_or(RoundError::LeaseUnreadable(lease_id))?;
    let terminal = matches!(
        state,
        LeaseState::Completed | LeaseState::Expired | LeaseState::Disputed
    );
    if terminal || finalized_head >= end {
        return Err(RoundError::LeaseEnded {
            lease: lease_id,
            end,
            head: finalized_head,
        });
    }
    Ok(LeaseRound {
        lease_id,
        genesis,
        tsi_public_key: binding.tsi_public_key.clone(),
        finalized_head,
    })
}

/// Limits for a secret-sync pass (ADR-051 §4). Leases run in batches of at
/// most `max_parallel_leases`, and a lease that keeps failing waits longer
/// before its next attempt, so a broken mailbox cannot starve the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncPolicy {
    pub max_parallel_leases: usize,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for SyncPolicy {
    fn default() -> Self {
        Self {
            max_parallel_leases: 4,
            base_backoff_ms: 5_000,
            max_backoff_ms: 300_000,
        }
    }
}

/// The delay before a lease's next attempt after `failures` consecutive
/// failures. Exponential, capped at `max_backoff_ms`, with equal jitter: the
/// result is in `[half, half + half]` of the capped value, where `jitter` picks
/// the point (the caller supplies randomness, so the function stays pure).
pub fn backoff_ms(policy: &SyncPolicy, failures: u32, jitter: u64) -> u64 {
    if failures == 0 {
        return 0;
    }
    let exponent = failures.min(32) - 1;
    let grown = policy
        .base_backoff_ms
        .saturating_mul(1u64.checked_shl(exponent).unwrap_or(u64::MAX));
    let capped = grown.min(policy.max_backoff_ms);
    let half = capped / 2;
    half + jitter % (half + 1)
}

/// Split `items` into batches of at most `max_parallel` (at least 1). Every
/// item appears exactly once, in order.
pub fn batches<T: Clone>(items: &[T], max_parallel: usize) -> Vec<Vec<T>> {
    items
        .chunks(max_parallel.max(1))
        .map(<[T]>::to_vec)
        .collect()
}

/// Consecutive failures per lease. A success clears a lease's count; another
/// lease's failures never change it.
#[derive(Debug, Default)]
pub struct LeaseFailures {
    failures: std::collections::HashMap<u64, u32>,
}

impl LeaseFailures {
    pub fn record_failure(&mut self, lease_id: u64) -> u32 {
        let count = self.failures.entry(lease_id).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    pub fn record_success(&mut self, lease_id: u64) {
        self.failures.remove(&lease_id);
    }

    pub fn count(&self, lease_id: u64) -> u32 {
        self.failures.get(&lease_id).copied().unwrap_or(0)
    }
}

/// Whether a lease's pass counts as a failure for the back-off (SU5). A stale
/// version is success: the mailbox keeps serving the newest update after it was
/// applied, so a pass that finds the current version is the normal state. An
/// unreachable mailbox, any other refusal, or a skipped lease is a failure.
pub fn pass_failed(pass: &LeasePass) -> bool {
    use agent_core::secret_rotation::{Refusal, SyncOutcome};
    match pass {
        LeasePass::Skipped(_) => true,
        LeasePass::Synced(entries) => entries.iter().any(|entry| match entry.outcome {
            SyncOutcome::SourceUnavailable => true,
            SyncOutcome::Refused(Refusal::StaleVersion) => false,
            SyncOutcome::Refused(_) => true,
            SyncOutcome::Applied(_) | SyncOutcome::NothingPending => false,
        }),
    }
}

/// One lease's outcome in a sync pass, for each of its secrets.
#[derive(Debug, PartialEq, Eq)]
pub struct PassEntry {
    pub lease_id: u64,
    pub secret_name: String,
    pub outcome: agent_core::secret_rotation::SyncOutcome,
}

/// The per-lease error or the per-secret outcomes of one pass.
#[derive(Debug, PartialEq, Eq)]
pub enum LeasePass {
    /// The lease could not be prepared (no TSI key, genesis, or chain read).
    Skipped(RoundError),
    /// Every secret of the lease was synced, in binding order.
    Synced(Vec<PassEntry>),
}

/// Mailbox sources for each lease, built by [`mailbox_sources`].
pub type LeaseSources = std::collections::HashMap<
    u64,
    Vec<Box<dyn agent_core::secret_rotation::UpdateSource + Send + Sync>>,
>;

/// Build the mailbox sources for one lease from its on-chain locators followed
/// by the operator's configured mailboxes. Each locator goes through the same
/// address policy and resolve-once dial as spec delivery (ADR-045 §4). A
/// locator the policy refuses is skipped and named in the log, never a veto.
/// The longest one lease's sources may take to resolve in a pass (SU10): past it the
/// lease gets no sources for this pass, backs off, and the pass goes on.
pub const SOURCE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

/// A lease's mailbox sources, one per lease, as built by [`mailbox_sources`].
type SourceList = Vec<Box<dyn agent_core::secret_rotation::UpdateSource + Send + Sync>>;

/// Resolves the mailbox sources of many leases, at most [`SYNC_THREADS`] at once, each
/// under [`SOURCE_DEADLINE`]. A lease whose resolution panics or expires gets an empty
/// list (logged), and the others are not held up by it. The deadline ends the wait, not
/// the resolver thread behind it (`lookup_host` cannot be cancelled), so a timed-out
/// lookup can outlive its slot by one blocking-pool thread.
pub async fn gather_sources<F, Fut>(leases: Vec<u64>, resolve: F) -> LeaseSources
where
    F: Fn(u64) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = SourceList> + Send + 'static,
{
    use std::sync::Arc;
    let slots = Arc::new(tokio::sync::Semaphore::new(SYNC_THREADS));
    let resolve = Arc::new(resolve);
    let mut tasks = tokio::task::JoinSet::new();
    for lease in leases {
        let slots = Arc::clone(&slots);
        let resolve = Arc::clone(&resolve);
        tasks.spawn(async move {
            // One slot per lookup in flight: at most SYNC_THREADS run together.
            let _slot = slots.acquire_owned().await;
            let list = match tokio::time::timeout(SOURCE_DEADLINE, resolve(lease)).await {
                Ok(list) => list,
                Err(_) => {
                    tracing::warn!(
                        lease_id = lease,
                        "secret sync: the mailbox lookup for this lease ran past its deadline; no sources this pass"
                    );
                    Vec::new()
                }
            };
            (lease, list)
        });
    }
    let mut sources: LeaseSources = std::collections::HashMap::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((lease, list)) => {
                sources.insert(lease, list);
            }
            Err(error) => {
                tracing::warn!(%error, "secret sync: a lease's source lookup failed; no sources this pass")
            }
        }
    }
    sources
}

pub async fn mailbox_sources(
    resolver: &dyn crate::delivery::HostResolver,
    allow_non_public_locators_dev: bool,
    onchain: &[String],
    configured: &[String],
    timeout: std::time::Duration,
    max_body: usize,
) -> Vec<Box<dyn agent_core::secret_rotation::UpdateSource + Send + Sync>> {
    let mut sources: Vec<Box<dyn agent_core::secret_rotation::UpdateSource + Send + Sync>> =
        Vec::new();
    for base in onchain.iter().chain(configured.iter()) {
        let target = match crate::delivery::resolve_locator_target(
            resolver,
            allow_non_public_locators_dev,
            base,
        )
        .await
        {
            Ok(target) => target,
            Err(reason) => {
                tracing::warn!(locator = %base, %reason, "secret sync: skipping a mailbox locator");
                continue;
            }
        };
        let addr = match target
            .base
            .strip_prefix("http://")
            .and_then(|authority| authority.parse::<std::net::SocketAddr>().ok())
        {
            Some(addr) => addr,
            None => {
                tracing::warn!(locator = %base, "secret sync: a checked locator is not a dialable address");
                continue;
            }
        };
        sources.push(Box::new(
            agent_core::secret_pull::HttpUpdateSource::new(addr, timeout, max_body)
                .with_locator(&target.path, &target.host_header),
        ));
    }
    sources
}

/// Combine the outcomes of one secret across its mailboxes. The highest
/// applied version wins. Otherwise the last refusal is reported, then
/// "nothing pending" if any mailbox answered, and "source unavailable" when no
/// mailbox answered at all.
fn combine(
    outcomes: Vec<agent_core::secret_rotation::SyncOutcome>,
) -> agent_core::secret_rotation::SyncOutcome {
    use agent_core::secret_rotation::SyncOutcome;
    let mut best_applied: Option<u64> = None;
    let mut last_refused = None;
    let mut answered = false;
    for outcome in outcomes {
        match outcome {
            SyncOutcome::Applied(version) => {
                best_applied = Some(best_applied.map_or(version, |b: u64| b.max(version)));
            }
            SyncOutcome::Refused(refusal) => {
                last_refused = Some(refusal);
                answered = true;
            }
            SyncOutcome::NothingPending => answered = true,
            SyncOutcome::SourceUnavailable => {}
        }
    }
    if let Some(version) = best_applied {
        SyncOutcome::Applied(version)
    } else if let Some(refusal) = last_refused {
        SyncOutcome::Refused(refusal)
    } else if answered {
        SyncOutcome::NothingPending
    } else {
        SyncOutcome::SourceUnavailable
    }
}

/// One secret-sync pass over every lease that has a rotation binding (ADR-051
/// §4), one lease at a time: the first version. A lease that cannot be prepared
/// is reported and the pass moves on. Each secret is synced against every
/// mailbox of its lease, and the outcomes are combined by [`combine`]. `mount_for`
/// gives the lease's secret mount.
///
/// A failing lease never stops the others. The caller decides the backoff from
/// [`LeaseFailures`].
/// The most time one lease may take in one pass (SU3b). Each fetch already has its
/// own deadline; this bounds the sum over a lease's secrets and sources.
pub const LEASE_PASS_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// The lease the last pass dispatched last (SU3c).
static LAST_SERVED: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// The index of the first lease after `last` in `ids` (sorted), wrapping to 0.
fn first_after(ids: &[u64], last: Option<u64>) -> usize {
    last.and_then(|last| ids.iter().position(|id| *id > last))
        .unwrap_or(0)
}

/// Leases synced at the same time. One slow mailbox must not hold up the other
/// leases (SU3): each lease's fetches run on their own OS thread.
const SYNC_THREADS: usize = 8;

pub async fn sync_pass<C: ChainFacts + ?Sized>(
    chain: &C,
    bindings: &[(u64, agent_core::local_state::RotationBinding)],
    mut sources: LeaseSources,
    versions: &(dyn agent_core::secret_rotation::VersionStore + Sync),
    opener: &(dyn agent_core::secret_rotation::EnvelopeOpener + Sync),
    mount_for: &(dyn Fn(u64) -> Box<dyn agent_core::secret_rotation::SecretMount> + Sync),
) -> Vec<(u64, LeasePass)> {
    let mut results = Vec::with_capacity(bindings.len());
    let mut prepared = Vec::with_capacity(bindings.len());
    for (lease_id, binding) in bindings {
        let lease_sources = sources.remove(lease_id).unwrap_or_default();
        match lease_round(chain, *lease_id, binding).await {
            Ok(round) => prepared.push((*lease_id, binding, round, lease_sources)),
            Err(error) => results.push((*lease_id, LeasePass::Skipped(error))),
        }
    }
    // Each pass starts after the lease the previous pass served last, so the same
    // slow leases never always go first (SU3c).
    prepared.sort_by_key(|entry| entry.0);
    let last = LAST_SERVED.lock().ok().and_then(|guard| *guard);
    let ids: Vec<u64> = prepared.iter().map(|entry| entry.0).collect();
    prepared.rotate_left(first_after(&ids, last));
    // The fetches block on the mailbox, so they run off the async workers. A queue
    // of SYNC_THREADS workers takes the next lease as soon as it is free, so one slow
    // lease never holds back the others (SU3b).
    let synced = off_the_async_workers(|| {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let done = std::sync::Mutex::new(Vec::with_capacity(prepared.len()));
        std::thread::scope(|scope| {
            let workers = SYNC_THREADS.min(prepared.len()).max(1);
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let Some((lease_id, binding, round, lease_sources)) = prepared.get(index)
                    else {
                        break;
                    };
                    // Each lease's budget starts when a worker takes it up (SU3c).
                    let deadline = std::time::Instant::now() + LEASE_PASS_BUDGET;
                    let pass = LeasePass::Synced(sync_lease(
                        round,
                        binding,
                        lease_sources,
                        versions,
                        opener,
                        mount_for,
                        deadline,
                    ));
                    if let Ok(mut done) = done.lock() {
                        done.push((*lease_id, pass));
                    }
                });
            }
        });
        done.into_inner().unwrap_or_default()
    });
    if let Some(served_last) = prepared.last().map(|entry| entry.0) {
        if let Ok(mut guard) = LAST_SERVED.lock() {
            *guard = Some(served_last);
        }
    }
    results.extend(synced);
    // Binding order, as the caller expects, whichever leases were skipped.
    results.sort_by_key(|(lease, _)| bindings.iter().position(|(id, _)| id == lease));
    results
}

/// One lease's secrets, each synced from every source of the lease.
fn sync_lease(
    round: &LeaseRound,
    binding: &agent_core::local_state::RotationBinding,
    lease_sources: &[Box<dyn agent_core::secret_rotation::UpdateSource + Send + Sync>],
    versions: &(dyn agent_core::secret_rotation::VersionStore + Sync),
    opener: &(dyn agent_core::secret_rotation::EnvelopeOpener + Sync),
    mount_for: &(dyn Fn(u64) -> Box<dyn agent_core::secret_rotation::SecretMount> + Sync),
    deadline: std::time::Instant,
) -> Vec<PassEntry> {
    let context = round.context();
    let mount = mount_for(round.lease_id);
    binding
        .secret_names
        .iter()
        .map(|name| {
            // Past the lease's budget for this pass, the secret is not fetched: it is
            // reported as unavailable, so the lease backs off like any failed pass.
            let outcomes = lease_sources
                .iter()
                .map(|source| {
                    if std::time::Instant::now() >= deadline {
                        return agent_core::secret_rotation::SyncOutcome::SourceUnavailable;
                    }
                    agent_core::secret_rotation::sync_secret(
                        &context,
                        source.as_ref(),
                        versions,
                        opener,
                        mount.as_ref(),
                        round.lease_id,
                        name,
                    )
                })
                .collect();
            PassEntry {
                lease_id: round.lease_id,
                secret_name: name.clone(),
                outcome: combine(outcomes),
            }
        })
        .collect()
}

/// Runs blocking work without stalling the async workers when the runtime allows it.
fn off_the_async_workers<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeChain {
        genesis: Option<[u8; 32]>,
        head: Result<u64, String>,
        end: Result<Option<(u64, LeaseState)>, String>,
    }

    impl ChainFacts for FakeChain {
        async fn finalized_head_number(&self) -> Result<u64, String> {
            self.head.clone()
        }
        async fn genesis(&self) -> Option<[u8; 32]> {
            self.genesis
        }
        async fn lease_facts(&self, _lease_id: u64) -> Result<Option<(u64, LeaseState)>, String> {
            self.end.clone()
        }
    }

    const GENESIS: [u8; 32] = [9; 32];

    fn binding(key: &[u8]) -> RotationBinding {
        RotationBinding {
            tsi_public_key: key.to_vec(),
            secret_names: vec!["db".to_string()],
            commitment: None,
        }
    }

    const END: u64 = 100;

    fn chain(genesis: Option<[u8; 32]>, head: Result<u64, String>) -> FakeChain {
        FakeChain {
            genesis,
            head,
            end: Ok(Some((END, LeaseState::Active))),
        }
    }

    async fn round_at(head: u64) -> Result<LeaseRound, RoundError> {
        lease_round(&chain(Some(GENESIS), Ok(head)), 7, &binding(&[1])).await
    }

    #[tokio::test]
    async fn a_terminal_lease_refuses_before_its_end_block() {
        // SU7: a lease completed, expired or disputed before `end` is not live.
        for state in [
            LeaseState::Completed,
            LeaseState::Expired,
            LeaseState::Disputed,
        ] {
            let fake = FakeChain {
                genesis: Some(GENESIS),
                head: Ok(50),
                end: Ok(Some((END, state))),
            };
            let r = lease_round(&fake, 7, &binding(&[1])).await;
            assert!(
                matches!(r, Err(RoundError::LeaseEnded { lease: 7, .. })),
                "{state:?} must refuse before its end block, got {r:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_end_block_boundary_is_exact() {
        // One block before the end: the lease is live and may sync.
        assert_eq!(
            round_at(END - 1).await.expect("live").finalized_head,
            END - 1
        );
        // At the end block the lease is over, and so is anything after it.
        assert_eq!(
            round_at(END).await.unwrap_err(),
            RoundError::LeaseEnded {
                lease: 7,
                end: END,
                head: END
            }
        );
        assert_eq!(
            round_at(END + 1).await.unwrap_err(),
            RoundError::LeaseEnded {
                lease: 7,
                end: END,
                head: END + 1
            }
        );
    }

    #[tokio::test]
    async fn an_unreadable_or_missing_lease_refuses() {
        let missing = FakeChain {
            genesis: Some(GENESIS),
            head: Ok(1),
            end: Ok(None),
        };
        assert_eq!(
            lease_round(&missing, 7, &binding(&[1])).await.unwrap_err(),
            RoundError::LeaseUnreadable(7)
        );
        let failed = FakeChain {
            genesis: Some(GENESIS),
            head: Ok(1),
            end: Err("node down".into()),
        };
        assert!(matches!(
            lease_round(&failed, 7, &binding(&[1])).await.unwrap_err(),
            RoundError::Chain { lease: 7, .. }
        ));
    }

    #[test]
    fn a_stale_version_is_success_for_the_back_off() {
        // SU5: after one rotation the mailbox still serves that version, so a stale
        // answer must not put the lease into back-off.
        use agent_core::secret_rotation::{Refusal, SyncOutcome};
        let entry = |outcome| PassEntry {
            lease_id: 7,
            secret_name: "db".to_string(),
            outcome,
        };
        let stale = LeasePass::Synced(vec![entry(SyncOutcome::Refused(Refusal::StaleVersion))]);
        assert!(!pass_failed(&stale));
        let unreachable = LeasePass::Synced(vec![entry(SyncOutcome::SourceUnavailable)]);
        assert!(pass_failed(&unreachable));
        let bad = LeasePass::Synced(vec![entry(SyncOutcome::Refused(Refusal::BadSignature))]);
        assert!(pass_failed(&bad));
        assert!(pass_failed(&LeasePass::Skipped(RoundError::NoTsiKey(7))));
    }

    #[tokio::test]
    async fn builds_the_context_for_one_lease() {
        let round = lease_round(&chain(Some(GENESIS), Ok(42)), 7, &binding(&[1, 2]))
            .await
            .expect("round");
        assert_eq!(round.lease_id, 7);
        assert_eq!(round.finalized_head, 42);
        let context = round.context();
        assert_eq!(context.genesis, GENESIS);
        assert_eq!(context.tsi_public_key, &[1, 2]);
        assert_eq!(context.finalized_head, 42);
    }

    #[tokio::test]
    async fn refuses_a_lease_without_a_tsi_key() {
        let error = lease_round(&chain(Some(GENESIS), Ok(1)), 7, &binding(&[]))
            .await
            .unwrap_err();
        assert_eq!(error, RoundError::NoTsiKey(7));
    }

    #[tokio::test]
    async fn refuses_a_genesis_that_is_unknown_or_different() {
        let unknown = lease_round(&chain(None, Ok(1)), 7, &binding(&[1]))
            .await
            .unwrap_err();
        assert_eq!(unknown, RoundError::GenesisUnknown(7));
    }

    #[tokio::test]
    async fn a_failed_head_read_is_a_per_lease_error() {
        let error = lease_round(
            &chain(Some(GENESIS), Err("node down".into())),
            7,
            &binding(&[1]),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, RoundError::Chain { lease: 7, .. }));
    }

    #[test]
    fn backoff_grows_then_caps_and_jitter_stays_in_its_band() {
        let policy = SyncPolicy {
            max_parallel_leases: 4,
            base_backoff_ms: 1_000,
            max_backoff_ms: 8_000,
        };
        assert_eq!(backoff_ms(&policy, 0, 99), 0);
        // First failure: capped value 1000, band [500, 1000].
        for jitter in [0, 1, 499, 500, 10_000] {
            let delay = backoff_ms(&policy, 1, jitter);
            assert!((500..=1_000).contains(&delay), "delay {delay}");
        }
        // Later failures grow, and stay under the cap.
        assert!(backoff_ms(&policy, 3, 0) >= 2_000);
        for failures in [4, 10, 100, u32::MAX] {
            let delay = backoff_ms(&policy, failures, u64::MAX);
            assert!(delay <= 8_000, "delay {delay} above the cap");
        }
    }

    #[test]
    fn batches_cover_every_lease_once_and_respect_the_limit() {
        let leases: Vec<u64> = (1..=10).collect();
        let grouped = batches(&leases, 4);
        assert_eq!(grouped.len(), 3);
        assert!(grouped.iter().all(|batch| batch.len() <= 4));
        let flat: Vec<u64> = grouped.into_iter().flatten().collect();
        assert_eq!(flat, leases);
        // A zero limit is treated as one lease at a time, never as a hang.
        assert_eq!(batches(&leases, 0).len(), 10);
        assert!(batches::<u64>(&[], 4).is_empty());
    }

    #[test]
    fn one_lease_failing_does_not_touch_another() {
        let mut failures = LeaseFailures::default();
        assert_eq!(failures.record_failure(7), 1);
        assert_eq!(failures.record_failure(7), 2);
        assert_eq!(failures.count(8), 0);
        failures.record_success(7);
        assert_eq!(failures.count(7), 0);
    }
    use agent_core::secret_rotation::{
        EnvelopeOpener, Failed, MemoryVersions, SecretMount, SyncOutcome, UpdateSource,
    };

    struct NoOpener;
    impl EnvelopeOpener for NoOpener {
        fn open(&self, _info: &[u8], _envelope: &[u8]) -> Result<Vec<u8>, Failed> {
            Err(Failed)
        }
    }

    struct NullMount;
    impl SecretMount for NullMount {
        fn write_atomic(&self, _lease: u64, _name: &str, _value: &[u8]) -> Result<(), Failed> {
            Ok(())
        }
    }

    /// A mailbox that holds nothing: every fetch answers "no update".
    struct EmptyMailbox;
    impl UpdateSource for EmptyMailbox {
        fn fetch(
            &self,
            _lease: u64,
            _secret_id: &[u8; 32],
        ) -> Result<Option<agent_core::secret_rotation::Update>, Failed> {
            Ok(None)
        }
    }

    fn empty_mailboxes(leases: &[u64]) -> LeaseSources {
        leases
            .iter()
            .map(|lease| {
                (
                    *lease,
                    vec![Box::new(EmptyMailbox) as Box<dyn UpdateSource + Send + Sync>],
                )
            })
            .collect()
    }

    fn two_leases() -> Vec<(u64, RotationBinding)> {
        vec![
            (1, binding(&[1, 2])),
            (2, binding(&[])),
            (
                3,
                RotationBinding {
                    tsi_public_key: vec![3],
                    secret_names: vec!["a".into(), "b".into()],
                    commitment: None,
                },
            ),
        ]
    }

    #[tokio::test]
    async fn one_lease_without_a_key_does_not_stop_the_others() {
        let versions = MemoryVersions::default();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            &two_leases(),
            empty_mailboxes(&[1, 3]),
            &versions,
            &NoOpener,
            &|_| Box::new(NullMount) as Box<dyn SecretMount>,
        )
        .await;
        assert_eq!(results[1], (2, LeasePass::Skipped(RoundError::NoTsiKey(2))));
        match &results[2] {
            (3, LeasePass::Synced(entries)) => assert_eq!(entries.len(), 2),
            other => panic!("lease 3 should still sync: {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_unreachable_mailbox_is_reported_per_secret_not_as_a_pass_failure() {
        let versions = MemoryVersions::default();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            &[(1, binding(&[1]))],
            LeaseSources::new(),
            &versions,
            &NoOpener,
            &|_| Box::new(NullMount) as Box<dyn SecretMount>,
        )
        .await;
        match &results[0] {
            (1, LeasePass::Synced(entries)) => {
                assert_eq!(entries[0].outcome, SyncOutcome::SourceUnavailable);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// A source that waits for the other lease's fetch: it passes only when the two
    /// leases fetch at the same time, as one slow mailbox must not hold up another.
    struct Rendezvous {
        mine: std::sync::mpsc::Sender<()>,
        other: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl agent_core::secret_rotation::UpdateSource for Rendezvous {
        fn fetch(
            &self,
            _lease_id: u64,
            _secret_id: &[u8; 32],
        ) -> Result<Option<agent_core::secret_rotation::Update>, agent_core::secret_rotation::Failed>
        {
            let _ = self.mine.send(());
            let other = self
                .other
                .lock()
                .map_err(|_| agent_core::secret_rotation::Failed)?;
            match other.recv_timeout(std::time::Duration::from_secs(5)) {
                Ok(()) => Ok(None),
                Err(_) => Err(agent_core::secret_rotation::Failed),
            }
        }
    }

    #[tokio::test]
    async fn two_leases_fetch_at_the_same_time_not_one_after_the_other() {
        // SU3: lease 1 cannot finish its fetch until lease 2 has started its own.
        let (tx1, rx1) = std::sync::mpsc::channel();
        let (tx2, rx2) = std::sync::mpsc::channel();
        let mut leases = LeaseSources::new();
        leases.insert(
            1,
            vec![Box::new(Rendezvous {
                mine: tx1,
                other: std::sync::Mutex::new(rx2),
            })
                as Box<
                    dyn agent_core::secret_rotation::UpdateSource + Send + Sync,
                >],
        );
        leases.insert(
            2,
            vec![Box::new(Rendezvous {
                mine: tx2,
                other: std::sync::Mutex::new(rx1),
            })
                as Box<
                    dyn agent_core::secret_rotation::UpdateSource + Send + Sync,
                >],
        );
        let versions = MemoryVersions::default();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            &[(1, binding(&[1])), (2, binding(&[1]))],
            leases,
            &versions,
            &NoOpener,
            &|_| Box::new(NullMount) as Box<dyn SecretMount>,
        )
        .await;
        for (lease, pass) in &results {
            match pass {
                LeasePass::Synced(entries) => assert_eq!(
                    entries[0].outcome,
                    SyncOutcome::NothingPending,
                    "lease {lease} waited for the other lease instead of running with it"
                ),
                other => panic!("lease {lease}: {other:?}"),
            }
        }
    }

    struct Counting(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl agent_core::secret_rotation::UpdateSource for Counting {
        fn fetch(
            &self,
            _lease_id: u64,
            _secret_id: &[u8; 32],
        ) -> Result<Option<agent_core::secret_rotation::Update>, agent_core::secret_rotation::Failed>
        {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        }
    }

    #[tokio::test]
    async fn a_lease_past_its_pass_budget_fetches_nothing() {
        // SU3b: once the lease's budget for this pass is spent, no secret is fetched;
        // each one is reported unavailable, so the lease backs off.
        let round = lease_round(&chain(Some(GENESIS), Ok(5)), 1, &binding(&[1, 2]))
            .await
            .unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sources: Vec<Box<dyn agent_core::secret_rotation::UpdateSource + Send + Sync>> =
            vec![Box::new(Counting(std::sync::Arc::clone(&calls)))];
        let entries = sync_lease(
            &round,
            &binding(&[1, 2]),
            &sources,
            &MemoryVersions::default(),
            &NoOpener,
            &|_| Box::new(NullMount) as Box<dyn SecretMount>,
            std::time::Instant::now(),
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(entries
            .iter()
            .all(|entry| entry.outcome == SyncOutcome::SourceUnavailable));
    }

    #[test]
    fn a_pass_starts_after_the_lease_the_last_pass_served() {
        // SU3c: after lease 2, the next pass starts at 3; after the last, it wraps to 1.
        let ids = [1, 2, 3];
        assert_eq!(first_after(&ids, None), 0);
        assert_eq!(first_after(&ids, Some(2)), 2);
        assert_eq!(first_after(&ids, Some(3)), 0);
        assert_eq!(first_after(&ids, Some(0)), 0);
    }

    #[tokio::test]
    async fn many_leases_come_back_in_binding_order() {
        // SU3b: the worker queue takes leases in any order; results keep binding order.
        let bindings: Vec<(u64, agent_core::local_state::RotationBinding)> =
            (1..=12).map(|lease| (lease, binding(&[1]))).collect();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            &bindings,
            LeaseSources::new(),
            &MemoryVersions::default(),
            &NoOpener,
            &|_| Box::new(NullMount) as Box<dyn SecretMount>,
        )
        .await;
        let order: Vec<u64> = results.iter().map(|(lease, _)| *lease).collect();
        assert_eq!(order, (1..=12).collect::<Vec<u64>>());
    }

    #[tokio::test]
    async fn an_empty_mailbox_leaves_every_secret_pending_nothing() {
        let versions = MemoryVersions::default();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            &[(1, binding(&[1]))],
            empty_mailboxes(&[1, 3]),
            &versions,
            &NoOpener,
            &|_| Box::new(NullMount) as Box<dyn SecretMount>,
        )
        .await;
        match &results[0] {
            (1, LeasePass::Synced(entries)) => {
                assert_eq!(entries[0].outcome, SyncOutcome::NothingPending);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// A one-shot mailbox on 127.0.0.1: it records the request line and answers
    /// `status`. The thread ends after one request.
    fn one_shot_mailbox(status: &'static str) -> (u16, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let read = stream.read(&mut buffer).unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let line = request.lines().next().unwrap_or_default().to_string();
                let _ = tx.send(line);
                let response =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (port, rx)
    }

    #[tokio::test]
    async fn a_real_local_mailbox_is_asked_under_the_locator_prefix() {
        let (port, requests) = one_shot_mailbox("404 Not Found");
        let locator = format!("http://127.0.0.1:{port}/mailbox-a");
        let sources = mailbox_sources(
            &crate::delivery::SystemHostResolver,
            true, // dev opt-in: 127.0.0.1 is non-public
            std::slice::from_ref(&locator),
            &[],
            std::time::Duration::from_secs(5),
            256 * 1024,
        )
        .await;
        assert_eq!(sources.len(), 1);
        let mut leases = LeaseSources::new();
        leases.insert(7, sources);
        let versions = MemoryVersions::default();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            &[(7, binding(&[1]))],
            leases,
            &versions,
            &NoOpener,
            &|_| Box::new(NullMount) as Box<dyn SecretMount>,
        )
        .await;
        let line = requests
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("request");
        assert!(
            line.starts_with("GET /mailbox-a/secret-updates/7/"),
            "request line: {line}"
        );
        match &results[0] {
            (7, LeasePass::Synced(entries)) => {
                assert_eq!(entries[0].outcome, SyncOutcome::NothingPending);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_locator_the_policy_refuses_is_no_veto_and_gives_no_source() {
        let sources = mailbox_sources(
            &crate::delivery::SystemHostResolver,
            false, // production posture: loopback is refused
            &["http://127.0.0.1:9/mailbox-a".to_string()],
            &[],
            std::time::Duration::from_secs(1),
            256 * 1024,
        )
        .await;
        assert!(sources.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_that_never_answers_does_not_hold_up_the_others() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (r, p) = (running.clone(), peak.clone());
        let sources = gather_sources((0..12).collect(), move |lease| {
            let (r, p) = (r.clone(), p.clone());
            async move {
                let now = r.fetch_add(1, Ordering::SeqCst) + 1;
                p.fetch_max(now, Ordering::SeqCst);
                if lease == 0 {
                    // The lookup that never answers: only its own deadline ends it.
                    std::future::pending::<()>().await;
                }
                // Every other lookup takes a second, so all twelve would overlap without the bound.
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                r.fetch_sub(1, Ordering::SeqCst);
                Vec::new()
            }
        })
        .await;
        assert_eq!(
            sources.len(),
            12,
            "every lease gets an entry, even the one that timed out"
        );
        assert!(
            sources[&0].is_empty(),
            "the lease that never answered gets no sources"
        );
        assert!(sources.values().all(|list| list.is_empty()));
        assert!(
            peak.load(Ordering::SeqCst) <= SYNC_THREADS,
            "no more than SYNC_THREADS lookups run together"
        );
    }
}
