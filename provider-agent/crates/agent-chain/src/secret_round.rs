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
    /// The genesis hash the chain is bound to, when the source knows it.
    fn genesis(&self) -> Option<[u8; 32]>;
}

impl<T: ChainVerifier + ?Sized> ChainFacts for T {
    async fn finalized_head_number(&self) -> Result<u64, String> {
        ChainVerifier::finalized_head(self)
            .await
            .map(|head| head.number)
            .map_err(|error| error.to_string())
    }

    fn genesis(&self) -> Option<[u8; 32]> {
        ChainVerifier::genesis_hash(self)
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
    /// The chain's genesis is not the one this Agent is configured for.
    #[error("the chain's genesis differs from the configured one: refusing to sync lease {0}")]
    GenesisMismatch(u64),
    /// The chain read failed.
    #[error("chain read failed for lease {lease}: {reason}")]
    Chain { lease: u64, reason: String },
}

/// Build one lease's round context. Refuses on any mismatch; never guesses.
pub async fn lease_round<C: ChainFacts + ?Sized>(
    chain: &C,
    configured_genesis: [u8; 32],
    lease_id: u64,
    binding: &RotationBinding,
) -> Result<LeaseRound, RoundError> {
    if binding.tsi_public_key.is_empty() {
        return Err(RoundError::NoTsiKey(lease_id));
    }
    let genesis = chain
        .genesis()
        .ok_or(RoundError::GenesisUnknown(lease_id))?;
    if genesis != configured_genesis {
        return Err(RoundError::GenesisMismatch(lease_id));
    }
    let finalized_head =
        chain
            .finalized_head_number()
            .await
            .map_err(|reason| RoundError::Chain {
                lease: lease_id,
                reason,
            })?;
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

/// The loop's memory between passes: which leases are in backoff, and until
/// when. A lease is due when it is not in backoff. A failed pass for a lease
/// extends its backoff; a clean pass clears it. Other leases are unaffected.
pub struct SyncState {
    policy: SyncPolicy,
    failures: LeaseFailures,
    next_attempt: std::collections::HashMap<u64, std::time::Instant>,
}

impl SyncState {
    pub fn new(policy: SyncPolicy) -> Self {
        Self {
            policy,
            failures: LeaseFailures::default(),
            next_attempt: std::collections::HashMap::new(),
        }
    }

    /// The bindings whose lease is not in backoff at `now`, in order.
    pub fn due(
        &self,
        bindings: Vec<(u64, agent_core::local_state::RotationBinding)>,
        now: std::time::Instant,
    ) -> Vec<(u64, agent_core::local_state::RotationBinding)> {
        bindings
            .into_iter()
            .filter(|(lease, _)| !self.in_backoff(*lease, now))
            .collect()
    }

    pub fn in_backoff(&self, lease_id: u64, now: std::time::Instant) -> bool {
        self.next_attempt.get(&lease_id).is_some_and(|at| *at > now)
    }

    /// Fold one pass's results into the backoff state.
    pub fn record(&mut self, results: &[(u64, LeasePass)], now: std::time::Instant) {
        for (lease, pass) in results {
            let failed = match pass {
                LeasePass::Skipped(_) => true,
                LeasePass::Synced(entries) => entries.iter().any(|entry| {
                    matches!(
                        entry.outcome,
                        agent_core::secret_rotation::SyncOutcome::SourceUnavailable
                            | agent_core::secret_rotation::SyncOutcome::Refused(_)
                    )
                }),
            };
            if failed {
                let count = self.failures.record_failure(*lease);
                let jitter = u64::from(count).wrapping_mul(7919) ^ *lease;
                let delay = backoff_ms(&self.policy, count, jitter);
                self.next_attempt
                    .insert(*lease, now + std::time::Duration::from_millis(delay));
            } else {
                self.failures.record_success(*lease);
                self.next_attempt.remove(lease);
            }
        }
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
pub async fn sync_pass<C: ChainFacts + ?Sized>(
    chain: &C,
    configured_genesis: [u8; 32],
    bindings: &[(u64, agent_core::local_state::RotationBinding)],
    mut sources: LeaseSources,
    versions: &(dyn agent_core::secret_rotation::VersionStore + Sync),
    opener: &(dyn agent_core::secret_rotation::EnvelopeOpener + Sync),
    mount_for: &(dyn Fn(u64) -> Box<dyn agent_core::secret_rotation::SecretMount> + Sync),
) -> Vec<(u64, LeasePass)> {
    let mut results = Vec::with_capacity(bindings.len());
    for (lease_id, binding) in bindings {
        let lease_sources = sources.remove(lease_id).unwrap_or_default();
        let round = match lease_round(chain, configured_genesis, *lease_id, binding).await {
            Ok(round) => round,
            Err(error) => {
                results.push((*lease_id, LeasePass::Skipped(error)));
                continue;
            }
        };
        let context = round.context();
        let mount = mount_for(*lease_id);
        let entries = binding
            .secret_names
            .iter()
            .map(|name| {
                let outcomes = lease_sources
                    .iter()
                    .map(|source| {
                        agent_core::secret_rotation::sync_secret(
                            &context,
                            source.as_ref(),
                            versions,
                            opener,
                            mount.as_ref(),
                            *lease_id,
                            name,
                        )
                    })
                    .collect();
                PassEntry {
                    lease_id: *lease_id,
                    secret_name: name.clone(),
                    outcome: combine(outcomes),
                }
            })
            .collect();
        results.push((*lease_id, LeasePass::Synced(entries)));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeChain {
        genesis: Option<[u8; 32]>,
        head: Result<u64, String>,
    }

    impl ChainFacts for FakeChain {
        async fn finalized_head_number(&self) -> Result<u64, String> {
            self.head.clone()
        }
        fn genesis(&self) -> Option<[u8; 32]> {
            self.genesis
        }
    }

    const GENESIS: [u8; 32] = [9; 32];

    fn binding(key: &[u8]) -> RotationBinding {
        RotationBinding {
            tsi_public_key: key.to_vec(),
            secret_names: vec!["db".to_string()],
        }
    }

    fn chain(genesis: Option<[u8; 32]>, head: Result<u64, String>) -> FakeChain {
        FakeChain { genesis, head }
    }

    #[tokio::test]
    async fn builds_the_context_for_one_lease() {
        let round = lease_round(&chain(Some(GENESIS), Ok(42)), GENESIS, 7, &binding(&[1, 2]))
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
        let error = lease_round(&chain(Some(GENESIS), Ok(1)), GENESIS, 7, &binding(&[]))
            .await
            .unwrap_err();
        assert_eq!(error, RoundError::NoTsiKey(7));
    }

    #[tokio::test]
    async fn refuses_a_genesis_that_is_unknown_or_different() {
        let unknown = lease_round(&chain(None, Ok(1)), GENESIS, 7, &binding(&[1]))
            .await
            .unwrap_err();
        assert_eq!(unknown, RoundError::GenesisUnknown(7));
        let other = lease_round(&chain(Some([8; 32]), Ok(1)), GENESIS, 7, &binding(&[1]))
            .await
            .unwrap_err();
        assert_eq!(other, RoundError::GenesisMismatch(7));
    }

    #[tokio::test]
    async fn a_failed_head_read_is_a_per_lease_error() {
        let error = lease_round(
            &chain(Some(GENESIS), Err("node down".into())),
            GENESIS,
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
                },
            ),
        ]
    }

    #[tokio::test]
    async fn one_lease_without_a_key_does_not_stop_the_others() {
        let versions = MemoryVersions::default();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            GENESIS,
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
            GENESIS,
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

    #[tokio::test]
    async fn an_empty_mailbox_leaves_every_secret_pending_nothing() {
        let versions = MemoryVersions::default();
        let results = sync_pass(
            &chain(Some(GENESIS), Ok(5)),
            GENESIS,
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
            GENESIS,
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
}

#[cfg(test)]
mod loop_tests {
    //! The pass end to end over a real local HTTP mailbox: lease 1 rotates from
    //! version 1 to version 2 across passes, a replay of version 2 is refused,
    //! and lease 2's update is signed by the wrong key so it is always refused
    //! and backs off. Envelopes are really sealed with the Agent's X-Wing key.

    use super::*;
    use crate::hybridkem;
    use crate::secret_opener::ProviderEnvelopeOpener;
    use agent_core::composite::{CompositeKeyPair, ParamSet};
    use agent_core::secret_rotation::{
        Failed, MemoryVersions, SecretMount, SyncOutcome, UpdateSource,
    };
    use agent_core::secret_update;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const GENESIS: [u8; 32] = [9; 32];
    const NOT_AFTER: u64 = 1_000;

    struct FixedChain;
    impl ChainFacts for FixedChain {
        async fn finalized_head_number(&self) -> Result<u64, String> {
            Ok(5)
        }
        fn genesis(&self) -> Option<[u8; 32]> {
            Some(GENESIS)
        }
    }

    /// Records every write the Agent makes, for the assertions.
    #[derive(Default)]
    struct Writes(Mutex<Vec<(u64, String, Vec<u8>)>>);

    struct MountHandle(Arc<Writes>);
    impl SecretMount for MountHandle {
        fn write_atomic(&self, lease: u64, name: &str, value: &[u8]) -> Result<(), Failed> {
            self.0
                 .0
                .lock()
                .unwrap()
                .push((lease, name.to_string(), value.to_vec()));
            Ok(())
        }
    }

    fn tsi(seed: u8) -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[seed; 64]).unwrap()
    }

    /// A signed, sealed update: the value is sealed to `recipient` under the
    /// update's own info, and the TSI signs the digest over the envelope.
    fn signed_update(
        signer: &CompositeKeyPair,
        recipient: &hybridkem::PublicKey,
        lease: u64,
        name: &str,
        version: u64,
        value: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let sid = secret_update::secret_id(name);
        let info = secret_update::info(&GENESIS, lease, &sid, version);
        let envelope = hybridkem::seal(recipient, &info, value).expect("seal");
        let digest =
            secret_update::signing_digest(&GENESIS, lease, &sid, version, NOT_AFTER, &envelope);
        let signature = signer
            .sign(secret_update::COMPOSITE_CONTEXT, &digest)
            .expect("sign");
        (envelope, signature)
    }

    fn http_reply(headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
        let mut head = String::from("HTTP/1.1 200 OK\r\n");
        for (key, value) in headers {
            head.push_str(&format!("{key}: {value}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    fn update_reply(
        tsi_public: &[u8],
        signer: &CompositeKeyPair,
        recipient: &hybridkem::PublicKey,
        lease: u64,
        version: u64,
        value: &[u8],
    ) -> Vec<u8> {
        let (envelope, signature) = signed_update(signer, recipient, lease, "db", version, value);
        http_reply(
            &[
                ("x-openinfra-secret-version", version.to_string()),
                ("x-openinfra-secret-not-after", NOT_AFTER.to_string()),
                ("x-openinfra-secret-tsi-signature", hex::encode(&signature)),
            ],
            &envelope,
        )
    }

    /// A mailbox on 127.0.0.1 that answers each request from `served`, keyed by
    /// the request path. Unknown paths get 404.
    fn mailbox(served: Arc<Mutex<HashMap<String, Vec<u8>>>>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                let reply = served
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned()
                    .unwrap_or_else(|| {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    });
                let _ = stream.write_all(&reply);
            }
        });
        port
    }

    fn path(lease: u64) -> String {
        format!(
            "/mb/secret-updates/{lease}/{}",
            hex::encode(secret_update::secret_id("db"))
        )
    }

    async fn sources_for(port: u16, leases: &[u64]) -> LeaseSources {
        let locator = format!("http://127.0.0.1:{port}/mb");
        let mut sources: LeaseSources = HashMap::new();
        for lease in leases {
            sources.insert(
                *lease,
                mailbox_sources(
                    &crate::delivery::SystemHostResolver,
                    true,
                    std::slice::from_ref(&locator),
                    &[],
                    Duration::from_secs(5),
                    256 * 1024,
                )
                .await,
            );
        }
        sources
    }

    #[tokio::test]
    async fn one_lease_rotates_one_fails_and_backoff_stays_per_lease() {
        let (recipient, private) = hybridkem::generate_keypair().unwrap();
        let good = tsi(0x42);
        let wrong = tsi(0x43);
        let served = Arc::new(Mutex::new(HashMap::new()));
        // Lease 1: version 1 is published. Lease 2: signed by the wrong key.
        served.lock().unwrap().insert(
            path(1),
            update_reply(&good.public_key(), &good, &recipient, 1, 1, b"v1"),
        );
        served.lock().unwrap().insert(
            path(2),
            update_reply(&good.public_key(), &wrong, &recipient, 2, 1, b"forged"),
        );
        let port = mailbox(Arc::clone(&served));
        let bindings = vec![
            (
                1,
                agent_core::local_state::RotationBinding {
                    tsi_public_key: good.public_key(),
                    secret_names: vec!["db".into()],
                },
            ),
            (
                2,
                agent_core::local_state::RotationBinding {
                    tsi_public_key: good.public_key(),
                    secret_names: vec!["db".into()],
                },
            ),
        ];
        let opener = ProviderEnvelopeOpener::new(private);
        let versions = MemoryVersions::default();
        let writes = Arc::new(Writes::default());
        let mut state = SyncState::new(SyncPolicy {
            max_parallel_leases: 4,
            base_backoff_ms: 1_000,
            max_backoff_ms: 8_000,
        });
        let t0 = Instant::now();

        // Pass 1: lease 1 applies v1, lease 2 is refused.
        let due = state.due(bindings.clone(), t0);
        let results = sync_pass(
            &FixedChain,
            GENESIS,
            &due,
            sources_for(port, &[1, 2]).await,
            &versions,
            &opener,
            &|_| Box::new(MountHandle(Arc::clone(&writes))) as Box<dyn SecretMount>,
        )
        .await;
        state.record(&results, t0);
        assert_eq!(
            *writes.0.lock().unwrap(),
            vec![(1, "db".to_string(), b"v1".to_vec())]
        );
        assert!(state.in_backoff(2, t0), "the failing lease must back off");
        assert!(!state.in_backoff(1, t0), "the rotating lease must not");

        // Rotation: the mailbox now holds version 2 for lease 1.
        served.lock().unwrap().insert(
            path(1),
            update_reply(&good.public_key(), &good, &recipient, 1, 2, b"v2"),
        );
        let t1 = t0 + Duration::from_secs(60);
        let due = state.due(bindings.clone(), t1);
        assert_eq!(due.len(), 2, "both leases are past their backoff");
        let results = sync_pass(
            &FixedChain,
            GENESIS,
            &due,
            sources_for(port, &[1, 2]).await,
            &versions,
            &opener,
            &|_| Box::new(MountHandle(Arc::clone(&writes))) as Box<dyn SecretMount>,
        )
        .await;
        state.record(&results, t1);
        assert_eq!(
            writes.0.lock().unwrap().last().unwrap(),
            &(1, "db".to_string(), b"v2".to_vec())
        );
        assert_eq!(writes.0.lock().unwrap().len(), 2, "lease 2 wrote nothing");

        // Replay: the same version 2 again is refused, and nothing is written.
        let t2 = t1 + Duration::from_secs(60);
        let due = state.due(bindings, t2);
        let results = sync_pass(
            &FixedChain,
            GENESIS,
            &due,
            sources_for(port, &[1, 2]).await,
            &versions,
            &opener,
            &|_| Box::new(MountHandle(Arc::clone(&writes))) as Box<dyn SecretMount>,
        )
        .await;
        let replayed = results.iter().find(|(lease, _)| *lease == 1).unwrap();
        match &replayed.1 {
            LeasePass::Synced(entries) => {
                assert!(
                    matches!(entries[0].outcome, SyncOutcome::Refused(_)),
                    "a replayed version must be refused, got {:?}",
                    entries[0].outcome
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(writes.0.lock().unwrap().len(), 2, "replay wrote nothing");
    }
}
