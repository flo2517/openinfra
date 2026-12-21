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

impl<T: ChainVerifier> ChainFacts for T {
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
    let genesis = chain.genesis().ok_or(RoundError::GenesisUnknown(lease_id))?;
    if genesis != configured_genesis {
        return Err(RoundError::GenesisMismatch(lease_id));
    }
    let finalized_head = chain
        .finalized_head_number()
        .await
        .map_err(|reason| RoundError::Chain { lease: lease_id, reason })?;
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
}
