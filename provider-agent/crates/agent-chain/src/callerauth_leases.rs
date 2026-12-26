//! Finalized lease reads for the Agent's caller check (ADR-067 §1.2).
//!
//! A thin adapter over the same finalized storage read the pull watcher and
//! the deploy checks already use: `pallet-lease::Leases[lease_id]` at the
//! verified finalized head (ADR-044 §2). It changes no pull or confirmation
//! code. It only decodes the lease and reports the provider, the consumer and
//! whether the lease is active.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use std::time::{Duration, Instant};

use agent_core::callerauth::{
    Authority, CallerAuthError, FinalizedLeases, LeaseView, LeaseViewState,
};
use agent_core::layer_liveness::{FinalizedLeaseWindows, LeaseRead};

use crate::codec::{self, Lease, LeaseState};
use crate::rotation;
use crate::verifier::ChainVerifier;

/// The caller check's view of a decoded lease.
pub fn lease_view(lease: &Lease) -> LeaseView {
    let state = match lease.state {
        LeaseState::Created => LeaseViewState::Created,
        LeaseState::Active => LeaseViewState::Active,
        LeaseState::Completed | LeaseState::Expired | LeaseState::Disputed => LeaseViewState::Ended,
    };
    LeaseView::new(lease.provider, lease.consumer, state)
}

/// One read of `pallet-lease::Leases[lease_id]` at the finalized head.
pub async fn read_finalized_lease(
    chain: &dyn ChainVerifier,
    lease_id: u64,
) -> Result<Option<LeaseView>, CallerAuthError> {
    let key = codec::leases_storage_key(lease_id);
    let raw = chain
        .read_storage_finalized(&key)
        .await
        .map_err(|e| CallerAuthError::ChainRead(e.to_string()))?;
    match raw {
        None => Ok(None),
        Some(bytes) => {
            let lease =
                Lease::decode(&bytes).map_err(|e| CallerAuthError::ChainRead(e.to_string()))?;
            Ok(Some(lease_view(&lease)))
        }
    }
}

/// How long the finalized head may stay where it is before the caller check refuses: a
/// stopped head would let a lease that is over, or a replaced key, pass for ever.
pub const MAX_FINALITY_STALE: Duration = Duration::from_secs(60);

/// Tries of the lease and key reads before the head is found still.
const HEAD_TRIES: usize = 3;

fn chain_error(error: impl std::fmt::Display) -> CallerAuthError {
    CallerAuthError::ChainRead(error.to_string())
}

/// The lease and the key in force for its consumer, both read at one finalized head (ADR-044 Amendment 9).
/// The head is read before and after the two reads, and they are kept only when the head did not move.
/// An absent key entry is the consumer's own account; a failed read is an error, never that.
pub async fn read_authority(
    chain: &dyn ChainVerifier,
    lease_id: u64,
) -> Result<Option<Authority>, CallerAuthError> {
    for _ in 0..HEAD_TRIES {
        let before = chain.finalized_head().await.map_err(chain_error)?;
        let lease = read_finalized_lease(chain, lease_id).await?;
        let key_in_force = match lease {
            Some(lease) => Some(
                rotation::present_key(chain, &lease.consumer)
                    .await
                    .map_err(chain_error)?,
            ),
            None => None,
        };
        let after = chain.finalized_head().await.map_err(chain_error)?;
        if before.number != after.number {
            continue;
        }
        return Ok(match (lease, key_in_force) {
            (Some(lease), Some(key_in_force)) => Some(Authority {
                lease,
                key_in_force,
            }),
            _ => None,
        });
    }
    Err(CallerAuthError::ChainRead(
        "the finalized head moved during the caller check's reads".to_string(),
    ))
}

/// Reads finalized leases through a borrowed [`ChainVerifier`].
pub struct ChainLeases<'a> {
    chain: &'a dyn ChainVerifier,
}

impl<'a> ChainLeases<'a> {
    pub fn new(chain: &'a dyn ChainVerifier) -> Self {
        Self { chain }
    }
}

#[async_trait::async_trait]
impl FinalizedLeases for ChainLeases<'_> {
    async fn authority(&self, lease_id: u64) -> Result<Option<Authority>, CallerAuthError> {
        read_authority(self.chain, lease_id).await
    }
}

impl ChainLeases<'_> {
    /// The lease alone, for callers that do not check the consumer's key.
    pub async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
        Ok(self.authority(lease_id).await?.map(|a| a.lease))
    }
}

/// One finalized lease read, with the finalized head it is checked against (ADR-077 LS3, LS8).
/// The lease is read first and the head second, so the head is never older than the storage
/// read. The head is reported on every answer, including "no lease".
pub async fn read_finalized_lease_window(
    chain: &dyn ChainVerifier,
    lease_id: u64,
) -> Result<LeaseRead, CallerAuthError> {
    let key = codec::leases_storage_key(lease_id);
    let raw = chain
        .read_storage_finalized(&key)
        .await
        .map_err(|e| CallerAuthError::ChainRead(e.to_string()))?;
    let lease = match raw {
        None => None,
        Some(bytes) => {
            let lease =
                Lease::decode(&bytes).map_err(|e| CallerAuthError::ChainRead(e.to_string()))?;
            Some((lease_view(&lease), lease.end))
        }
    };
    let head = chain
        .finalized_head()
        .await
        .map_err(|e| CallerAuthError::ChainRead(e.to_string()))?;
    Ok(LeaseRead {
        head: head.number,
        lease,
    })
}

/// Reads finalized lease windows through an owned [`ChainVerifier`] handle.
pub struct ChainLeaseWindows {
    chain: Arc<dyn ChainVerifier>,
}

impl ChainLeaseWindows {
    pub fn new(chain: Arc<dyn ChainVerifier>) -> Self {
        Self { chain }
    }
}

#[async_trait::async_trait]
impl FinalizedLeaseWindows for ChainLeaseWindows {
    async fn lease_read(&self, lease_id: u64) -> Result<LeaseRead, CallerAuthError> {
        read_finalized_lease_window(self.chain.as_ref(), lease_id).await
    }
}

/// One finalized block's cache: the block number, and the reads made in it.
type BlockCache = (Option<u64>, HashMap<u64, Option<Authority>>);

/// Caches finalized authority reads for one finalized block (ADR-067 condition C6).
/// The cache is dropped when the finalized head number moves, so a read is at most one block old and a
/// flood of requests costs one read per lease per block, not one per request. A head that does not move
/// for [`MAX_FINALITY_STALE`] refuses every read. It owns its chain handle, so it can live inside the
/// Agent's authorization layer.
pub struct CachedLeases {
    chain: Arc<dyn ChainVerifier>,
    state: Mutex<BlockCache>,
    moved: Mutex<Option<(u64, Instant)>>,
}

impl CachedLeases {
    pub fn new(chain: Arc<dyn ChainVerifier>) -> Self {
        Self {
            chain,
            state: Mutex::new((None, HashMap::new())),
            moved: Mutex::new(None),
        }
    }

    /// The lease alone, for callers that do not check the consumer's key.
    pub async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
        Ok(self.authority(lease_id).await?.map(|a| a.lease))
    }

    /// Refuses when the finalized head has not moved for [`MAX_FINALITY_STALE`].
    fn check_moving(&self, number: u64, now: Instant) -> Result<(), CallerAuthError> {
        let mut moved = self.moved.lock().unwrap_or_else(|p| p.into_inner());
        match *moved {
            Some((seen, _)) if seen == number => {}
            _ => *moved = Some((number, now)),
        }
        let since = moved.map(|(_, at)| at).unwrap_or(now);
        if now.duration_since(since) > MAX_FINALITY_STALE {
            return Err(CallerAuthError::ChainRead(format!(
                "the finalized head has not moved for {} s",
                MAX_FINALITY_STALE.as_secs()
            )));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl FinalizedLeases for CachedLeases {
    async fn authority(&self, lease_id: u64) -> Result<Option<Authority>, CallerAuthError> {
        let head = self.chain.finalized_head().await.map_err(chain_error)?;
        self.check_moving(head.number, Instant::now())?;
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.0 != Some(head.number) {
                state.0 = Some(head.number);
                state.1.clear();
            }
            if let Some(hit) = state.1.get(&lease_id) {
                return Ok(*hit);
            }
        }
        let fetched = read_authority(self.chain.as_ref(), lease_id).await?;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.0 == Some(head.number) {
            state.1.insert(lease_id, fetched);
        }
        Ok(fetched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn an_active_lease_reports_its_consumer_and_state() {
        let chain = TestChain::new();
        let lease = chain.lease([0x11; 32], LeaseState::Active);
        chain.with_lease(7, &lease);
        let leases = ChainLeases::new(&chain);
        let view = leases.lease(7).await.unwrap().expect("lease is finalized");
        assert_eq!(view.provider, lease.provider);
        assert_eq!(view.consumer, lease.consumer);
        assert!(view.active);
    }

    #[tokio::test]
    async fn a_lease_read_carries_its_end_and_the_head_it_was_read_at() {
        let chain = TestChain::new();
        let lease = chain.lease([0x11; 32], LeaseState::Active);
        chain.with_lease(7, &lease);
        chain.finalized_number.store(123, Ordering::SeqCst);
        let read = ChainLeaseWindows::new(Arc::new(chain))
            .lease_read(7)
            .await
            .unwrap();
        assert_eq!(read.head, 123);
        let (view, ends_at) = read.lease.expect("lease is finalized");
        assert_eq!(ends_at, lease.end);
        assert!(view.active);
    }

    #[tokio::test]
    async fn a_missing_lease_still_reports_the_head() {
        let chain = TestChain::new();
        chain.finalized_number.store(77, Ordering::SeqCst);
        let read = ChainLeaseWindows::new(Arc::new(chain))
            .lease_read(99)
            .await
            .unwrap();
        assert_eq!(
            read,
            LeaseRead {
                head: 77,
                lease: None
            }
        );
    }

    #[tokio::test]
    async fn a_completed_lease_is_not_active() {
        let chain = TestChain::new();
        let lease = chain.lease([0x11; 32], LeaseState::Completed);
        chain.with_lease(7, &lease);
        let view = ChainLeases::new(&chain).lease(7).await.unwrap().unwrap();
        assert!(!view.active);
    }

    #[tokio::test]
    async fn a_missing_lease_is_none_not_an_error() {
        let chain = TestChain::new();
        assert_eq!(ChainLeases::new(&chain).lease(99).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_failed_read_is_reported_not_treated_as_missing() {
        let chain = TestChain::new();
        chain.fail_reads.store(true, Ordering::SeqCst);
        let err = ChainLeases::new(&chain).lease(7).await.unwrap_err();
        assert!(matches!(err, CallerAuthError::ChainRead(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn a_cached_lease_is_reused_within_one_finalized_block() {
        let chain = Arc::new(TestChain::new());
        let lease = chain.lease([0x11; 32], LeaseState::Active);
        chain.with_lease(7, &lease);
        let leases = CachedLeases::new(chain.clone());
        assert!(leases.lease(7).await.unwrap().unwrap().active);
        // The lease completes, but the finalized block has not moved yet.
        let done = chain.lease([0x11; 32], LeaseState::Completed);
        chain.with_lease(7, &done);
        assert!(leases.lease(7).await.unwrap().unwrap().active);
        // The next finalized block drops the cache.
        chain.finalized_number.fetch_add(1, Ordering::SeqCst);
        assert!(!leases.lease(7).await.unwrap().unwrap().active);
    }

    #[tokio::test]
    async fn the_owned_cache_is_usable_behind_a_dyn_handle() {
        let chain: Arc<dyn ChainVerifier> = Arc::new(TestChain::new());
        let leases: Arc<dyn FinalizedLeases> = Arc::new(CachedLeases::new(chain));
        assert!(leases.authority(99).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_rotated_consumer_has_its_new_key_in_force_at_the_head() {
        let chain = TestChain::new();
        // The fixture's lease has consumer 0x22.
        let consumer = [0x22; 32];
        let new_key = [0x99; 32];
        let lease = chain.lease([0x11; 32], LeaseState::Active);
        chain.with_lease(7, &lease);
        chain.storage.lock().unwrap().insert(
            codec::map_storage_key("Keys", "CurrentKey", &consumer),
            new_key.to_vec(),
        );
        let authority = read_authority(&chain, 7)
            .await
            .unwrap()
            .expect("lease is finalized");
        assert_eq!(authority.lease.consumer, consumer);
        assert_eq!(authority.key_in_force, new_key);
    }

    #[tokio::test]
    async fn a_consumer_that_never_rotated_has_its_own_account_in_force() {
        let chain = TestChain::new();
        let lease = chain.lease([0x11; 32], LeaseState::Active);
        chain.with_lease(7, &lease);
        let authority = read_authority(&chain, 7)
            .await
            .unwrap()
            .expect("lease is finalized");
        // The fixture's consumer is 0x22; with no entry, that account acts for itself.
        assert_eq!(authority.key_in_force, [0x22; 32]);
    }

    #[test]
    fn a_finalized_head_that_stops_moving_refuses_after_the_bound() {
        let chain: Arc<dyn ChainVerifier> = Arc::new(TestChain::new());
        let cache = CachedLeases::new(chain);
        let start = Instant::now();
        cache.check_moving(5, start).unwrap();
        cache
            .check_moving(5, start + Duration::from_secs(30))
            .unwrap();
        assert!(cache
            .check_moving(5, start + MAX_FINALITY_STALE + Duration::from_secs(1))
            .is_err());
        // A head that moves again is accepted.
        cache
            .check_moving(6, start + MAX_FINALITY_STALE + Duration::from_secs(2))
            .unwrap();
    }
}
