//! Finalized lease reads for the Agent's caller check (ADR-067 §1.2).
//!
//! A thin adapter over the same finalized storage read the pull watcher and
//! the deploy checks already use: `pallet-lease::Leases[lease_id]` at the
//! verified finalized head (ADR-044 §2). It changes no pull or confirmation
//! code. It only decodes the lease and reports the provider, the consumer and
//! whether the lease is active.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use agent_core::callerauth::{CallerAuthError, FinalizedLeases, LeaseView, LeaseViewState};
use agent_core::layer_liveness::{FinalizedLeaseWindows, LeaseRead};

use crate::codec::{self, Lease, LeaseState};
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
    async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
        read_finalized_lease(self.chain, lease_id).await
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
type BlockCache = (Option<u64>, HashMap<u64, Option<LeaseView>>);

/// Caches finalized lease reads for one finalized block (ADR-067 condition C6).
/// The cache is dropped when the finalized head number moves, so a lease read
/// is at most one block old and a flood of requests costs one read per lease
/// per block, not one per request. It owns its chain handle, so it can live
/// inside the Agent's authorization layer.
pub struct CachedLeases {
    chain: Arc<dyn ChainVerifier>,
    state: Mutex<BlockCache>,
}

impl CachedLeases {
    pub fn new(chain: Arc<dyn ChainVerifier>) -> Self {
        Self {
            chain,
            state: Mutex::new((None, HashMap::new())),
        }
    }
}

#[async_trait::async_trait]
impl FinalizedLeases for CachedLeases {
    async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
        let head = self
            .chain
            .finalized_head()
            .await
            .map_err(|e| CallerAuthError::ChainRead(e.to_string()))?;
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
        let fetched = read_finalized_lease(self.chain.as_ref(), lease_id).await?;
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
        assert_eq!(leases.lease(99).await.unwrap(), None);
    }
}
