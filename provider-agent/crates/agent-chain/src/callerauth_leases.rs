//! Finalized lease reads for the Agent's caller check (ADR-067 §1.2).
//!
//! A thin adapter over the same finalized storage read the pull watcher and
//! the deploy checks already use: `pallet-lease::Leases[lease_id]` at the
//! verified finalized head (ADR-044 §2). It changes no pull or confirmation
//! code. It only decodes the lease and reports the provider, the consumer and
//! whether the lease is active.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::callerauth::{
    Authority, CallerAuthError, FinalizedLeases, LeaseView, LeaseViewState,
};
use agent_core::layer_liveness::{FinalizedLeaseWindows, LeaseRead};

use tokio::time::Instant;

use crate::codec::{self, Lease, LeaseState};
use crate::rotation;
use crate::verifier::{check_finality, ChainVerifier};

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

/// How long one verdict on the finalized head's age serves every call. It bounds the chain requests a flood of
/// calls can cause, also while the chain cannot be read.
const FINALITY_RECHECK: Duration = Duration::from_secs(5);

/// Tries of the lease and key reads before the head is found still.
const HEAD_TRIES: usize = 3;

fn chain_error(error: impl std::fmt::Display) -> CallerAuthError {
    CallerAuthError::ChainRead(error.to_string())
}

/// The lease and the key in force for its consumer, both read at one finalized head (ADR-044 Amendment 9).
/// The head is read before and after the two reads, and they are kept only when the head did not move.
/// An absent key entry is the consumer's own account; a failed read is an error, never that. The key is read
/// only for an active lease that names `provider`: any other lease is refused without it.
pub async fn read_authority(
    chain: &dyn ChainVerifier,
    lease_id: u64,
    provider: &[u8; 32],
) -> Result<Option<Authority>, CallerAuthError> {
    for _ in 0..HEAD_TRIES {
        let before = chain.finalized_head().await.map_err(chain_error)?;
        let authority = match read_finalized_lease(chain, lease_id).await? {
            None => None,
            Some(lease) => {
                let key_in_force = if lease.active && lease.provider == *provider {
                    let key = rotation::present_key(chain, &lease.consumer).await;
                    Some(key.map_err(chain_error)?)
                } else {
                    None
                };
                Some(Authority {
                    lease,
                    key_in_force,
                })
            }
        };
        if chain.finalized_head().await.map_err(chain_error)? == before {
            return Ok(authority);
        }
    }
    Err(CallerAuthError::ChainRead(
        "the finalized head moved during the caller check's reads".to_string(),
    ))
}

/// The lease, and the key in force for its consumer, both read at one finalized head (ADR-044 Amendment 10): the
/// head is read before and after the two reads, and they are kept only when the head did not move. An absent key
/// entry is the consumer's own account; a failed read is an error, never that.
pub async fn read_lease_and_signer(
    chain: &dyn ChainVerifier,
    lease_id: u64,
) -> Result<Option<(LeaseView, [u8; 32])>, CallerAuthError> {
    for _ in 0..HEAD_TRIES {
        let before = chain.finalized_head().await.map_err(chain_error)?;
        let read = match read_finalized_lease(chain, lease_id).await? {
            None => None,
            Some(view) => {
                let key = rotation::present_key(chain, &view.consumer)
                    .await
                    .map_err(chain_error)?;
                Some((view, key))
            }
        };
        if chain.finalized_head().await.map_err(chain_error)? == before {
            return Ok(read);
        }
    }
    Err(CallerAuthError::ChainRead(
        "the finalized head moved during the lease and key reads".to_string(),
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

impl ChainLeases<'_> {
    /// The lease alone, for callers that do not check the consumer's key.
    pub async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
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
type BlockCache = (Option<u64>, HashMap<u64, Option<Authority>>);

/// Caches finalized authority reads for one finalized block (ADR-067 condition C6).
/// The cache is dropped when the finalized head number moves, so a read is at most one block old and a
/// flood of requests costs one read per lease per block, not one per request. Every read is refused while the
/// finalized head is past the chain source's own bounds (ADR-044 §5): too long without moving, or too many
/// blocks behind the best one. It owns its chain handle, so it can live inside the Agent's authorization layer.
pub struct CachedLeases {
    chain: Arc<dyn ChainVerifier>,
    provider: [u8; 32],
    state: Mutex<BlockCache>,
    current: tokio::sync::Mutex<Option<(Instant, Result<(), String>)>>,
}

impl CachedLeases {
    /// `provider` is this Agent's account: a customer's key is read only for its leases.
    pub fn new(chain: Arc<dyn ChainVerifier>, provider: [u8; 32]) -> Self {
        Self {
            chain,
            provider,
            state: Mutex::new((None, HashMap::new())),
            current: tokio::sync::Mutex::new(None),
        }
    }

    /// The lease alone, for callers that do not check the consumer's key.
    pub async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
        Ok(self.authority(lease_id).await?.map(|a| a.lease))
    }

    /// Refuses while the finalized head is past the chain source's bounds. The source counts the time from the
    /// last advance seen by any reader of the chain, so a head that stopped before the first call is refused too.
    /// One call asks at a time; the others wait for its answer.
    async fn check_current(&self) -> Result<(), CallerAuthError> {
        let mut last = self.current.lock().await;
        if let Some((at, verdict)) = last.as_ref() {
            if at.elapsed() < FINALITY_RECHECK {
                return verdict.clone().map_err(CallerAuthError::ChainRead);
            }
        }
        let verdict = match self.chain.lag_status().await {
            Ok(lag) => check_finality(
                &lag,
                self.chain.max_finality_lag(),
                self.chain.max_finality_stale(),
            )
            .map_err(|refusal| refusal.to_string()),
            Err(error) => Err(error.to_string()),
        };
        *last = Some((Instant::now(), verdict.clone()));
        verdict.map_err(CallerAuthError::ChainRead)
    }
}

#[async_trait::async_trait]
impl FinalizedLeases for CachedLeases {
    async fn authority(&self, lease_id: u64) -> Result<Option<Authority>, CallerAuthError> {
        self.check_current().await?;
        let head = self.chain.finalized_head().await.map_err(chain_error)?;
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
        let fetched = read_authority(self.chain.as_ref(), lease_id, &self.provider).await?;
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
        let leases = CachedLeases::new(chain.clone(), [0x11; 32]);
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
        let leases: Arc<dyn FinalizedLeases> = Arc::new(CachedLeases::new(chain, [0x11; 32]));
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
        let authority = read_authority(&chain, 7, &[0x11; 32])
            .await
            .unwrap()
            .expect("lease is finalized");
        assert_eq!(authority.lease.consumer, consumer);
        assert_eq!(authority.key_in_force, Some(new_key));
    }

    #[tokio::test]
    async fn a_consumer_that_never_rotated_has_its_own_account_in_force() {
        let chain = TestChain::new();
        let lease = chain.lease([0x11; 32], LeaseState::Active);
        chain.with_lease(7, &lease);
        let authority = read_authority(&chain, 7, &[0x11; 32])
            .await
            .unwrap()
            .expect("lease is finalized");
        // The fixture's consumer is 0x22; with no entry, that account acts for itself.
        assert_eq!(authority.key_in_force, Some([0x22; 32]));
    }

    #[tokio::test]
    async fn a_lease_and_signer_read_gives_the_account_before_any_rotation() {
        let chain = TestChain::new();
        chain.with_lease(7, &chain.lease([0x11; 32], LeaseState::Active));
        let (view, signer) = read_lease_and_signer(&chain, 7)
            .await
            .unwrap()
            .expect("lease is finalized");
        assert_eq!(view.consumer, [0x22; 32]);
        assert_eq!(signer, [0x22; 32]);
    }

    #[tokio::test]
    async fn a_lease_and_signer_read_gives_the_new_key_after_a_rotation() {
        let chain = TestChain::new();
        chain.with_lease(7, &chain.lease([0x11; 32], LeaseState::Active));
        with_key(&chain, &[0x99; 32]);
        let (view, signer) = read_lease_and_signer(&chain, 7)
            .await
            .unwrap()
            .expect("lease is finalized");
        assert_eq!(view.consumer, [0x22; 32]);
        assert_eq!(signer, [0x99; 32]);
    }

    #[tokio::test]
    async fn a_failed_lease_and_signer_read_is_an_error_not_the_account() {
        let chain = TestChain::new();
        chain.with_lease(7, &chain.lease([0x11; 32], LeaseState::Active));
        chain.fail_reads.store(true, Ordering::SeqCst);
        let err = read_lease_and_signer(&chain, 7).await.unwrap_err();
        assert!(matches!(err, CallerAuthError::ChainRead(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn a_missing_lease_has_no_signer_and_no_error() {
        let chain = TestChain::new();
        assert!(read_lease_and_signer(&chain, 7).await.unwrap().is_none());
    }

    /// The customer's key entry: `value` as the chain holds it.
    fn with_key(chain: &TestChain, value: &[u8]) {
        let key = codec::map_storage_key("Keys", "CurrentKey", &[0x22; 32]);
        chain.storage.lock().unwrap().insert(key, value.to_vec());
    }

    #[tokio::test]
    async fn the_new_key_is_in_force_from_the_first_head_that_holds_the_rotation() {
        let chain = Arc::new(TestChain::new());
        chain.with_lease(7, &chain.lease([0x11; 32], LeaseState::Active));
        let leases = CachedLeases::new(chain.clone(), [0x11; 32]);
        let key = || async { leases.authority(7).await.unwrap().unwrap().key_in_force };
        assert_eq!(key().await, Some([0x22; 32]));
        with_key(&chain, &[0x99; 32]);
        chain.finalized_number.fetch_add(1, Ordering::SeqCst);
        assert_eq!(key().await, Some([0x99; 32]));
    }

    #[tokio::test]
    async fn a_key_entry_that_does_not_decode_is_an_error_not_a_customer_who_never_rotated() {
        let chain = TestChain::new();
        chain.with_lease(7, &chain.lease([0x11; 32], LeaseState::Active));
        with_key(&chain, &[0x99; 31]);
        let read = read_authority(&chain, 7, &[0x11; 32]).await;
        assert!(
            matches!(read, Err(CallerAuthError::ChainRead(_))),
            "{read:?}"
        );
    }

    #[tokio::test]
    async fn the_key_is_read_only_for_an_active_lease_of_this_provider() {
        for (provider, state) in [
            ([0x55; 32], LeaseState::Active),
            ([0x11; 32], LeaseState::Completed),
        ] {
            let chain = TestChain::new();
            chain.with_lease(7, &chain.lease(provider, state));
            let read = read_authority(&chain, 7, &[0x11; 32]).await.unwrap();
            assert_eq!(read.unwrap().key_in_force, None);
            assert_eq!(chain.reads.lock().unwrap().len(), 1, "the lease and no key");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_finalized_head_past_the_bounds_refuses_every_call_until_it_recovers() {
        for by_lag in [true, false] {
            let chain = Arc::new(TestChain::new());
            chain.with_lease(7, &chain.lease([0x11; 32], LeaseState::Active));
            let set = |past: bool| {
                if by_lag {
                    chain.not_ready.store(past, Ordering::SeqCst);
                } else {
                    let stale = if past { 61 } else { 60 };
                    chain.stale_secs.store(stale, Ordering::SeqCst);
                }
            };
            // The head stopped before this cache's first call.
            set(true);
            let leases = CachedLeases::new(chain.clone(), [0x11; 32]);
            for _ in 0..2 {
                let read = leases.authority(7).await;
                assert!(
                    matches!(read, Err(CallerAuthError::ChainRead(_))),
                    "{read:?}"
                );
            }
            assert!(chain.reads.lock().unwrap().is_empty());
            set(false);
            tokio::time::advance(FINALITY_RECHECK).await;
            assert!(leases.authority(7).await.unwrap().is_some());
            set(true);
            tokio::time::advance(FINALITY_RECHECK).await;
            assert!(leases.authority(7).await.is_err());
        }
    }
}
