//! Finalized lease reads for the Agent's caller check (ADR-067 §1.2).
//!
//! A thin adapter over the same finalized storage read the pull watcher and
//! the deploy checks already use: `pallet-lease::Leases[lease_id]` at the
//! verified finalized head (ADR-044 §2). It changes no pull or confirmation
//! code. It only decodes the lease and reports the consumer and whether the
//! lease is active.

use agent_core::callerauth::{CallerAuthError, FinalizedLeases, LeaseView};

use crate::codec::{self, Lease, LeaseState};
use crate::verifier::ChainVerifier;

/// Reads finalized leases through a [`ChainVerifier`].
pub struct ChainLeases<'a> {
    chain: &'a dyn ChainVerifier,
}

impl<'a> ChainLeases<'a> {
    pub fn new(chain: &'a dyn ChainVerifier) -> Self {
        Self { chain }
    }
}

/// The caller check's view of a decoded lease.
pub fn lease_view(lease: &Lease) -> LeaseView {
    LeaseView {
        provider: lease.provider,
        consumer: lease.consumer,
        active: lease.state == LeaseState::Active,
    }
}

#[async_trait::async_trait]
impl FinalizedLeases for ChainLeases<'_> {
    async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
        let key = codec::leases_storage_key(lease_id);
        let raw = self
            .chain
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
        assert_eq!(view.consumer, lease.consumer);
        assert!(view.active);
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
}
