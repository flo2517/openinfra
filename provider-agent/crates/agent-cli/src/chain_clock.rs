//! DP77: the finalized chain's own clock, for the database volume sweep. The sweep deletes nothing without it.

use std::sync::Arc;

use agent_chain::codec::{self, Lease, LeaseState};
use agent_chain::ChainVerifier;
use agent_executor::{FinalizedClock, FinalizedLeases};

/// The finalized chain's `pallet_timestamp::Now`, in whole seconds. A read that fails, or a value that does not
/// decode, is no reading: the sweep then deletes nothing.
pub struct ChainTimeClock(pub Arc<dyn ChainVerifier>);

#[async_trait::async_trait]
impl FinalizedClock for ChainTimeClock {
    async fn finalized_unix(&self) -> Option<i64> {
        let bytes = self
            .0
            .read_storage_finalized(&codec::timestamp_now_storage_key())
            .await
            .ok()??;
        let millis = codec::decode_timestamp_now(&bytes).ok()?;
        i64::try_from(millis / 1000).ok()
    }
}

/// ADR-034 Amendment 1: a lease is over when the finalized chain shows it completed or expired, or
/// shows that its last block has passed (which covers a cancelled and a disputed lease). A lease
/// the chain does not show, or shows for another account, gives no answer.
#[async_trait::async_trait]
impl FinalizedLeases for ChainTimeClock {
    async fn lease_over(&self, lease_id: u64, consumer: [u8; 32]) -> Option<bool> {
        // The head first: a lease read at a later head can only look further along.
        let head = self.0.finalized_head().await.ok()?;
        let lease = self.0.read_lease(lease_id).await.ok()??;
        over(&lease, consumer, head.number)
    }

    async fn genesis(&self) -> Option<[u8; 32]> {
        self.0.current_genesis_hash().await.ok()
    }
}

fn over(lease: &Lease, consumer: [u8; 32], head: u64) -> Option<bool> {
    if lease.consumer != consumer {
        return None;
    }
    Some(
        matches!(lease.state, LeaseState::Completed | LeaseState::Expired)
            || head >= u64::from(lease.end),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lease_is_over_once_completed_expired_or_past_its_last_block() {
        let lease = |state, end| Lease {
            provider: [1; 32],
            consumer: [2; 32],
            resource_hash: [3; 32],
            start: 10,
            end,
            state,
        };
        for state in [
            LeaseState::Created,
            LeaseState::Active,
            LeaseState::Disputed,
        ] {
            assert_eq!(over(&lease(state, 100), [2; 32], 99), Some(false));
            assert_eq!(over(&lease(state, 100), [2; 32], 100), Some(true));
        }
        for state in [LeaseState::Completed, LeaseState::Expired] {
            assert_eq!(over(&lease(state, 100), [2; 32], 11), Some(true));
        }
        // Another account's lease says nothing of this account's volume.
        assert_eq!(over(&lease(LeaseState::Completed, 100), [9; 32], 200), None);
    }
}
