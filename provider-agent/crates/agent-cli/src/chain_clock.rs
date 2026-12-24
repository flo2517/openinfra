//! DP77: the finalized chain's own clock, for the database volume sweep. The sweep deletes nothing without it.

use std::sync::Arc;

use agent_chain::codec;
use agent_chain::ChainVerifier;
use agent_executor::FinalizedClock;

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
