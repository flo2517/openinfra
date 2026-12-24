//! ADR-028 Amendment 1: the end of a lease is a block, and the Agent stops the
//! workload on its own clock. The time of that block is estimated when the
//! workload starts, at [`BLOCK_TIME_MILLIS`] a block. This watch estimates it
//! again while the chain can be read, so that slower blocks do not take away
//! the last part of the term.
//!
//! An estimate depends on the finalized head alone: a head that does not move
//! gives the same time again, so a chain that stops keeps nothing running.
//! [`LocalState::postpone_lease_end`] only moves the end later, and never past
//! the bound given here.

use std::sync::Arc;
use std::time::Duration;

use agent_chain::codec::{self, LeaseState};
use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::{LocalState, WorkloadRecord};
use tracing::{debug, info, warn};

use crate::specdelivery::{estimates_lease_end, BLOCK_TIME_MILLIS};

/// Below the two minutes the executor waits past the end, so that the end is
/// estimated again before a late block can cost the tenant its container.
const POLL_EVERY: Duration = Duration::from_secs(60);

pub struct LeaseClock {
    verifier: Arc<dyn ChainVerifier>,
    local_state: Arc<LocalState>,
    account: [u8; 32],
}

impl LeaseClock {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        local_state: Arc<LocalState>,
        account: [u8; 32],
    ) -> Self {
        Self {
            verifier,
            local_state,
            account,
        }
    }

    pub async fn run(self) {
        loop {
            self.poll().await;
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// One look at every workload that is not over. The chain's time and head are
    /// read once for all of them, so that a slow node does not delay the last.
    pub async fn poll(&self) {
        let records = match self.local_state.chain_workloads() {
            Ok(records) => records,
            Err(error) => {
                debug!(%error, "lease clock: local state not read");
                return;
            }
        };
        let records: Vec<_> = records
            .into_iter()
            .filter(|record| !record.phase.is_over() && self.local_state.is_named(record))
            .collect();
        if records.is_empty() {
            return;
        }
        let (now_ms, head) = match self.chain_now().await {
            Ok(read) => read,
            Err(error) => {
                debug!(%error, "lease clock: the chain was not read");
                return;
            }
        };
        for record in records {
            if let Err(error) = self.look(&record, now_ms, head).await {
                debug!(
                    workload_id = %record.workload_id,
                    %error,
                    "lease clock: the end keeps its last estimate"
                );
            }
        }
    }

    /// The time is read before the head: a chain that advances between the two
    /// reads gives an earlier end, never a later one.
    async fn chain_now(&self) -> anyhow::Result<(u64, u64)> {
        let now = self
            .verifier
            .read_storage_finalized(&codec::timestamp_now_storage_key())
            .await?
            .ok_or_else(|| anyhow::anyhow!("the chain has no time"))?;
        let head = self.verifier.finalized_head().await?.number;
        Ok((codec::decode_timestamp_now(&now)?, head))
    }

    async fn look(&self, record: &WorkloadRecord, now_ms: u64, head: u64) -> anyhow::Result<()> {
        let lease_id: u64 = record.lease_id.parse()?;
        let Some(lease) = self.verifier.read_lease(lease_id).await? else {
            return Ok(());
        };
        if lease.provider != self.account
            || !matches!(lease.state, LeaseState::Active | LeaseState::Disputed)
        {
            return Ok(());
        }
        if head >= u64::from(lease.end) {
            // From here on, its stop is the end of the term (ADR-028 Amendment 2).
            self.local_state
                .note_term_over(&record.workload_id, lease_id)?;
            return Ok(());
        }
        let estimate = estimates_lease_end(now_ms, head, lease.end).seconds;
        let term_secs = u64::from(lease.end.saturating_sub(lease.start))
            .saturating_mul(BLOCK_TIME_MILLIS)
            / 1_000;
        let Some(moved) = self.local_state.postpone_lease_end(
            &record.workload_id,
            &record.lease_id,
            estimate,
            i64::try_from(term_secs)?,
        )?
        else {
            return Ok(());
        };
        if moved.first {
            info!(
                lease_id,
                workload_id = %record.workload_id,
                lease_end = moved.end,
                "blocks come slower than planned: the workload runs until its lease's end block"
            );
        }
        if moved.end < estimate {
            warn!(
                lease_id,
                workload_id = %record.workload_id,
                lease_end = moved.end,
                "blocks take more than twice their planned time: the workload will stop before \
                 its lease's end block"
            );
        }
        Ok(())
    }
}
