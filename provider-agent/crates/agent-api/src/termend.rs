//! ADR-039 Amendment 7: the signed STOPPED entry of a workload stopped at the
//! end of its lease's term.
//!
//! The Agent stops that workload on its own clock, connected or not (ADR-028
//! §3), so the stop itself does not prove that the chain has reached the end.
//! The executor leaves a durable mark only when the finalized chain had shown
//! the end before the stop ([`crate::leaseclock`], and the pull watcher for an
//! Expired lease). The entry is written here, once a finalized read shows it. A chain that cannot be read leaves the
//! mark for the next pass.

use std::sync::Arc;
use std::time::Duration;

use agent_chain::codec::LeaseState;
use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::{LocalState, LocalStateError};
use tracing::{debug, info, warn};

/// Queues the entry and clears the workload's mark, in one step.
pub trait TermEndSink: Send + Sync {
    fn term_ended(&self, workload_id: &str, lease_id: u64) -> anyhow::Result<()>;
}

const POLL_EVERY: Duration = Duration::from_secs(15);

enum Reading {
    /// The term is over at the finalized head, for a lease of this provider.
    Over,
    NotYet,
    /// This stop has no LEASE_ENDED entry, now or later.
    Never(&'static str),
}

pub struct TermEndWriter {
    verifier: Arc<dyn ChainVerifier>,
    local_state: Arc<LocalState>,
    account: [u8; 32],
    sink: Arc<dyn TermEndSink>,
}

impl TermEndWriter {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        local_state: Arc<LocalState>,
        account: [u8; 32],
        sink: Arc<dyn TermEndSink>,
    ) -> Self {
        Self {
            verifier,
            local_state,
            account,
            sink,
        }
    }

    pub async fn run(self) {
        loop {
            self.poll().await;
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// One look at every mark.
    pub async fn poll(&self) {
        let marks = match self.local_state.term_ends() {
            Ok(marks) => marks,
            Err(error) => {
                warn!(%error, "term end: the marks could not be read");
                return;
            }
        };
        for (workload_id, lease_id) in marks {
            let reading = match self.local_state.workload(&workload_id) {
                // The stop has not finished, or the lease of this number may be
                // another chain's.
                Ok(record) if !record.phase.is_over() || !self.local_state.is_named(&record) => {
                    continue
                }
                Ok(_) => self.read(lease_id).await,
                Err(LocalStateError::WorkloadNotFound(_)) => {
                    Ok(Reading::Never("the workload has no record"))
                }
                Err(error) => Err(error.into()),
            };
            let done = match reading {
                Ok(Reading::Over) => self.sink.term_ended(&workload_id, lease_id).map(|()| {
                    info!(lease_id, %workload_id, "term end: the stop is written to the signed log");
                }),
                Ok(Reading::NotYet) => Ok(()),
                Ok(Reading::Never(reason)) => self
                    .local_state
                    .clear_term_end(&workload_id)
                    .map(|()| info!(lease_id, %workload_id, reason, "term end: no signed entry"))
                    .map_err(Into::into),
                Err(error) => {
                    debug!(lease_id, %error, "term end: the chain was not read; tried again shortly");
                    Ok(())
                }
            };
            if let Err(error) = done {
                warn!(lease_id, %workload_id, %error, "term end: not written; tried again shortly");
            }
        }
    }

    async fn read(&self, lease_id: u64) -> anyhow::Result<Reading> {
        let Some(lease) = self.verifier.read_lease(lease_id).await? else {
            return Ok(Reading::NotYet);
        };
        if lease.provider != self.account {
            return Ok(Reading::Never("the lease names another provider"));
        }
        match lease.state {
            LeaseState::Created => return Ok(Reading::Never("the lease never started")),
            LeaseState::Completed => return Ok(Reading::Never("the lease was completed")),
            LeaseState::Active | LeaseState::Disputed | LeaseState::Expired => {}
        }
        let head = self.verifier.finalized_head().await?;
        Ok(if head.number >= u64::from(lease.end) {
            Reading::Over
        } else {
            Reading::NotYet
        })
    }
}
