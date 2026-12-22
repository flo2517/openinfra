//! ADR-029 Amendment 2 §3: a workload whose escrow can pay nothing more is
//! warned about, then stopped `chain.exhausted_stop_secs` later. Only a chain
//! that was read says so: an unreadable chain stops nothing, and a lease with
//! no escrow is left alone.
//!
//! The wait is counted by this process, so a restart starts it again.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::LocalState;
use tracing::{debug, info, warn};

use crate::Executor;

/// How often each running workload's escrow is read.
const POLL_EVERY: Duration = Duration::from_secs(60);

pub struct EscrowWatch {
    verifier: Arc<dyn ChainVerifier>,
    local_state: Arc<LocalState>,
    executor: Arc<dyn Executor>,
    account: [u8; 32],
    grace: Duration,
    /// When each workload was first seen with nothing left to be paid with.
    exhausted_since: HashMap<String, Instant>,
}

impl EscrowWatch {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        local_state: Arc<LocalState>,
        executor: Arc<dyn Executor>,
        account: [u8; 32],
        grace: Duration,
    ) -> Self {
        Self {
            verifier,
            local_state,
            executor,
            account,
            grace,
            exhausted_since: HashMap::new(),
        }
    }

    pub async fn run(mut self) {
        loop {
            self.poll(Instant::now()).await;
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// One look at every running workload.
    pub async fn poll(&mut self, now: Instant) {
        let records = match self.local_state.workloads() {
            Ok(records) => records,
            Err(error) => {
                warn!(%error, "escrow watch: local state read failed");
                return;
            }
        };
        let running: Vec<_> = records
            .into_iter()
            .filter(|record| record.phase.consumes_capacity())
            .collect();
        self.exhausted_since
            .retain(|id, _| running.iter().any(|record| &record.workload_id == id));
        for record in running {
            let Ok(lease_id) = record.lease_id.parse::<u64>() else {
                continue;
            };
            let id = record.workload_id;
            match agent_chain::terms::exhausted(&*self.verifier, lease_id, &self.account).await {
                Err(error) => debug!(lease_id, %error, "escrow watch: not read"),
                Ok(false) => {
                    self.exhausted_since.remove(&id);
                }
                Ok(true) => match self.exhausted_since.get(&id) {
                    None => {
                        warn!(
                            lease_id,
                            workload_id = %id,
                            stops_in_secs = self.grace.as_secs(),
                            "the lease's escrow can pay nothing more: the workload will be stopped"
                        );
                        self.exhausted_since.insert(id, now);
                    }
                    Some(since) if now.duration_since(*since) >= self.grace => {
                        match self.executor.stop(&id).await {
                            Ok(()) => {
                                info!(
                                    lease_id,
                                    workload_id = %id,
                                    "workload stopped: its escrow can pay nothing more"
                                );
                                self.exhausted_since.remove(&id);
                            }
                            Err(error) => warn!(
                                lease_id,
                                workload_id = %id,
                                %error,
                                "stop of an unpaid workload failed; tried again shortly"
                            ),
                        }
                    }
                    Some(_) => {}
                },
            }
        }
    }
}
