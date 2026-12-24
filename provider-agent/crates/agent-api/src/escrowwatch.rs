//! ADR-029 Amendment 2 §3: a workload whose escrow can pay nothing more is
//! warned about, then stopped `chain.exhausted_stop_secs` later. The money is
//! counted here too, from what is measured, so that an escrow under dispute,
//! which takes no statement, cannot run unpaid. Only a chain that was read
//! says so: an unreadable chain stops nothing, and a lease with no escrow is
//! left alone.
//!
//! The wait is counted by this process, so a restart starts it again.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_chain::metering::MAX_METERING_PERIOD_SECONDS;
use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::{LocalState, UsageTotals};
use tracing::{debug, info, warn};

use crate::attestation_payload::{self, NoticeCause};
use crate::Executor;

/// Where a NOTICE entry goes: the provider's own signed event log (ADR-039
/// Amendment 5). The emitter implements it; tests record into a Vec.
pub trait NoticeSink: Send + Sync {
    fn notice(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>);
}

impl NoticeSink for crate::providerevents::ProviderEventEmitter {
    fn notice(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
        self.record(workload_id, lease_id, "NOTICE", payload);
    }
}

/// Where the STOPPED entry of a stop the Agent decides itself goes (ADR-039
/// Amendment 6). The emitter implements it; tests record into a Vec.
pub trait StopSink: Send + Sync {
    fn stopped(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>);
}

impl StopSink for crate::providerevents::ProviderEventEmitter {
    fn stopped(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
        self.record(workload_id, lease_id, "STOPPED", payload);
    }
}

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
    /// Where the warning is also written as a signed NOTICE, when attestation
    /// is on. Without it the warning is only the log line and the chain record.
    notices: Option<Arc<dyn NoticeSink>>,
    /// Where the stop is also written as a signed STOPPED entry with the
    /// reason PROVIDER_STATEMENT, when attestation is on (ADR-039 Amendment 6).
    stops: Option<Arc<dyn StopSink>>,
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
            notices: None,
            stops: None,
        }
    }

    /// Also writes each warning as a signed NOTICE entry.
    pub fn with_notices(mut self, sink: Arc<dyn NoticeSink>) -> Self {
        self.notices = Some(sink);
        self
    }

    /// Also writes each stop it makes as a signed STOPPED entry.
    pub fn with_stops(mut self, sink: Arc<dyn StopSink>) -> Self {
        self.stops = Some(sink);
        self
    }

    pub async fn run(mut self) {
        loop {
            self.poll(Instant::now()).await;
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// The lease's usage counted now. Nothing else measures a workload whose
    /// escrow takes no statement. Only an escrow to this provider is worth
    /// counting; a failed read leaves the totals as last stored.
    async fn measure(&self, workload_id: &str, lease_id: u64) -> UsageTotals {
        let lease = lease_id.to_string();
        let floor =
            agent_chain::payout::read_metering_floor(&*self.verifier, &self.account, lease_id)
                .await;
        if let Ok(Some(floor)) = floor {
            // Never below what is settled, also for an Agent that lost its
            // state.
            if let Err(error) = self
                .local_state
                .raise_metering_floor(workload_id, &lease, floor)
            {
                warn!(lease_id, %error, "escrow watch: settled totals not stored");
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            if let Err(error) = self
                .executor
                .usage_summary(workload_id, now, MAX_METERING_PERIOD_SECONDS)
                .await
            {
                debug!(lease_id, %error, "escrow watch: usage not measured");
            }
        }
        self.local_state
            .metering_totals(workload_id, &lease)
            .unwrap_or_else(|error| {
                warn!(lease_id, %error, "escrow watch: measured totals not read");
                UsageTotals::default()
            })
    }

    /// One look at every running workload.
    pub async fn poll(&mut self, now: Instant) {
        let records = match self.local_state.chain_workloads() {
            Ok(records) => records,
            Err(error) => {
                warn!(%error, "escrow watch: local state read failed");
                return;
            }
        };
        let running: Vec<_> = records
            .into_iter()
            .filter(|record| record.phase.consumes_capacity() && self.local_state.is_named(record))
            .collect();
        self.exhausted_since
            .retain(|id, _| running.iter().any(|record| &record.workload_id == id));
        for record in running {
            let Ok(lease_id) = record.lease_id.parse::<u64>() else {
                continue;
            };
            let id = record.workload_id;
            let measured = self.measure(&id, lease_id).await;
            match agent_chain::terms::exhausted(&*self.verifier, lease_id, &self.account, &measured)
                .await
            {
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
                            "the lease's escrow cannot pay for more: the workload will be stopped"
                        );
                        if let Some(sink) = self.notices.as_ref() {
                            // The planned stop, on the Agent's clock. Written once,
                            // at the first sight; a restart writes it again.
                            let now_unix = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|duration| duration.as_secs())
                                .unwrap_or(0);
                            let planned = now_unix.saturating_add(self.grace.as_secs());
                            sink.notice(
                                &id,
                                lease_id,
                                attestation_payload::notice(NoticeCause::EscrowExhausted, planned),
                            );
                        }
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
                                if let Some(sink) = self.stops.as_ref() {
                                    // The stop comes from an escrow the tenant no
                                    // longer funds (ADR-029 Amendment 2 §3), so it is
                                    // evidence of the stop and never of a breach.
                                    // Written only once the stop has happened.
                                    sink.stopped(
                                        &id,
                                        lease_id,
                                        attestation_payload::stopped(
                                            attestation_payload::StopReason::ProviderStatement,
                                        ),
                                    );
                                }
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
