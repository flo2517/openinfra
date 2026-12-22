//! Keeps the function table in step with finalized lease state (ADR-061 Stage 1).
//!
//! Each pass reads every stored function's lease at the finalized head. A lease
//! that is Created or Active marks its function live, which is what lets calls
//! run. A lease that has ended for any reason (completed, expired, disputed, or
//! no longer on chain) removes its function from the table and the store at once.
//! A read that fails leaves the function as it is: the liveness bound in
//! agent-core refuses calls once the last live read is older than it.

use agent_chain::codec::LeaseState;
use agent_chain::verifier::ChainVerifier;
use agent_core::invocation_service::InvocationService;
use agent_core::local_state::LocalState;

/// What one pass did, for the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub live: Vec<u64>,
    pub removed: Vec<u64>,
    pub unreadable: Vec<u64>,
}

/// One pass at unix second `now`.
pub async fn sweep_once(
    service: &InvocationService,
    store: &LocalState,
    chain: &dyn ChainVerifier,
    now: u64,
) -> Result<SweepReport, String> {
    let stored = store
        .functions()
        .map_err(|error| format!("local state read failed: {error}"))?;
    let mut report = SweepReport::default();
    for function in stored {
        let lease_id = function.lease_id;
        match chain.read_lease(lease_id).await {
            Ok(Some(lease)) if matches!(lease.state, LeaseState::Created | LeaseState::Active) => {
                service.mark_live(lease_id, now);
                report.live.push(lease_id);
            }
            Ok(Some(_)) | Ok(None) => {
                service.remove(lease_id);
                store
                    .remove_function(lease_id)
                    .map_err(|error| format!("removing lease {lease_id} failed: {error}"))?;
                report.removed.push(lease_id);
            }
            Err(_) => report.unreadable.push(lease_id),
        }
    }
    Ok(report)
}
