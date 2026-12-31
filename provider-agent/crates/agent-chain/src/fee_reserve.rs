//! What each lease of this Agent still needs in fees, read from the finalized
//! chain (ADR-044 Amendment 11). [`agent_core::fees`] holds the rule.

use std::collections::{BTreeMap, BTreeSet};

use agent_core::fees::{COLLECT_FEE, OPEN_ORDER_FEES};
use agent_core::local_state::{LocalState, WorkloadPhase};

use crate::closing::MAX_CLOSE_ATTEMPTS;
use crate::codec::LeaseState;
use crate::payout::{
    decode_escrow_facts, escrow_storage_key, read_hold, ReleaseError, MIN_RELEASE_AMOUNT,
};
use crate::verifier::ChainVerifier;

/// The fees each lease held here still needs: closing and collecting an open
/// escrow, collecting a held charge, or nothing. `over` keeps the leases that
/// will never need anything again, so that they are not read at each pass.
pub async fn owed_fees(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    local_state: &LocalState,
    over: &mut BTreeSet<u64>,
) -> Result<BTreeMap<u64, u64>, ReleaseError> {
    verifier.readiness().await?;
    // A lease is over only once all its workloads are stopped for good. Nothing of it runs once
    // they are all stopped, failed or lost.
    let mut leases: BTreeMap<u64, (bool, bool)> = BTreeMap::new();
    for record in local_state.chain_workloads()? {
        if let Ok(lease_id) = record.lease_id.parse::<u64>() {
            let (stopped, idle) = leases.entry(lease_id).or_insert((true, true));
            *stopped &= record.phase == WorkloadPhase::Stopped;
            *idle &= !record.phase.consumes_capacity();
        }
    }
    over.retain(|lease_id| leases.contains_key(lease_id));
    let mut owed = BTreeMap::new();
    for (lease_id, (stopped, idle)) in leases {
        let fees = if over.contains(&lease_id) {
            0
        } else {
            lease_fees(verifier, account, local_state, lease_id, idle).await?
        };
        if fees == 0 && stopped {
            over.insert(lease_id);
        }
        owed.insert(lease_id, fees);
    }
    Ok(owed)
}

async fn lease_fees(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    local_state: &LocalState,
    lease_id: u64,
    idle: bool,
) -> Result<u64, ReleaseError> {
    let escrow = verifier
        .read_storage_finalized(&escrow_storage_key(lease_id))
        .await?
        .map(|bytes| decode_escrow_facts(&bytes))
        .transpose()?;
    let Some(escrow) = escrow.filter(|escrow| &escrow.provider == account) else {
        return Ok(0);
    };
    if (escrow.funded || escrow.disputed)
        && can_be_closed(verifier, local_state, lease_id, idle).await?
    {
        return Ok(OPEN_ORDER_FEES);
    }
    let held = read_hold(verifier, lease_id).await?.map_or(0, |hold| {
        hold.older
            .amount
            .saturating_add(hold.newer.map_or(0, |newer| newer.amount))
    });
    Ok(if held < MIN_RELEASE_AMOUNT {
        0
    } else {
        COLLECT_FEE
    })
}

/// Whether the Agent may still send this lease's closing statement. It never
/// does for a lease that ended without starting, for one whose workload failed
/// before the lease started (the chain takes no statement for it), nor once its
/// tries are spent: an escrow that a tenant leaves there must not hold units.
async fn can_be_closed(
    verifier: &dyn ChainVerifier,
    local_state: &LocalState,
    lease_id: u64,
    idle: bool,
) -> Result<bool, ReleaseError> {
    let Some(lease) = verifier.read_lease(lease_id).await? else {
        return Ok(false);
    };
    if lease.state == LeaseState::Created
        && (idle || verifier.finalized_head().await?.number >= u64::from(lease.end))
    {
        return Ok(false);
    }
    let genesis = verifier.signing_genesis_hash().await?;
    Ok(local_state
        .closing_attempt(&genesis, lease_id)?
        .is_none_or(|closing| closing.attempts < MAX_CLOSE_ATTEMPTS))
}
