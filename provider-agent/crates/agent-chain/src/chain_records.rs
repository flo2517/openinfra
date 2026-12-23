//! Which of the Agent's stored records are about leases of the chain it serves.
//!
//! Lease numbers start again on every new chain, and the Agent's state outlives
//! a chain: a testnet that starts over, or `make dev-clean`. A record that
//! names its chain (`WorkloadRecord::chain`) is sorted by its genesis. An older
//! record names none, and is compared with the finalized lease of its number:
//!
//! - its commitment is that lease's: the record is this chain's. The commitment
//!   covers a random salt, so two chains cannot share one;
//! - the lease has another provider, tenant or commitment: the record is not;
//! - no such lease, and the record's workload is over: it is not this chain's
//!   either, since the runtime never removes a lease;
//! - nothing else decides. A running workload is never stopped because a lease
//!   cannot be found: the node may be behind. The record is kept as before, and
//!   so still holds its lease number, but the log says so.
//!
//! A record of another chain is never deleted. No lease of this chain sees it,
//! and its container is stopped by the lease-expiry pass.

use crate::codec::Lease;
use crate::verifier::{ChainError, ChainVerifier};
use agent_core::local_state::{LocalState, LocalStateError, RecordChain, WorkloadRecord};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::{sync::Arc, time::Duration};
use tracing::{error, info, warn};

const RETRY_EVERY: Duration = Duration::from_secs(5);
/// How often leases that did not exist at the last look are read again.
const LOOK_AGAIN_EVERY: Duration = Duration::from_secs(10);
/// Reads of one such pass: each is a proof the light client fetches.
const READS_PER_PASS: usize = 32;
/// Startup waits no longer than this for the first try.
const FIRST_TRY: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum SortError {
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error(transparent)]
    State(#[from] LocalStateError),
}

/// `None`: the lease does not decide.
fn chain_of(
    record: &WorkloadRecord,
    lease: &Lease,
    account: &[u8; 32],
    genesis: [u8; 32],
) -> Option<RecordChain> {
    let commitment = record.verified_deploy.map(|deploy| deploy.commitment);
    if &lease.provider != account
        || record.tenant.is_some_and(|tenant| tenant != lease.consumer)
        || commitment.is_some_and(|commitment| commitment != lease.resource_hash)
    {
        return Some(RecordChain::Other);
    }
    commitment.map(|_| RecordChain::Genesis(genesis))
}

/// Sorts the records that name no chain and are not in `undecidable`, and returns those whose lease does not exist. The
/// lease of a record in `undecidable` exists and cannot tell.
async fn sort_unnamed(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    state: &LocalState,
    genesis: [u8; 32],
    records: Vec<WorkloadRecord>,
    undecidable: &mut BTreeSet<String>,
) -> Result<BTreeSet<String>, SortError> {
    let mut leases = BTreeMap::new();
    let mut absent = BTreeSet::new();
    // A node that is behind also finds no lease.
    let up_to_date = verifier.readiness().await.is_ok();
    for record in records {
        if record.chain.is_some() || undecidable.contains(&record.workload_id) {
            continue;
        }
        let Ok(lease_id) = record.lease_id.parse::<u64>() else {
            undecidable.insert(record.workload_id);
            continue;
        };
        if let std::collections::btree_map::Entry::Vacant(slot) = leases.entry(lease_id) {
            slot.insert(verifier.read_lease(lease_id).await?);
        }
        let chain = match leases.get(&lease_id) {
            Some(Some(lease)) => chain_of(&record, lease, account, genesis),
            _ if up_to_date && !record.holds_slot() => Some(RecordChain::Other),
            _ => {
                absent.insert(record.workload_id);
                continue;
            }
        };
        match chain {
            Some(chain) => {
                state.settle_workload_chain(&record.workload_id, chain)?;
                if chain == RecordChain::Other {
                    warn!(
                        workload_id = %record.workload_id,
                        lease_id,
                        "a stored workload is not the one of this lease on this chain: it is \
                         from another chain. Its record is kept and no longer holds the lease \
                         number; a container it still has is stopped"
                    );
                }
            }
            None => {
                undecidable.insert(record.workload_id);
            }
        }
    }
    Ok(absent)
}

/// Sorts every record, then binds the store to the chain. Nothing reads a lease
/// number from the store before that.
async fn bind(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    state: &LocalState,
    undecidable: &mut BTreeSet<String>,
) -> Result<([u8; 32], BTreeSet<String>), SortError> {
    let genesis = verifier.signing_genesis_hash().await?;
    let absent = sort_unnamed(
        verifier,
        account,
        state,
        genesis,
        state.workloads()?,
        undecidable,
    )
    .await?;
    let found = state.bind_chain(genesis)?;
    let genesis_hex = hex::encode(genesis);
    if !found.workloads.is_empty() || found.other_entries > 0 {
        warn!(
            genesis = %genesis_hex,
            workloads = found.workloads.len(),
            other_entries = found.other_entries,
            "this Agent's state holds records from another chain. They are kept, apply to no \
             lease of this chain, and any container still running for them is stopped"
        );
    }
    for (workload_id, lease_id) in &found.workloads {
        info!(%workload_id, %lease_id, "record from another chain");
    }
    for (workload_id, lease_id) in &found.unproven_workloads {
        warn!(
            %workload_id,
            %lease_id,
            "a stored workload names no chain and nothing on this one proves which it is from: \
             it still holds this lease number"
        );
    }
    info!(genesis = %genesis_hex, "the Agent's records are bound to their chain");
    Ok((genesis, absent))
}

/// Tells the store a chain is configured and binds it as soon as the chain
/// answers: before this returns when it answers at once, in a task otherwise.
pub async fn start(verifier: Arc<dyn ChainVerifier>, account: [u8; 32], state: Arc<LocalState>) {
    state.expect_chain();
    let mut undecidable = BTreeSet::new();
    let first = tokio::time::timeout(
        FIRST_TRY,
        bind(&*verifier, &account, &state, &mut undecidable),
    )
    .await;
    tokio::spawn(async move {
        let mut bound = first.ok().and_then(Result::ok);
        let (genesis, absent) = loop {
            if let Some(bound) = bound.take() {
                break bound;
            }
            tokio::time::sleep(RETRY_EVERY).await;
            match bind(&*verifier, &account, &state, &mut undecidable).await {
                Ok(found) => bound = Some(found),
                Err(SortError::State(error)) => {
                    error!(%error, "the Agent's records could not be bound to their chain; no lease is handled until they are");
                }
                // The reachability watchdog reports a chain that stays silent.
                Err(SortError::Chain(_)) => {}
            }
        };
        // A lease that did not exist may be scheduled later under the number an
        // old record holds.
        let mut absent: VecDeque<_> = absent.into_iter().collect();
        while !absent.is_empty() {
            tokio::time::sleep(LOOK_AGAIN_EVERY).await;
            let round: Vec<_> = absent.drain(..absent.len().min(READS_PER_PASS)).collect();
            let records = round
                .iter()
                .filter_map(|id| state.workload(id).ok())
                .collect();
            match sort_unnamed(
                &*verifier,
                &account,
                &state,
                genesis,
                records,
                &mut undecidable,
            )
            .await
            {
                Ok(still) => absent.extend(still),
                Err(error) => {
                    warn!(%error, "records of an unknown chain not read again");
                    absent.extend(round);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::LeaseState;
    use crate::testutil::TestChain;
    use agent_core::local_state::{VerifiedDeploy, WorkloadPhase, WorkloadRuntime};
    use std::sync::atomic::Ordering;

    const ACCOUNT: [u8; 32] = [0x11; 32];
    /// What `TestChain` answers as its genesis.
    const GENESIS: [u8; 32] = [0xaa; 32];

    fn record(workload_id: &str, lease_id: u64, commitment: Option<[u8; 32]>) -> WorkloadRecord {
        WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image: "example@sha256:digest".to_string(),
            spec_hash: [7; 32],
            container_id: Some(format!("container-{workload_id}")),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: commitment.map(|commitment| VerifiedDeploy {
                commitment,
                cpu_millicores: 1000,
                ram_mb: 512,
                storage_gb: 10,
                network_mb_per_second: 0,
            }),
            chain: None,
        }
    }

    /// A state written before records named their chain.
    fn old_state(records: &[WorkloadRecord]) -> (Arc<LocalState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path()).expect("open state");
        for record in records {
            state.reserve_workload(record, 32).expect("reserve");
        }
        (Arc::new(state), dir)
    }

    fn chain_of_record(state: &LocalState, workload_id: &str) -> Option<RecordChain> {
        state.workload(workload_id).expect("record is kept").chain
    }

    #[tokio::test]
    async fn an_upgrade_in_place_adopts_only_what_the_lease_proves() {
        let chain = TestChain::new();
        // `TestChain::lease` commits to [0x33; 32], for the tenant [0x22; 32].
        for lease_id in 1..=4 {
            chain.with_lease(lease_id, &chain.lease(ACCOUNT, LeaseState::Active));
        }
        chain.with_lease(5, &chain.lease([0x99; 32], LeaseState::Active));
        let mut other_tenant = record("other-tenant", 4, None);
        other_tenant.tenant = Some([0x44; 32]);
        let mut over = record("over", 7, None);
        over.phase = WorkloadPhase::Stopped;
        let mut over_here = record("over-here", 3, None);
        over_here.phase = WorkloadPhase::Stopped;
        let (state, _dir) = old_state(&[
            record("proven", 1, Some([0x33; 32])),
            record("other-spec", 2, Some([0x55; 32])),
            record("too-old", 3, None),
            over_here,
            other_tenant,
            record("other-provider", 5, None),
            record("no-lease", 6, Some([0x33; 32])),
            over,
        ]);

        let mut undecidable = BTreeSet::new();
        let (genesis, absent) = bind(&chain, &ACCOUNT, &state, &mut undecidable)
            .await
            .expect("bind");

        assert_eq!(genesis, GENESIS);
        assert_eq!(
            chain_of_record(&state, "proven"),
            Some(RecordChain::Genesis(GENESIS))
        );
        for other in ["other-spec", "other-tenant", "other-provider", "over"] {
            assert_eq!(chain_of_record(&state, other), Some(RecordChain::Other));
        }
        for unknown in ["too-old", "over-here", "no-lease"] {
            assert_eq!(chain_of_record(&state, unknown), None, "{unknown}");
        }
        assert_eq!(absent, BTreeSet::from(["no-lease".to_string()]));
        // What is not proven to be foreign still holds its lease number.
        for (lease_id, holders) in [("1", 1), ("2", 0), ("3", 2), ("4", 0), ("6", 1), ("7", 0)] {
            assert_eq!(
                state.workloads_for_lease(lease_id).expect("scan").len(),
                holders,
                "lease {lease_id}"
            );
        }
    }

    #[tokio::test]
    async fn a_node_that_is_behind_sets_nothing_aside() {
        let chain = TestChain::new();
        chain.not_ready.store(true, Ordering::SeqCst);
        let mut over = record("over", 7, None);
        over.phase = WorkloadPhase::Stopped;
        let (state, _dir) = old_state(&[over]);
        let (_, absent) = bind(&chain, &ACCOUNT, &state, &mut BTreeSet::new())
            .await
            .expect("bind");
        assert_eq!(chain_of_record(&state, "over"), None);
        assert_eq!(absent.len(), 1, "looked at again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_chain_that_does_not_answer_leaves_the_records_unread_until_it_does() {
        let chain = Arc::new(TestChain::new());
        chain.with_lease(1, &chain.lease(ACCOUNT, LeaseState::Active));
        chain.fail_reads.store(true, Ordering::SeqCst);
        let (state, _dir) = old_state(&[record("w1", 1, Some([0x33; 32]))]);
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        start(verifier, ACCOUNT, Arc::clone(&state)).await;
        assert!(state.awaits_chain());
        assert!(state.workloads_for_lease("1").is_err());

        chain.fail_reads.store(false, Ordering::SeqCst);
        tokio::time::sleep(RETRY_EVERY * 2).await;
        assert!(!state.awaits_chain());
        assert_eq!(state.workloads_for_lease("1").expect("scan").len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_record_gives_its_number_up_when_another_lease_takes_it() {
        let chain = Arc::new(TestChain::new());
        let (state, _dir) = old_state(&[record("old", 1, Some([0x55; 32]))]);
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        start(verifier, ACCOUNT, Arc::clone(&state)).await;
        assert!(!state.awaits_chain(), "bound before start returns");
        assert_eq!(state.workloads_for_lease("1").expect("scan").len(), 1);

        // The new chain schedules its lease 1 on this provider.
        chain.with_lease(1, &chain.lease(ACCOUNT, LeaseState::Created));
        tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
        assert!(state.workloads_for_lease("1").expect("scan").is_empty());
        let old = state.workload("old").expect("kept");
        assert!(
            state.is_from_another_chain(&old),
            "its container is stopped"
        );
    }
}
