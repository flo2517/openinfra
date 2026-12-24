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
//! No lease of this chain sees a record of another one. Its workload is left
//! alone until the operator confirms the change of chain
//! (`agent_core::chain_change`), since a wrong chain spec looks the same; until
//! then the Agent takes no new work. The lease-expiry pass then stops the
//! workload and keeps its data for a while.

use crate::codec::Lease;
use crate::verifier::{ChainError, ChainVerifier};
use agent_core::chain_change;
use agent_core::local_state::{LocalState, LocalStateError, RecordChain, WorkloadRecord};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;
use tracing::{error, info, warn};

const RETRY_EVERY: Duration = Duration::from_secs(5);
/// How often leases that did not exist at the last look are read again.
const LOOK_AGAIN_EVERY: Duration = Duration::from_secs(10);
/// How often an unanswered change of chain is said again.
const SAY_AGAIN_EVERY: Duration = Duration::from_secs(600);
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
        return Some(RecordChain::NotOn(genesis));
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
        let sorted = match record.chain {
            Some(RecordChain::Genesis(_)) => true,
            Some(RecordChain::NotOn(checked)) => checked == genesis,
            None => false,
        };
        if sorted || undecidable.contains(&record.workload_id) {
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
            _ if up_to_date && !record.holds_slot() => Some(RecordChain::NotOn(genesis)),
            _ => {
                absent.insert(record.workload_id);
                continue;
            }
        };
        match chain {
            Some(chain) => {
                state.settle_workload_chain(&record.workload_id, chain)?;
                if chain == RecordChain::NotOn(genesis) {
                    warn!(
                        workload_id = %record.workload_id,
                        lease_id,
                        "a stored workload is not the one of this lease on this chain: it is \
                         from another chain. Its record is kept and no longer holds the lease \
                         number"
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
            "this Agent's state holds records from another chain. They are kept and apply to no \
             lease of this chain"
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

/// Asks the operator to confirm a change of chain, and takes the answer. Returns
/// whether one is still awaited.
fn ask_operator(
    state: &LocalState,
    state_path: &Path,
    without_asking: bool,
    say_it: bool,
) -> Result<bool, SortError> {
    let Some(change) = state.chain_change()? else {
        if let Err(error) = chain_change::withdraw(state_path) {
            warn!(%error, "the files of a change of chain could not be removed");
        }
        return Ok(false);
    };
    let genesis = hex::encode(change.genesis);
    if without_asking {
        warn!(
            %genesis,
            workloads = ?change.workloads,
            "chain.stop_other_chain_workloads is set: stopping what runs for another chain"
        );
        state.confirm_chain(change.genesis)?;
        return Ok(false);
    }
    match chain_change::take_answer(state_path) {
        Ok(Some(named)) if named == change.genesis => {
            state.confirm_chain(named)?;
            warn!(
                %genesis,
                workloads = ?change.workloads,
                "the operator confirmed the change of chain: stopping what runs for another one \
                 and keeping its data until its lease's end, and at least 24 hours"
            );
            if let Err(error) = chain_change::withdraw(state_path) {
                warn!(%error, "the files of a change of chain could not be removed");
            }
            return Ok(false);
        }
        Ok(Some(named)) => error!(
            named = %hex::encode(named),
            %genesis,
            "a confirmation names another chain than this Agent's: refused"
        ),
        Ok(None) => {}
        Err(error) => error!(%error, "the confirmation of the chain could not be read"),
    }
    if let Err(error) = chain_change::announce(state_path, &change) {
        error!(%error, "`agent-cli confirm-chain` will not see this change of chain");
    }
    if say_it {
        error!(
            %genesis,
            workloads = ?change.workloads,
            "THIS AGENT IS ON ANOTHER CHAIN than the one its workloads were leased on. Nothing \
             was stopped, and no new work is taken. If chain.chain_spec_path is wrong, put the \
             right file back and restart. If the chain really changed, run: agent-cli \
             confirm-chain --genesis-hex {genesis}"
        );
    }
    Ok(true)
}

/// What [`start`] needs besides the chain and the store.
pub struct OperatorChoice {
    pub state_path: PathBuf,
    /// `chain.stop_other_chain_workloads`.
    pub without_asking: bool,
}

/// Tells the store a chain is configured and binds it as soon as the chain
/// answers: before this returns when it answers at once, in a task otherwise.
/// The task then asks the operator about workloads of another chain.
pub async fn start(
    verifier: Arc<dyn ChainVerifier>,
    account: [u8; 32],
    state: Arc<LocalState>,
    operator: OperatorChoice,
) {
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
        let mut absent: VecDeque<_> = absent.into_iter().collect();
        let mut said: Option<Instant> = None;
        loop {
            let say_it = said.is_none_or(|at| at.elapsed() >= SAY_AGAIN_EVERY);
            let asking = match ask_operator(
                &state,
                &operator.state_path,
                operator.without_asking,
                say_it,
            ) {
                Ok(asking) => asking,
                Err(error) => {
                    error!(%error, "a change of chain could not be looked at");
                    true
                }
            };
            if say_it && asking {
                said = Some(Instant::now());
            }
            if absent.is_empty() && !asking {
                return;
            }
            tokio::time::sleep(LOOK_AGAIN_EVERY).await;
            // A lease that did not exist may be scheduled later under the number
            // an old record holds.
            let round: Vec<_> = absent.drain(..absent.len().min(READS_PER_PASS)).collect();
            if round.is_empty() {
                continue;
            }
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

    fn operator(dir: &tempfile::TempDir) -> OperatorChoice {
        OperatorChoice {
            state_path: dir.path().join("state"),
            without_asking: false,
        }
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
            assert_eq!(
                chain_of_record(&state, other),
                Some(RecordChain::NotOn(GENESIS))
            );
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
        let (state, dir) = old_state(&[record("w1", 1, Some([0x33; 32]))]);
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        start(verifier, ACCOUNT, Arc::clone(&state), operator(&dir)).await;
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
        let (state, dir) = old_state(&[record("old", 1, Some([0x55; 32]))]);
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        start(verifier, ACCOUNT, Arc::clone(&state), operator(&dir)).await;
        assert!(!state.awaits_chain(), "bound before start returns");
        assert_eq!(state.workloads_for_lease("1").expect("scan").len(), 1);

        // The new chain schedules its lease 1 on this provider.
        chain.with_lease(1, &chain.lease(ACCOUNT, LeaseState::Created));
        tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
        assert!(state.workloads_for_lease("1").expect("scan").is_empty());
        let old = state.workload("old").expect("kept");
        assert!(state.is_from_another_chain(&old));
        // It still runs, so the operator is asked before anything else.
        assert!(state.check_new_work().is_err());
        assert!(!state.chain_is_confirmed().expect("read"));
        let path = operator(&dir).state_path;
        assert!(chain_change::confirm(&path, [0xbb; 32]).is_err());
        tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
        assert!(state.check_new_work().is_err());

        chain_change::confirm(&path, GENESIS).expect("the chain the Agent is on");
        tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
        assert!(state.chain_is_confirmed().expect("read"));
        state.check_new_work().expect("new work is taken");
        assert!(matches!(
            chain_change::confirm(&path, GENESIS),
            Err(chain_change::ConfirmError::NothingToConfirm(_))
        ));
    }

    #[tokio::test]
    async fn a_record_set_aside_on_the_wrong_chain_comes_back_on_the_right_one() {
        const WRONG: [u8; 32] = [0xcc; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        {
            // The wrong chain had another lease 1.
            let state = LocalState::open(dir.path()).expect("open state");
            state
                .reserve_workload(&record("w1", 1, Some([0x33; 32])), 8)
                .expect("reserve");
            state
                .settle_workload_chain("w1", RecordChain::NotOn(WRONG))
                .expect("settle");
            state.bind_chain(WRONG).expect("bind");
            assert!(state.workloads_for_lease("1").expect("scan").is_empty());
        }
        let chain = TestChain::new();
        chain.with_lease(1, &chain.lease(ACCOUNT, LeaseState::Active));
        let state = LocalState::open_bounded(dir.path()).expect("reopen state");
        bind(&chain, &ACCOUNT, &state, &mut BTreeSet::new())
            .await
            .expect("bind");
        assert_eq!(
            chain_of_record(&state, "w1"),
            Some(RecordChain::Genesis(GENESIS))
        );
        assert_eq!(state.workloads_for_lease("1").expect("scan").len(), 1);
        state.check_new_work().expect("nothing to confirm");
    }

    #[tokio::test(start_paused = true)]
    async fn a_test_stack_can_skip_the_question() {
        let chain = Arc::new(TestChain::new());
        chain.with_lease(1, &chain.lease(ACCOUNT, LeaseState::Active));
        let (state, dir) = old_state(&[record("old", 1, Some([0x55; 32]))]);
        let mut choice = operator(&dir);
        choice.without_asking = true;
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        start(verifier, ACCOUNT, Arc::clone(&state), choice).await;
        tokio::time::sleep(LOOK_AGAIN_EVERY).await;
        assert!(state.chain_is_confirmed().expect("read"));
    }
}
