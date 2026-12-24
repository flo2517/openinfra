//! Which of the Agent's stored records are about leases of the chain it serves.
//!
//! Lease numbers start again on every new chain, and the Agent's state outlives
//! a chain: a testnet that starts over, or `make dev-clean`. The genesis hash is
//! not enough to tell: a chain that starts over from the same chain spec has the
//! same one. So a record is compared with the finalized lease of its number:
//!
//! - its commitment is that lease's: the record is this chain's. The commitment
//!   covers a random salt, so two chains cannot share one;
//! - the lease has another provider, tenant or commitment: the record is not;
//! - there is no such lease and the node is up to date: the record is not, since
//!   the runtime never removes a lease;
//! - nothing decides (the node is behind, or the record is too old to compare):
//!   it is kept as before, and so still holds its lease number.
//!
//! What still runs is compared at the start, and what is over when a lease of
//! its number comes up ([`compare_with_lease`]).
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
use std::collections::{btree_map::Entry, BTreeMap};
use std::path::{Path, PathBuf};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;
use tracing::{error, info, warn};

const RETRY_EVERY: Duration = Duration::from_secs(5);
/// How often what is not settled is looked at again.
const LOOK_AGAIN_EVERY: Duration = Duration::from_secs(10);
/// How often an unanswered change of chain is said again.
const SAY_AGAIN_EVERY: Duration = Duration::from_secs(600);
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
    commitment: Option<[u8; 32]>,
    lease: &Lease,
    account: &[u8; 32],
    genesis: [u8; 32],
) -> Option<RecordChain> {
    if &lease.provider != account
        || record.tenant.is_some_and(|tenant| tenant != lease.consumer)
        || commitment.is_some_and(|commitment| commitment != lease.resource_hash)
    {
        return Some(RecordChain::NotOn(genesis));
    }
    commitment.map(|_| RecordChain::Genesis(genesis))
}

fn settle(
    state: &LocalState,
    record: &WorkloadRecord,
    chain: RecordChain,
) -> Result<(), LocalStateError> {
    if record.chain == Some(chain) {
        return Ok(());
    }
    state.settle_workload_chain(&record.workload_id, chain)?;
    if matches!(chain, RecordChain::NotOn(_)) {
        say_set_aside(record);
    }
    Ok(())
}

fn say_set_aside(record: &WorkloadRecord) {
    warn!(
        workload_id = %record.workload_id,
        lease_id = %record.lease_id,
        "a stored workload is not the one of its lease number on this chain: it is from another \
         chain, or from this one before it started over. Its record is kept and no longer holds \
         the lease number"
    );
}

/// What the finalized lease of the record's number says of it.
fn settle_with_lease(
    state: &LocalState,
    record: &WorkloadRecord,
    lease: &Lease,
    account: &[u8; 32],
    genesis: [u8; 32],
) -> Result<(), LocalStateError> {
    let commitment = state.lease_commitment(record)?;
    if let Some(chain) = chain_of(record, commitment, lease, account, genesis) {
        return settle(state, record, chain);
    }
    // An old Agent's record, with no commitment. Its lease was missing only for
    // a while if the same tenant holds it.
    if record.tenant == Some(lease.consumer) && state.take_back(&record.workload_id)? {
        info!(
            workload_id = %record.workload_id,
            lease_id = %record.lease_id,
            "the lease of a stored workload was found after all: the record holds its number again"
        );
    }
    Ok(())
}

/// Compares the records under this lease's number with the finalized lease,
/// before anything concludes from them that it is already deployed.
pub fn compare_with_lease(
    state: &LocalState,
    account: &[u8; 32],
    lease_id: u64,
    lease: &Lease,
) -> Result<(), LocalStateError> {
    let Some(genesis) = state.genesis() else {
        return Ok(());
    };
    for record in state.workloads_for_lease(&lease_id.to_string())? {
        settle_with_lease(state, &record, lease, account, genesis)?;
    }
    Ok(())
}

/// Compares these records with their finalized leases. Another chain's own, by
/// its genesis, needs no comparison. Returns whether the node was up to date: a
/// missing lease decided nothing otherwise.
async fn compare(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    state: &LocalState,
    genesis: [u8; 32],
    records: Vec<WorkloadRecord>,
) -> Result<bool, SortError> {
    let mut leases = BTreeMap::new();
    // A node that is behind also finds no lease.
    let up_to_date = verifier.readiness().await.is_ok();
    for record in records {
        if matches!(record.chain, Some(RecordChain::Genesis(own)) if own != genesis) {
            continue;
        }
        let Ok(lease_id) = record.lease_id.parse::<u64>() else {
            continue;
        };
        if let Entry::Vacant(slot) = leases.entry(lease_id) {
            slot.insert(verifier.read_lease(lease_id).await?);
        }
        match leases.get(&lease_id) {
            Some(Some(lease)) => settle_with_lease(state, &record, lease, account, genesis)?,
            _ if up_to_date && record.chain != Some(RecordChain::NotOn(genesis)) => {
                state.set_aside_missing(&record.workload_id, genesis)?;
                say_set_aside(&record);
            }
            _ => {}
        }
    }
    Ok(up_to_date)
}

/// Compares what may still run, and every record that was never compared here,
/// then binds the store to the chain. Nothing reads a lease number from the
/// store before that. Returns the genesis, and whether the node was up to date.
async fn bind(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    state: &LocalState,
) -> Result<([u8; 32], bool), SortError> {
    let genesis = verifier.signing_genesis_hash().await?;
    let mut records = state.workloads()?;
    records.retain(|record| {
        let compared = matches!(
            record.chain,
            Some(RecordChain::Genesis(chain) | RecordChain::NotOn(chain)) if chain == genesis
        );
        !(record.phase.is_over() && compared)
    });
    let up_to_date = compare(verifier, account, state, genesis, records).await?;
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
    Ok((genesis, up_to_date))
}

/// What may still run and is not known to be of this chain: a node that has
/// caught up may now tell, or tell otherwise. `all`: what is named after this
/// chain too, since a chain started over from the same spec has the same name.
fn unsettled(state: &LocalState, all: bool) -> Result<Vec<WorkloadRecord>, LocalStateError> {
    let mut records = state.workloads()?;
    let mut failed = None;
    records.retain(|record| {
        let confirmed = state.stop_is_confirmed(record).unwrap_or_else(|error| {
            failed = Some(error);
            true
        });
        !record.phase.is_over() && (all || !state.is_named(record)) && !confirmed
    });
    match failed {
        Some(error) => Err(error),
        None => Ok(records),
    }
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
            "THIS AGENT IS ON ANOTHER CHAIN than the one its workloads were leased on, or that \
             chain started over. Nothing was stopped, and no new work is taken. If \
             chain.chain_spec_path is wrong, put the right file back and restart. If the chain \
             really changed, run: agent-cli confirm-chain --genesis-hex {genesis}"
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
    let first = tokio::time::timeout(FIRST_TRY, bind(&*verifier, &account, &state)).await;
    tokio::spawn(async move {
        let mut bound = first.ok().and_then(Result::ok);
        let (genesis, mut up_to_date) = loop {
            if let Some(bound) = bound {
                break bound;
            }
            tokio::time::sleep(RETRY_EVERY).await;
            match bind(&*verifier, &account, &state).await {
                Ok(done) => bound = Some(done),
                Err(SortError::State(error)) => {
                    error!(%error, "the Agent's records could not be bound to their chain; no lease is handled until they are");
                }
                // The reachability watchdog reports a chain that stays silent.
                Err(SortError::Chain(_)) => {}
            }
        };
        let mut said: Option<Instant> = None;
        loop {
            let say_it = said.is_none_or(|at| at.elapsed() >= SAY_AGAIN_EVERY);
            match ask_operator(
                &state,
                &operator.state_path,
                operator.without_asking,
                say_it,
            ) {
                Ok(true) if say_it => said = Some(Instant::now()),
                Ok(true) => {}
                Ok(false) => said = None,
                Err(error) => error!(%error, "a change of chain could not be looked at"),
            }
            tokio::time::sleep(LOOK_AGAIN_EVERY).await;
            let again = match unsettled(&state, !up_to_date) {
                Ok(records) => records,
                Err(error) => {
                    error!(%error, "the Agent's records could not be read");
                    continue;
                }
            };
            if again.is_empty() {
                continue;
            }
            match compare(&*verifier, &account, &state, genesis, again).await {
                Ok(now) => up_to_date |= now,
                Err(error) => {
                    warn!(%error, "workloads of an unknown chain not compared again");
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
            first_lease_end: None,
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

        let genesis = bind(&chain, &ACCOUNT, &state).await.expect("bind");

        assert_eq!(genesis, (GENESIS, true));
        assert_eq!(
            chain_of_record(&state, "proven"),
            Some(RecordChain::Genesis(GENESIS))
        );
        for other in [
            "other-spec",
            "other-tenant",
            "other-provider",
            "no-lease",
            "over",
        ] {
            assert_eq!(
                chain_of_record(&state, other),
                Some(RecordChain::NotOn(GENESIS))
            );
        }
        for unknown in ["too-old", "over-here"] {
            assert_eq!(chain_of_record(&state, unknown), None, "{unknown}");
        }
        // What is not proven to be foreign still holds its lease number.
        for (lease_id, holders) in [("1", 1), ("2", 0), ("3", 2), ("4", 0), ("6", 0), ("7", 0)] {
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
        let (state, _dir) = old_state(&[over, record("runs", 8, Some([0x33; 32]))]);
        bind(&chain, &ACCOUNT, &state).await.expect("bind");
        assert_eq!(chain_of_record(&state, "over"), None);
        assert_eq!(chain_of_record(&state, "runs"), None);
        assert_eq!(
            unsettled(&state, false).expect("read").len(),
            1,
            "looked at again"
        );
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
    async fn an_old_record_gives_its_number_up_and_the_operator_is_asked() {
        let chain = Arc::new(TestChain::new());
        let (state, dir) = old_state(&[record("old", 1, Some([0x55; 32]))]);
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        start(verifier, ACCOUNT, Arc::clone(&state), operator(&dir)).await;
        assert!(!state.awaits_chain(), "bound before start returns");
        // This chain has no lease 1 yet: the record is not one of its own.
        assert!(state.workloads_for_lease("1").expect("scan").is_empty());
        let old = state.workload("old").expect("kept");
        assert!(state.is_from_another_chain(&old));
        // It still runs, so the operator is asked before anything else.
        assert!(state.check_new_work().is_err());
        assert!(!state.stop_is_confirmed(&old).expect("read"));
        let path = operator(&dir).state_path;
        assert!(chain_change::confirm(&path, [0xbb; 32]).is_err());
        tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
        assert!(state.check_new_work().is_err());

        chain_change::confirm(&path, GENESIS).expect("the chain the Agent is on");
        tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
        assert!(state.stop_is_confirmed(&old).expect("read"));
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
        bind(&chain, &ACCOUNT, &state).await.expect("bind");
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
        let old = state.workload("old").expect("kept");
        assert!(state.stop_is_confirmed(&old).expect("read"));
    }

    /// `make dev-clean`, or a testnet started again from the same file: the
    /// genesis is the same and only the leases differ.
    #[tokio::test]
    async fn a_chain_started_over_from_the_same_spec_is_another_chain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut over = record("over", 1, None);
        {
            let state = LocalState::open(dir.path()).expect("open state");
            state.bind_chain(GENESIS).expect("bind");
            let deploy = record("over", 1, Some([0x55; 32])).verified_deploy;
            state.reserve_workload(&over, 8).expect("reserve");
            state
                .set_verified_deploy("over", "container-over", deploy.expect("deploy"))
                .expect("commitment");
            // A stop clears the deploy it could restart from.
            over.phase = WorkloadPhase::Stopped;
            state.store_workload(&over).expect("stop");
            state
                .reserve_workload(&record("runs", 2, Some([0x55; 32])), 8)
                .expect("reserve");
        }
        let chain = TestChain::new();
        let lease = chain.lease(ACCOUNT, LeaseState::Created);
        let state = LocalState::open_bounded(dir.path()).expect("reopen state");
        bind(&chain, &ACCOUNT, &state).await.expect("bind");

        // Lease 2 does not exist here: the operator is asked about its workload.
        let change = state.chain_change().expect("read").expect("a change");
        assert_eq!(
            change.workloads,
            vec![("runs".to_string(), "2".to_string())]
        );
        // Lease 1 comes up again, for another workload.
        assert_eq!(state.workloads_for_lease("1").expect("scan").len(), 1);
        compare_with_lease(&state, &ACCOUNT, 1, &lease).expect("compare");
        assert!(state.workloads_for_lease("1").expect("scan").is_empty());
    }

    /// A node that called itself up to date too early raises the question, and
    /// takes it back.
    #[tokio::test(start_paused = true)]
    async fn the_question_goes_away_when_the_lease_is_found_after_all() {
        let chain = Arc::new(TestChain::new());
        let (state, dir) = old_state(&[record("w1", 1, Some([0x33; 32]))]);
        let verifier: Arc<dyn ChainVerifier> = chain.clone();
        start(verifier, ACCOUNT, Arc::clone(&state), operator(&dir)).await;
        assert!(state.check_new_work().is_err());
        chain.with_lease(1, &chain.lease(ACCOUNT, LeaseState::Active));
        tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
        state.check_new_work().expect("nothing to ask");
        assert_eq!(
            chain_of_record(&state, "w1"),
            Some(RecordChain::Genesis(GENESIS))
        );
    }

    /// The same genesis, and a workload that still runs: a missing lease says
    /// nothing before the node is up to date, and another lease of the same
    /// number says it all.
    #[tokio::test(start_paused = true)]
    async fn after_a_restart_from_the_same_spec_a_missing_lease_waits_for_the_node() {
        for other_lease in [false, true] {
            let mut own = record("runs", 1, Some([0x55; 32]));
            own.chain = Some(RecordChain::Genesis(GENESIS));
            let (state, dir) = old_state(&[own]);
            let chain = Arc::new(TestChain::new());
            chain.not_ready.store(true, Ordering::SeqCst);
            if other_lease {
                chain.with_lease(1, &chain.lease(ACCOUNT, LeaseState::Active));
            }
            let verifier: Arc<dyn ChainVerifier> = chain.clone();
            start(verifier, ACCOUNT, Arc::clone(&state), operator(&dir)).await;
            tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
            assert_eq!(state.check_new_work().is_err(), other_lease);

            chain.not_ready.store(false, Ordering::SeqCst);
            tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
            assert!(state.check_new_work().is_err(), "asked once it is");
            assert!(state.workloads_for_lease("1").expect("scan").is_empty());
        }
    }

    /// A pushed or secret-bearing workload of an older Agent has no commitment.
    #[tokio::test(start_paused = true)]
    async fn a_lease_that_was_missing_for_a_while_takes_its_workload_back() {
        for (consumer, comes_back) in [([0x22; 32], true), ([0x44; 32], false)] {
            for before in [None, Some(RecordChain::Genesis(GENESIS))] {
                let mut own = record("runs", 1, None);
                own.tenant = Some([0x22; 32]);
                own.chain = before;
                let (state, dir) = old_state(&[own]);
                let chain = Arc::new(TestChain::new());
                let verifier: Arc<dyn ChainVerifier> = chain.clone();
                start(verifier, ACCOUNT, Arc::clone(&state), operator(&dir)).await;
                tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
                assert!(state.check_new_work().is_err());

                let mut lease = chain.lease(ACCOUNT, LeaseState::Active);
                lease.consumer = consumer;
                chain.with_lease(1, &lease);
                tokio::time::sleep(LOOK_AGAIN_EVERY * 2).await;
                assert_eq!(state.check_new_work().is_ok(), comes_back);
                if comes_back {
                    assert_eq!(chain_of_record(&state, "runs"), before);
                }
            }
        }
    }

    /// The operator's answer and the end of a workload are not undone.
    #[tokio::test]
    async fn a_stopped_workload_is_not_taken_back() {
        let mut own = record("runs", 1, None);
        own.tenant = Some([0x22; 32]);
        let mut over = record("over", 2, None);
        over.tenant = own.tenant;
        let (state, _dir) = old_state(&[own, over]);
        let chain = TestChain::new();
        bind(&chain, &ACCOUNT, &state).await.expect("bind");
        state.confirm_chain(GENESIS).expect("confirm");
        let mut over = state.workload("over").expect("record");
        over.phase = WorkloadPhase::Stopped;
        state.store_workload(&over).expect("store");

        for lease_id in [1, 2] {
            let lease = chain.lease(ACCOUNT, LeaseState::Active);
            compare_with_lease(&state, &ACCOUNT, lease_id, &lease).expect("compare");
            let holds = state.workloads_for_lease(&lease_id.to_string());
            assert!(holds.expect("scan").is_empty());
        }
    }
}
