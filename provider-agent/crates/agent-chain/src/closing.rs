//! The last statement of a lease, sent by the Agent itself when the escrow is
//! still open (ADR-029 Amendment 1).
//!
//! `complete_and_payout` takes a signed final statement from anyone. The
//! Control Plane normally sends it. When the escrow of a stopped workload is
//! still open an hour later, the Agent signs the lease's totals and sends the
//! call, so the provider depends neither on a central service nor on one
//! delivery succeeding.
//!
//! A final statement ends the lease, so it is signed only once the workload
//! can never run again: a stopped, failed or lost workload is made final first
//! ([`Retire`]), after the same wait. Closing removes the workload's data, so
//! one that failed or was lost is closed only once its lease has ended.
//!
//! An open dispute freezes the escrow. Once it has lapsed, the closing
//! statement applies the lapse (ADR-029 Amendment 2).

use std::collections::BTreeSet;

use agent_core::identity::IdentityManager;
use agent_core::local_state::{
    ClosingAttempt, LocalState, UsageTotals, WorkloadPhase, WorkloadRecord,
};
use tracing::{error, info, warn};

use crate::codec::LeaseState;
use crate::metering::{Statement, MAX_METERING_PERIOD_SECONDS, METERING_SCHEMA_VERSION};
use crate::payout::{
    decode_escrow_facts, escrow_paused_storage_key, escrow_storage_key, read_metering_floor,
    read_standing, EscrowFacts, ReleaseError, DAY_BLOCKS,
};
use crate::submit::{sign_and_submit, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// The wait before closing, in blocks: the operator sets it in seconds
/// (`chain.close_escrow_wait_secs`, one hour by default).
pub fn wait_blocks(seconds: u64) -> u64 {
    seconds.saturating_mul(DAY_BLOCKS) / 86_400
}

/// Ends a stopped, failed or lost workload in two steps, so that its data
/// outlives a closing that fails (ADR-079).
#[async_trait::async_trait]
pub trait Retire: Send + Sync {
    /// Makes the workload final: it never runs again, and its data stays.
    /// `true` once nothing can run it again.
    async fn retire(&self, workload_id: &str) -> Result<bool, String>;
    /// Removes what a final workload left, once its escrow is closed on chain.
    async fn remove_retired(&self, workload_id: &str) -> Result<(), String>;
}

/// Removes what the lease's final workloads left. A failure is tried again at
/// a later pass.
async fn remove_retired(
    local_state: &LocalState,
    retirer: &dyn Retire,
    records: &[WorkloadRecord],
) -> Result<(), ReleaseError> {
    for record in records {
        if record.phase == WorkloadPhase::Stopped || !local_state.is_retired(&record.workload_id)? {
            continue;
        }
        if let Err(error) = retirer.remove_retired(&record.workload_id).await {
            warn!(workload_id = %record.workload_id, %error, "closing: a closed workload could not be removed; tried again later");
        }
    }
    Ok(())
}
/// Blocks between two tries: one hour.
pub const CLOSE_RETRY_BLOCKS: u64 = DAY_BLOCKS / 24;
/// Calls sent for one lease before the Agent gives up. Each one costs a fee.
pub const MAX_CLOSE_ATTEMPTS: u32 = 5;

/// What [`close_once`] did for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseOutcome {
    /// No escrow, already settled, or it pays another provider.
    NothingToClose,
    /// The lease's workload is running, or could not be made final.
    NotStopped,
    /// The workload failed while its lease runs: its data stays for the tenant.
    Kept,
    /// The chain takes no statement for a lease that never started.
    NotStarted,
    Disputed,
    Paused,
    /// Left to the usual path, or a sent call may still land.
    Waiting,
    /// The escrow left the open state.
    Closed,
    /// Sent, but the escrow is still open after the bounded wait.
    Unconfirmed,
    /// The Agent's daily fee budget is spent.
    BudgetSpent,
    /// Every try is used.
    GaveUp,
}

async fn read_escrow(
    verifier: &dyn ChainVerifier,
    lease_id: u64,
) -> Result<Option<EscrowFacts>, ReleaseError> {
    Ok(verifier
        .read_storage_finalized(&escrow_storage_key(lease_id))
        .await?
        .map(|bytes| decode_escrow_facts(&bytes))
        .transpose()?)
}

/// What the closing loop works with.
pub struct Closer<'a> {
    pub verifier: &'a dyn ChainVerifier,
    pub identity: &'a dyn IdentityManager,
    pub account: &'a [u8; 32],
    pub local_state: &'a LocalState,
    pub retirer: &'a dyn Retire,
    /// [`wait_blocks`] of the operator's setting.
    pub wait_blocks: u64,
    /// `chain.payout_release_daily_limit`, shared with `release_payout`.
    pub daily_limit: u32,
    pub timing: &'a SubmitTiming,
}

pub async fn close_once(
    closer: &Closer<'_>,
    lease_id: u64,
    now_unix: u64,
) -> Result<CloseOutcome, ReleaseError> {
    let Closer {
        verifier,
        identity,
        account,
        local_state,
        retirer,
        wait_blocks,
        daily_limit,
        timing,
    } = *closer;
    let lease = lease_id.to_string();
    let records = local_state.workloads_for_lease(&lease)?;
    // Closing makes a kept workload final and removes its data: not on the word
    // of a lease that may be another chain's.
    if records
        .iter()
        .any(|record| record.phase != WorkloadPhase::Stopped && !local_state.is_named(record))
    {
        return Ok(CloseOutcome::NotStopped);
    }
    let Some(record) = records
        .first()
        .filter(|_| records.iter().all(|record| is_over(record.phase)))
    else {
        let genesis = verifier.signing_genesis_hash().await?;
        local_state.clear_pending_close(&genesis, lease_id)?;
        return Ok(CloseOutcome::NotStopped);
    };
    // Closed on chain, or no entry at all: what was made final for it can go
    // now, also when the Agent restarted in between.
    let escrow = match read_escrow(verifier, lease_id).await? {
        Some(escrow) if &escrow.provider != account => return Ok(CloseOutcome::NothingToClose),
        Some(escrow) if escrow.funded || escrow.disputed => escrow,
        _ => {
            remove_retired(local_state, retirer, &records).await?;
            return Ok(CloseOutcome::NothingToClose);
        }
    };
    let head = verifier.finalized_head().await?.number;
    let standing = read_standing(verifier, lease_id, &escrow, head).await?;
    if standing.disputed {
        return Ok(CloseOutcome::Disputed);
    }
    if !standing.takes_statements {
        return Ok(CloseOutcome::NothingToClose);
    }
    let runs = match verifier.read_lease(lease_id).await? {
        Some(lease) if lease.state != LeaseState::Created => {
            // A dispute holds the lease: only its term, the tenant's stop or a
            // ruling ends it.
            matches!(lease.state, LeaseState::Active | LeaseState::Disputed)
                && head < u64::from(lease.end)
        }
        // Not started yet, and it still may.
        Some(lease) if head < u64::from(lease.end) => return Ok(CloseOutcome::NotStarted),
        _ => return Ok(CloseOutcome::NothingToClose),
    };
    let paused = verifier
        .read_storage_finalized(&escrow_paused_storage_key())
        .await?
        .is_some_and(|bytes| bytes != [0]);
    if paused {
        return Ok(CloseOutcome::Paused);
    }
    let genesis = verifier.signing_genesis_hash().await?;
    if runs {
        for record in &records {
            if matches!(record.phase, WorkloadPhase::Failed | WorkloadPhase::Lost)
                && !local_state.is_retired(&record.workload_id)?
            {
                local_state.clear_pending_close(&genesis, lease_id)?;
                return Ok(CloseOutcome::Kept);
            }
        }
    }
    let Some(previous) = local_state.closing_attempt(&genesis, lease_id)? else {
        local_state.put_closing_attempt(
            &genesis,
            lease_id,
            &ClosingAttempt {
                since_block: head,
                attempts: 0,
            },
        )?;
        return Ok(CloseOutcome::Waiting);
    };
    if previous.attempts >= MAX_CLOSE_ATTEMPTS {
        return Ok(CloseOutcome::GaveUp);
    }
    let wait = if previous.attempts == 0 {
        wait_blocks
    } else {
        CLOSE_RETRY_BLOCKS
    };
    if head.saturating_sub(previous.since_block) < wait {
        return Ok(CloseOutcome::Waiting);
    }

    // Final before the statement is signed: once the escrow is closed nothing
    // may run again.
    for record in &records {
        if !retirer
            .retire(&record.workload_id)
            .await
            .map_err(ReleaseError::Retire)?
        {
            return Ok(CloseOutcome::NotStopped);
        }
    }

    // Never below what is settled, and after the last accepted statement.
    let Some(floor) = read_metering_floor(verifier, account, lease_id).await? else {
        return Ok(CloseOutcome::NothingToClose);
    };
    local_state.raise_metering_floor(&record.workload_id, &lease, floor)?;
    let period = local_state.next_metering_period(
        &record.workload_id,
        now_unix,
        MAX_METERING_PERIOD_SECONDS,
    )?;
    // The chain keeps one total per lease: each counter goes out at the
    // highest any record of the lease reached.
    let mut totals = UsageTotals::default();
    for record in &records {
        let own =
            local_state.add_metering_usage(&record.workload_id, &lease, UsageTotals::default())?;
        totals = highest(totals, own);
    }
    let statement = Statement {
        genesis_hash: &genesis,
        workload_id: &record.workload_id,
        lease_id: &lease,
        sequence: period.sequence,
        period_start: period.period_start,
        period_end: period.period_end,
        schema_version: METERING_SCHEMA_VERSION,
        totals,
        final_statement: true,
    };
    let signature: [u8; 64] = identity
        .sign(&statement.signed_bytes())
        .await
        .ok()
        .and_then(|signature| signature.try_into().ok())
        .ok_or_else(|| ChainError::Rpc("the identity could not sign the statement".into()))?;

    // Counted before it is sent: a crash costs one try, never an extra fee.
    if !local_state.spend_fee_budget(&genesis, head, DAY_BLOCKS, daily_limit)? {
        return Ok(CloseOutcome::BudgetSpent);
    }
    local_state.put_closing_attempt(
        &genesis,
        lease_id,
        &ClosingAttempt {
            since_block: head,
            attempts: previous.attempts + 1,
        },
    )?;
    let call = statement.complete_and_payout_call(lease_id, &signature);
    sign_and_submit(verifier, identity, account, &call).await?;

    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        match read_escrow(verifier, lease_id).await {
            // A lapsed dispute reads as disputed until the call lands.
            Ok(escrow) if escrow.is_none_or(|escrow| !escrow.funded && !escrow.disputed) => {
                remove_retired(local_state, retirer, &records).await?;
                return Ok(CloseOutcome::Closed);
            }
            Ok(_) => {}
            Err(error) => warn!(%error, lease_id, "closing: the finalized read failed; polling on"),
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(CloseOutcome::Unconfirmed);
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

fn highest(a: UsageTotals, b: UsageTotals) -> UsageTotals {
    UsageTotals {
        cpu_core_seconds: a.cpu_core_seconds.max(b.cpu_core_seconds),
        ram_mb_seconds: a.ram_mb_seconds.max(b.ram_mb_seconds),
        storage_gb_seconds: a.storage_gb_seconds.max(b.storage_gb_seconds),
        network_egress_mb: a.network_egress_mb.max(b.network_egress_mb),
        network_ingress_mb: a.network_ingress_mb.max(b.network_ingress_mb),
        gpu_seconds: a.gpu_seconds.max(b.gpu_seconds),
    }
}

/// DP23: a database held after its lease ended (`Retained`) is over, so its lease closes like any
/// other. Its volume is kept by the retention record, not by a running workload.
fn is_over(phase: WorkloadPhase) -> bool {
    matches!(
        phase,
        WorkloadPhase::Stopped
            | WorkloadPhase::Failed
            | WorkloadPhase::Lost
            | WorkloadPhase::Retained
    )
}

#[cfg(test)]
mod dp23_tests {
    use super::*;

    /// DP23: a lease whose database is retained (its volume held) is closed, not left open.
    #[test]
    fn a_retained_database_is_over() {
        assert!(is_over(WorkloadPhase::Retained));
        assert!(is_over(WorkloadPhase::Stopped));
        assert!(!is_over(WorkloadPhase::Running));
        // DP26: a paused database is not over; its lease is not closed as if it had stopped.
        assert!(!is_over(WorkloadPhase::Fenced));
        assert!(!is_over(WorkloadPhase::Starting));
    }
}

/// One pass over the workloads of this Agent. `done` holds the leases that need
/// no more reads until the Agent restarts, `given_up` the ones whose failure was
/// already reported.
pub async fn sweep(
    closer: &Closer<'_>,
    now_unix: u64,
    done: &mut BTreeSet<u64>,
    given_up: &mut BTreeSet<u64>,
) -> Result<(), ReleaseError> {
    closer.verifier.readiness().await?;
    let records = closer.local_state.chain_workloads()?;
    // Only a lease whose workloads are all stopped for good can be set aside:
    // a failed one may run again and stop later.
    let unfinished: BTreeSet<&str> = records
        .iter()
        .filter(|record| record.phase != WorkloadPhase::Stopped)
        .map(|record| record.lease_id.as_str())
        .collect();
    let leases: BTreeSet<u64> = records
        .iter()
        .filter_map(|record| record.lease_id.parse::<u64>().ok())
        .filter(|lease_id| !done.contains(lease_id))
        .collect();
    for lease_id in leases {
        match close_once(closer, lease_id, now_unix).await {
            Ok(CloseOutcome::Closed) => {
                info!(lease_id, "escrow closed with the Agent's final statement")
            }
            Ok(CloseOutcome::Unconfirmed) => warn!(
                lease_id,
                "final statement sent but the escrow is still open; sent again later"
            ),
            Ok(CloseOutcome::NothingToClose) => {
                if !unfinished.contains(lease_id.to_string().as_str()) {
                    done.insert(lease_id);
                }
            }
            Ok(CloseOutcome::GaveUp) => {
                if given_up.insert(lease_id) {
                    error!(
                        lease_id,
                        attempts = MAX_CLOSE_ATTEMPTS,
                        "the escrow of a finished workload is still open and every try to close \
                         it failed: what it owes is unpaid, and the tenant can take it back after \
                         the refund window"
                    );
                }
                // With something still to remove, the lease is read again: the
                // escrow can close by another path.
                if !unfinished.contains(lease_id.to_string().as_str()) {
                    done.insert(lease_id);
                }
            }
            Ok(CloseOutcome::BudgetSpent) => {
                warn!("the daily fee budget is spent; escrows left open wait");
                break;
            }
            Ok(_) => {}
            Err(error) => warn!(%error, lease_id, "closing an escrow failed; retried later"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payout::{dispute_storage_key, DISPUTE_LAPSE_BLOCKS};
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    const NOW: u64 = 1_700_000_000;

    struct Agent {
        identity: Ed25519IdentityManager,
        account: [u8; 32],
        state: LocalState,
        _dir: tempfile::TempDir,
    }

    fn agent(phase: WorkloadPhase) -> Agent {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("identity.key");
        std::fs::write(&key_path, [9u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let identity = Ed25519IdentityManager::new(key_path).unwrap();
        let account = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let state = LocalState::open(dir.path().join("state")).unwrap();
        state
            .reserve_workload(
                &WorkloadRecord {
                    workload_id: "workload-7".into(),
                    lease_id: "7".into(),
                    image: "example:tag".into(),
                    spec_hash: [1; 32],
                    container_id: None,
                    vm_handle: None,
                    runtime: Default::default(),
                    phase,
                    egress_mbps: 0,
                    rate_limited: false,
                    lease_end: None,
                    first_lease_end: None,
                    gpu_devices: Vec::new(),
                    volume_mounts: Vec::new(),
                    volume_uuid: None,
                    security_group_rules: None,
                    security_groups_applied: false,
                    verified_deploy: None,
                    chain: None,
                    tenant: None,
                    tenant_network: false,
                    tenant_key: None,
                },
                4,
            )
            .unwrap();
        Agent {
            identity,
            account,
            state,
            _dir: dir,
        }
    }

    fn escrow(chain: &TestChain, provider: &[u8; 32], state: u8) {
        let mut value = vec![0x22; 32];
        value.extend_from_slice(provider);
        value.extend_from_slice(&[0; 8 + 8 + 4 * 8 + 2 + 8]);
        value.push(state);
        value.extend_from_slice(&[0; 4 + 1 + 1 + 8 + 8 + 1 + 1]);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(escrow_storage_key(7), value);
        chain.with_lease(7, &chain.lease(*provider, LeaseState::Active));
    }

    fn put(chain: &TestChain, key: Vec<u8>, value: Vec<u8>) {
        chain.storage.lock().unwrap().insert(key, value);
    }

    /// A `Disputes` entry: opener, since, the state before, deposit.
    fn dispute(chain: &TestChain, since: u32, from: u8) {
        let mut value = vec![0x22; 32];
        value.extend_from_slice(&since.to_le_bytes());
        value.push(from);
        value.extend_from_slice(&10u64.to_le_bytes());
        put(chain, dispute_storage_key(7), value);
    }

    /// ADR-044 Amendment 11: what a lease still needs, from its escrow, its hold
    /// and what the Agent can still do about them.
    #[tokio::test]
    async fn the_fees_a_lease_still_needs_follow_its_escrow() {
        use crate::fee_reserve::owed_fees;
        use crate::payout::payout_hold_storage_key;
        use agent_core::fees::{COLLECT_FEE, OPEN_ORDER_FEES};

        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Running);
        let mut over = BTreeSet::new();
        macro_rules! needs {
            () => {
                owed_fees(&chain, &agent.account, &agent.state, &mut over)
                    .await
                    .unwrap()[&7]
            };
        }
        assert_eq!(needs!(), 0, "no escrow");
        escrow(&chain, &[8; 32], 0);
        assert_eq!(needs!(), 0, "another provider's");
        for open in [0, 3] {
            escrow(&chain, &agent.account, open);
            assert_eq!(needs!(), OPEN_ORDER_FEES, "funded, then disputed");
        }
        // Every try to close it is spent.
        let genesis = chain.signing_genesis_hash().await.unwrap();
        let spent = |attempts| ClosingAttempt {
            since_block: 1,
            attempts,
        };
        agent
            .state
            .put_closing_attempt(&genesis, 7, &spent(MAX_CLOSE_ATTEMPTS))
            .unwrap();
        assert_eq!(needs!(), 0);
        agent
            .state
            .put_closing_attempt(&genesis, 7, &spent(1))
            .unwrap();
        assert_eq!(needs!(), OPEN_ORDER_FEES);
        // It ended without starting: only its tenant can close it.
        let mut lease = chain.lease(agent.account, LeaseState::Created);
        chain.with_lease(7, &lease);
        assert_eq!(needs!(), OPEN_ORDER_FEES, "it may still start");
        // Its workload failed first: nothing is left to close, whatever the term.
        let mut record = agent.state.workload("workload-7").unwrap();
        for (phase, lease_state, fees) in [
            (WorkloadPhase::Failed, LeaseState::Created, 0),
            (WorkloadPhase::Failed, LeaseState::Active, OPEN_ORDER_FEES),
            (WorkloadPhase::Running, LeaseState::Created, OPEN_ORDER_FEES),
        ] {
            record.phase = phase;
            agent.state.store_workload(&record).unwrap();
            chain.with_lease(7, &chain.lease(agent.account, lease_state));
            assert_eq!(needs!(), fees, "{phase:?}, {lease_state:?}");
        }
        lease.end = 1;
        chain.with_lease(7, &lease);
        assert_eq!(needs!(), 0);

        escrow(&chain, &agent.account, 1);
        let hold = |amount: u64| {
            let mut value = amount.to_le_bytes().to_vec();
            value.extend_from_slice(&[0; 4 + 1]);
            value
        };
        put(&chain, payout_hold_storage_key(7), hold(8));
        assert_eq!(needs!(), COLLECT_FEE);
        put(&chain, payout_hold_storage_key(7), hold(7));
        assert_eq!(needs!(), 0, "too small to be collected");
        assert!(over.is_empty(), "it still runs");

        let mut record = agent.state.workload("workload-7").unwrap();
        record.phase = WorkloadPhase::Stopped;
        agent.state.store_workload(&record).unwrap();
        assert_eq!(needs!(), 0);
        assert!(over.contains(&7), "not read again");
    }

    /// The executor's part: makes a record final, and notes how many calls had
    /// been sent by then.
    struct Retirer<'a> {
        state: &'a LocalState,
        chain: &'a TestChain,
        runs: bool,
        sent_before: std::sync::Mutex<Vec<usize>>,
        removed: std::sync::Mutex<Vec<String>>,
    }

    impl<'a> Retirer<'a> {
        fn new(agent: &'a Agent, chain: &'a TestChain) -> Self {
            Self {
                state: &agent.state,
                chain,
                runs: false,
                sent_before: Default::default(),
                removed: Default::default(),
            }
        }
    }

    #[async_trait::async_trait]
    impl Retire for Retirer<'_> {
        async fn retire(&self, workload_id: &str) -> Result<bool, String> {
            self.sent_before
                .lock()
                .unwrap()
                .push(self.chain.submissions.lock().unwrap().len());
            if self.runs {
                return Ok(false);
            }
            self.state.retire_workload(workload_id).unwrap();
            Ok(true)
        }

        async fn remove_retired(&self, workload_id: &str) -> Result<(), String> {
            self.removed.lock().unwrap().push(workload_id.to_string());
            let mut record = self.state.workload(workload_id).unwrap();
            record.phase = WorkloadPhase::Stopped;
            self.state.store_workload(&record).unwrap();
            Ok(())
        }
    }

    /// The lease's own end, or the tenant's stop.
    fn lease_ended(chain: &TestChain, agent: &Agent) {
        chain.with_lease(7, &chain.lease(agent.account, LeaseState::Completed));
    }

    #[tokio::test]
    async fn a_workload_that_keeps_failing_is_not_closed_while_its_lease_runs() {
        for phase in [WorkloadPhase::Failed, WorkloadPhase::Lost] {
            let chain = TestChain::new();
            let agent = agent(phase);
            escrow(&chain, &agent.account, 0);
            let retirer = Retirer::new(&agent, &chain);
            let end = u64::from(chain.lease(agent.account, LeaseState::Active).end);
            for head in [100, 100 + wait_blocks(3600), end - 1] {
                assert_eq!(
                    close_with(&chain, &agent, &retirer, 10, head).await,
                    CloseOutcome::Kept
                );
            }
            assert!(!agent.state.is_retired("workload-7").unwrap());
            assert_eq!(chain.submission_count(), 0);

            // Its term over, the wait begins, and the escrow is closed after it.
            assert_eq!(
                close_with(&chain, &agent, &retirer, 10, end).await,
                CloseOutcome::Waiting
            );
            assert_eq!(
                close_with(&chain, &agent, &retirer, 10, end + 10).await,
                CloseOutcome::Unconfirmed
            );
            assert!(agent.state.is_retired("workload-7").unwrap());
        }
    }

    #[tokio::test]
    async fn a_dispute_does_not_close_a_failed_workload_before_its_term() {
        for phase in [WorkloadPhase::Failed, WorkloadPhase::Lost] {
            let chain = TestChain::new();
            let agent = agent(phase);
            escrow(&chain, &agent.account, 0);
            chain.with_lease(7, &chain.lease(agent.account, LeaseState::Disputed));
            let retirer = Retirer::new(&agent, &chain);
            let end = u64::from(chain.lease(agent.account, LeaseState::Disputed).end);
            for head in [100, 100 + wait_blocks(3600), end - 1] {
                assert_eq!(
                    close_with(&chain, &agent, &retirer, 10, head).await,
                    CloseOutcome::Kept
                );
            }
            assert!(!agent.state.is_retired("workload-7").unwrap());
            assert!(retirer.removed.lock().unwrap().is_empty());
            assert_eq!(chain.submission_count(), 0);

            // The tenant's stop ends the dispute, or the term is over.
            if phase == WorkloadPhase::Failed {
                lease_ended(&chain, &agent);
                assert_eq!(close(&chain, &agent, end - 1).await, CloseOutcome::Waiting);
            } else {
                assert_eq!(close(&chain, &agent, end).await, CloseOutcome::Waiting);
            }
        }
    }

    /// A wait begun by an earlier version does not count.
    #[tokio::test]
    async fn a_wait_already_begun_starts_again_at_the_leases_end() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        escrow(&chain, &agent.account, 0);
        let genesis = chain.signing_genesis_hash().await.unwrap();
        let begun = ClosingAttempt {
            since_block: 0,
            attempts: 0,
        };
        agent
            .state
            .put_closing_attempt(&genesis, 7, &begun)
            .unwrap();
        assert_eq!(close(&chain, &agent, 4000).await, CloseOutcome::Kept);
        lease_ended(&chain, &agent);
        assert_eq!(close(&chain, &agent, 4001).await, CloseOutcome::Waiting);
        assert_eq!(chain.submission_count(), 0);
    }

    /// Made final by an earlier version: nothing can run it again, so its
    /// closing goes on.
    #[tokio::test]
    async fn a_workload_already_made_final_is_still_closed() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        escrow(&chain, &agent.account, 0);
        agent.state.retire_workload("workload-7").unwrap();
        assert_eq!(close(&chain, &agent, 100).await, CloseOutcome::Waiting);
    }

    #[tokio::test]
    async fn a_closing_that_fails_removes_nothing() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        escrow(&chain, &agent.account, 0);
        lease_ended(&chain, &agent);
        let retirer = Retirer::new(&agent, &chain);

        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 100).await,
            CloseOutcome::Waiting
        );
        // Sent, and the escrow stays open.
        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 200).await,
            CloseOutcome::Unconfirmed
        );

        assert!(agent.state.is_retired("workload-7").unwrap());
        assert!(retirer.removed.lock().unwrap().is_empty());
        assert_eq!(
            agent.state.workload("workload-7").unwrap().phase,
            WorkloadPhase::Failed
        );
    }

    #[tokio::test]
    async fn a_closing_that_landed_while_the_agent_was_down_is_followed_by_the_removal() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        // The Agent made the workload final and sent the call, then stopped.
        agent.state.retire_workload("workload-7").unwrap();
        escrow(&chain, &agent.account, 1);
        let retirer = Retirer::new(&agent, &chain);

        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 100).await,
            CloseOutcome::NothingToClose
        );

        assert_eq!(*retirer.removed.lock().unwrap(), ["workload-7"]);
        assert!(chain.submissions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_given_up_closing_is_followed_by_the_removal_once_the_escrow_closes() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        agent.state.retire_workload("workload-7").unwrap();
        escrow(&chain, &agent.account, 0);
        let genesis = chain.signing_genesis_hash().await.unwrap();
        agent
            .state
            .put_closing_attempt(
                &genesis,
                7,
                &ClosingAttempt {
                    since_block: 0,
                    attempts: MAX_CLOSE_ATTEMPTS,
                },
            )
            .unwrap();
        let retirer = Retirer::new(&agent, &chain);
        let timing = SubmitTiming::default();
        let closer = Closer {
            verifier: &chain,
            identity: &agent.identity,
            account: &agent.account,
            local_state: &agent.state,
            retirer: &retirer,
            wait_blocks: 10,
            daily_limit: 20,
            timing: &timing,
        };
        let (mut done, mut given_up) = (BTreeSet::new(), BTreeSet::new());

        sweep(&closer, NOW, &mut done, &mut given_up).await.unwrap();
        assert!(done.is_empty());
        assert!(retirer.removed.lock().unwrap().is_empty());

        // The tenant takes a refund.
        escrow(&chain, &agent.account, 1);
        sweep(&closer, NOW, &mut done, &mut given_up).await.unwrap();
        assert_eq!(*retirer.removed.lock().unwrap(), ["workload-7"]);
    }

    #[tokio::test]
    async fn a_missing_escrow_entry_removes_what_was_made_final() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        agent.state.retire_workload("workload-7").unwrap();
        let retirer = Retirer::new(&agent, &chain);

        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 100).await,
            CloseOutcome::NothingToClose
        );

        assert_eq!(*retirer.removed.lock().unwrap(), ["workload-7"]);
    }

    async fn close(chain: &TestChain, agent: &Agent, head: u64) -> CloseOutcome {
        let retirer = Retirer::new(agent, chain);
        close_with(chain, agent, &retirer, wait_blocks(3600), head).await
    }

    async fn close_with(
        chain: &TestChain,
        agent: &Agent,
        retirer: &Retirer<'_>,
        wait: u64,
        head: u64,
    ) -> CloseOutcome {
        chain.finalized_number.store(head, Ordering::SeqCst);
        let timing = SubmitTiming {
            finality_wait: Duration::from_millis(20),
            poll_interval: Duration::from_millis(5),
            max_attempts: 1,
            retry_backoff: Duration::from_millis(1),
        };
        let closer = Closer {
            verifier: chain,
            identity: &agent.identity,
            account: &agent.account,
            local_state: &agent.state,
            retirer,
            wait_blocks: wait,
            daily_limit: 20,
            timing: &timing,
        };
        close_once(&closer, 7, NOW).await.unwrap()
    }

    /// ADR-029 Amendment 3: the lease is over and its final statement, sent just
    /// before a runtime upgrade, was not taken. No try is spent while the Agent
    /// does not know the new runtime, and the updated one signs a new statement
    /// of the same totals.
    #[tokio::test]
    async fn a_final_statement_lost_at_an_upgrade_is_signed_again() {
        let mut chain = TestChain::new();
        let agent = agent(WorkloadPhase::Stopped);
        escrow(&chain, &agent.account, 0);
        let totals = UsageTotals {
            cpu_core_seconds: 90,
            ..UsageTotals::default()
        };
        agent
            .state
            .add_metering_usage("workload-7", "7", totals)
            .unwrap();
        let attempts = || {
            let attempt = agent.state.closing_attempt(&[0xaa; 32], 7).unwrap();
            attempt.unwrap().attempts
        };
        async fn pass(chain: &TestChain, agent: &Agent) -> Result<(), ReleaseError> {
            let retirer = Retirer::new(agent, chain);
            let timing = SubmitTiming {
                finality_wait: Duration::from_millis(20),
                poll_interval: Duration::from_millis(5),
                max_attempts: 1,
                retry_backoff: Duration::from_millis(1),
            };
            let closer = Closer {
                verifier: chain,
                identity: &agent.identity,
                account: &agent.account,
                local_state: &agent.state,
                retirer: &retirer,
                wait_blocks: 0,
                daily_limit: 20,
                timing: &timing,
            };
            sweep(&closer, NOW, &mut BTreeSet::new(), &mut BTreeSet::new()).await
        }

        pass(&chain, &agent).await.unwrap();
        pass(&chain, &agent).await.unwrap();
        assert_eq!((attempts(), chain.submission_count()), (1, 1));

        // The upgrade, for longer than every try would last.
        let known = std::mem::replace(&mut chain.spec_version, 13);
        for _ in 0..=MAX_CLOSE_ATTEMPTS {
            chain
                .finalized_number
                .fetch_add(CLOSE_RETRY_BLOCKS, Ordering::SeqCst);
            assert!(pass(&chain, &agent).await.is_err());
        }
        assert_eq!((attempts(), chain.submission_count()), (1, 1));

        // The Agent built for the new runtime, on the same local state.
        chain.spec_version = known;
        pass(&chain, &agent).await.unwrap();
        assert_eq!((attempts(), chain.submission_count()), (2, 2));
        let extrinsic = chain.submitted_extrinsics().remove(1);
        let signature: [u8; 64] = extrinsic[extrinsic.len() - 64..].try_into().unwrap();
        let statement = Statement {
            genesis_hash: &[0xaa; 32],
            workload_id: "workload-7",
            lease_id: "7",
            sequence: 2,
            period_start: NOW,
            period_end: NOW,
            schema_version: METERING_SCHEMA_VERSION,
            totals,
            final_statement: true,
        };
        assert!(extrinsic.ends_with(&statement.complete_and_payout_call(7, &signature)));
        ed25519_dalek::VerifyingKey::from_bytes(&agent.account)
            .unwrap()
            .verify_strict(
                &statement.signed_bytes(),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn an_escrow_left_open_is_closed_a_bounded_number_of_times() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Stopped);
        escrow(&chain, &agent.account, 0);
        agent
            .state
            .add_metering_usage(
                "workload-7",
                "7",
                UsageTotals {
                    cpu_core_seconds: 90,
                    ..UsageTotals::default()
                },
            )
            .unwrap();

        // Left to the usual path for an hour.
        assert_eq!(close(&chain, &agent, 100).await, CloseOutcome::Waiting);
        let mut head = 100 + wait_blocks(3600) - 1;
        assert_eq!(close(&chain, &agent, head).await, CloseOutcome::Waiting);
        assert!(chain.submissions.lock().unwrap().is_empty());

        for sent in 1..=MAX_CLOSE_ATTEMPTS {
            head += CLOSE_RETRY_BLOCKS;
            assert_eq!(close(&chain, &agent, head).await, CloseOutcome::Unconfirmed);
            assert_eq!(chain.submissions.lock().unwrap().len(), sent as usize);
            assert_eq!(
                close(&chain, &agent, head + 1).await,
                match sent {
                    MAX_CLOSE_ATTEMPTS => CloseOutcome::GaveUp,
                    _ => CloseOutcome::Waiting,
                }
            );
        }
        head += CLOSE_RETRY_BLOCKS;
        assert_eq!(close(&chain, &agent, head).await, CloseOutcome::GaveUp);

        // The last extrinsic ends with the final flag and a signature of the
        // statement over the lease's totals.
        let extrinsic = chain.submissions.lock().unwrap().last().unwrap().clone();
        let signature: [u8; 64] = extrinsic[extrinsic.len() - 64..].try_into().unwrap();
        let statement = Statement {
            genesis_hash: &[0xaa; 32],
            workload_id: "workload-7",
            lease_id: "7",
            sequence: u64::from(MAX_CLOSE_ATTEMPTS),
            period_start: NOW,
            period_end: NOW,
            schema_version: METERING_SCHEMA_VERSION,
            totals: UsageTotals {
                cpu_core_seconds: 90,
                ..UsageTotals::default()
            },
            final_statement: true,
        };
        assert!(extrinsic.ends_with(&statement.complete_and_payout_call(7, &signature)));
        ed25519_dalek::VerifyingKey::from_bytes(&agent.account)
            .unwrap()
            .verify_strict(
                &statement.signed_bytes(),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn only_a_stopped_workload_with_an_open_escrow_of_its_own_is_closed() {
        let chain = TestChain::new();
        let running = agent(WorkloadPhase::Running);
        escrow(&chain, &running.account, 0);
        assert_eq!(close(&chain, &running, 100).await, CloseOutcome::NotStopped);

        let stopped = agent(WorkloadPhase::Stopped);
        escrow(&chain, &[8; 32], 0);
        assert_eq!(
            close(&chain, &stopped, 100).await,
            CloseOutcome::NothingToClose
        );
        // Completed.
        escrow(&chain, &stopped.account, 1);
        assert_eq!(
            close(&chain, &stopped, 100).await,
            CloseOutcome::NothingToClose
        );
        assert!(chain.submissions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_or_lost_workload_is_made_final_before_its_escrow_is_closed() {
        for phase in [WorkloadPhase::Failed, WorkloadPhase::Lost] {
            let chain = TestChain::new();
            let agent = agent(phase);
            escrow(&chain, &agent.account, 0);
            lease_ended(&chain, &agent);
            agent
                .state
                .add_metering_usage(
                    "workload-7",
                    "7",
                    UsageTotals {
                        cpu_core_seconds: 90,
                        ..UsageTotals::default()
                    },
                )
                .unwrap();
            let retirer = Retirer::new(&agent, &chain);
            // Ten minutes, as set by the operator.
            let wait = wait_blocks(600);
            assert_eq!(wait, 200);

            assert_eq!(
                close_with(&chain, &agent, &retirer, wait, 100).await,
                CloseOutcome::Waiting
            );
            assert_eq!(
                close_with(&chain, &agent, &retirer, wait, 299).await,
                CloseOutcome::Waiting
            );
            // Still open to a retry until the wait is over.
            assert!(retirer.sent_before.lock().unwrap().is_empty());
            assert_eq!(
                close_with(&chain, &agent, &retirer, wait, 300).await,
                CloseOutcome::Unconfirmed
            );
            assert_eq!(*retirer.sent_before.lock().unwrap(), vec![0]);
            assert_eq!(chain.submissions.lock().unwrap().len(), 1);
            // Final, and kept: the escrow is still open.
            assert!(agent.state.is_retired("workload-7").unwrap());
            assert_eq!(agent.state.workload("workload-7").unwrap().phase, phase);
        }
    }

    #[tokio::test]
    async fn a_lost_workload_that_still_runs_is_left_alone() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Lost);
        escrow(&chain, &agent.account, 0);
        lease_ended(&chain, &agent);
        let retirer = Retirer {
            runs: true,
            ..Retirer::new(&agent, &chain)
        };
        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 100).await,
            CloseOutcome::Waiting
        );
        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 200).await,
            CloseOutcome::NotStopped
        );
        assert!(chain.submissions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_workload_that_runs_again_starts_a_new_wait() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        escrow(&chain, &agent.account, 0);
        lease_ended(&chain, &agent);
        assert_eq!(close(&chain, &agent, 100).await, CloseOutcome::Waiting);

        let mut record = agent.state.workload("workload-7").unwrap();
        record.phase = WorkloadPhase::Running;
        agent.state.store_workload(&record).unwrap();
        assert_eq!(close(&chain, &agent, 200).await, CloseOutcome::NotStopped);

        record.phase = WorkloadPhase::Failed;
        agent.state.store_workload(&record).unwrap();
        let later = 100 + wait_blocks(3600);
        assert_eq!(close(&chain, &agent, later).await, CloseOutcome::Waiting);
        assert!(chain.submissions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_disputed_escrow_is_closed_once_the_dispute_has_lapsed() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Stopped);
        escrow(&chain, &agent.account, 3);
        dispute(&chain, 50, 0);
        let lapses_at = 50 + DISPUTE_LAPSE_BLOCKS;
        assert_eq!(close(&chain, &agent, 100).await, CloseOutcome::Disputed);
        assert_eq!(
            close(&chain, &agent, lapses_at - 1).await,
            CloseOutcome::Disputed
        );
        assert!(agent
            .state
            .closing_attempt(&chain.signing_genesis_hash().await.unwrap(), 7)
            .unwrap()
            .is_none());

        assert_eq!(
            close(&chain, &agent, lapses_at).await,
            CloseOutcome::Waiting
        );
        assert_eq!(
            close(&chain, &agent, lapses_at + wait_blocks(3600)).await,
            CloseOutcome::Unconfirmed
        );
        assert_eq!(chain.submission_count(), 1);
    }

    #[tokio::test]
    async fn a_dispute_of_a_settled_escrow_leaves_nothing_to_close() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Stopped);
        escrow(&chain, &agent.account, 3);
        // Disputed after it was completed.
        dispute(&chain, 50, 1);
        assert_eq!(
            close(&chain, &agent, 50 + DISPUTE_LAPSE_BLOCKS).await,
            CloseOutcome::NothingToClose
        );
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn no_statement_is_signed_for_a_lease_that_never_started() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Failed);
        escrow(&chain, &agent.account, 0);
        chain.with_lease(7, &chain.lease(agent.account, LeaseState::Created));
        let retirer = Retirer::new(&agent, &chain);
        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 100).await,
            CloseOutcome::NotStarted
        );
        // Still open to a retry while its term runs.
        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 4999).await,
            CloseOutcome::NotStarted
        );
        assert_eq!(
            close_with(&chain, &agent, &retirer, 10, 5000).await,
            CloseOutcome::NothingToClose
        );
        assert!(retirer.sent_before.lock().unwrap().is_empty());
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn closing_calls_stop_at_the_daily_fee_budget() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Stopped);
        escrow(&chain, &agent.account, 0);
        let genesis = chain.signing_genesis_hash().await.unwrap();
        for _ in 0..20 {
            assert!(agent
                .state
                .spend_fee_budget(&genesis, 100, DAY_BLOCKS, 20)
                .unwrap());
        }
        assert_eq!(close(&chain, &agent, 100).await, CloseOutcome::Waiting);
        let due = 100 + wait_blocks(3600);
        assert_eq!(close(&chain, &agent, due).await, CloseOutcome::BudgetSpent);
        assert_eq!(chain.submission_count(), 0);
        assert_eq!(
            close(&chain, &agent, 100 + DAY_BLOCKS).await,
            CloseOutcome::Unconfirmed
        );
    }

    #[tokio::test]
    async fn the_closing_statement_carries_the_highest_totals_of_the_lease() {
        let chain = TestChain::new();
        let agent = agent(WorkloadPhase::Stopped);
        escrow(&chain, &agent.account, 0);
        let mut second = agent.state.workload("workload-7").unwrap();
        second.workload_id = "workload-7b".into();
        agent.state.reserve_workload(&second, 4).unwrap();
        for (workload, cpu, ram) in [("workload-7", 90, 5), ("workload-7b", 40, 70)] {
            agent
                .state
                .add_metering_usage(
                    workload,
                    "7",
                    UsageTotals {
                        cpu_core_seconds: cpu,
                        ram_mb_seconds: ram,
                        ..UsageTotals::default()
                    },
                )
                .unwrap();
        }
        close(&chain, &agent, 100).await;
        close(&chain, &agent, 100 + wait_blocks(3600)).await;

        let extrinsic = chain.submissions.lock().unwrap().last().unwrap().clone();
        let signature: [u8; 64] = extrinsic[extrinsic.len() - 64..].try_into().unwrap();
        let statement = Statement {
            genesis_hash: &[0xaa; 32],
            workload_id: "workload-7",
            lease_id: "7",
            sequence: 1,
            period_start: NOW,
            period_end: NOW,
            schema_version: METERING_SCHEMA_VERSION,
            totals: UsageTotals {
                cpu_core_seconds: 90,
                ram_mb_seconds: 70,
                ..UsageTotals::default()
            },
            final_statement: true,
        };
        assert!(extrinsic.ends_with(&statement.complete_and_payout_call(7, &signature)));
    }
}
