//! The last statement of a lease, sent by the Agent itself when the escrow is
//! still open (ADR-029 Amendment 1).
//!
//! `complete_and_payout` takes a signed final statement from anyone. The
//! Control Plane normally sends it. When the escrow of a stopped workload is
//! still open an hour later, the Agent signs the lease's totals and sends the
//! call, so the provider depends neither on a central service nor on one
//! delivery succeeding.

use std::collections::BTreeSet;

use agent_core::identity::IdentityManager;
use agent_core::local_state::{ClosingAttempt, LocalState, UsageTotals, WorkloadPhase};
use tracing::{error, info, warn};

use crate::metering::{Statement, MAX_METERING_PERIOD_SECONDS, METERING_SCHEMA_VERSION};
use crate::payout::{
    decode_escrow_facts, escrow_paused_storage_key, escrow_storage_key, read_metering_floor,
    EscrowFacts, ReleaseError, DAY_BLOCKS,
};
use crate::submit::{sign_and_submit, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// Blocks the escrow is left to the usual path: one hour.
pub const CLOSE_GRACE_BLOCKS: u64 = DAY_BLOCKS / 24;
/// Blocks between two tries: one hour.
pub const CLOSE_RETRY_BLOCKS: u64 = DAY_BLOCKS / 24;
/// Calls sent for one lease before the Agent gives up. Each one costs a fee.
pub const MAX_CLOSE_ATTEMPTS: u32 = 5;

/// What [`close_once`] did for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseOutcome {
    /// No escrow, already settled, or it pays another provider.
    NothingToClose,
    /// The lease's workload is not stopped.
    NotStopped,
    Paused,
    /// Left to the usual path, or a sent call may still land.
    Waiting,
    /// The escrow left the open state.
    Closed,
    /// Sent, but the escrow is still open after the bounded wait.
    Unconfirmed,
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

pub async fn close_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    local_state: &LocalState,
    lease_id: u64,
    now_unix: u64,
    timing: &SubmitTiming,
) -> Result<CloseOutcome, ReleaseError> {
    let lease = lease_id.to_string();
    let records = local_state.workloads_for_lease(&lease)?;
    let Some(record) = records.first().filter(|_| {
        records
            .iter()
            .all(|record| record.phase == WorkloadPhase::Stopped)
    }) else {
        return Ok(CloseOutcome::NotStopped);
    };
    match read_escrow(verifier, lease_id).await? {
        Some(escrow) if &escrow.provider == account && escrow.funded => {}
        _ => return Ok(CloseOutcome::NothingToClose),
    }
    let paused = verifier
        .read_storage_finalized(&escrow_paused_storage_key())
        .await?
        .is_some_and(|bytes| bytes != [0]);
    if paused {
        return Ok(CloseOutcome::Paused);
    }
    let head = verifier.finalized_head().await?.number;
    let genesis = verifier.signing_genesis_hash().await?;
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
        CLOSE_GRACE_BLOCKS
    } else {
        CLOSE_RETRY_BLOCKS
    };
    if head.saturating_sub(previous.since_block) < wait {
        return Ok(CloseOutcome::Waiting);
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
    let totals =
        local_state.add_metering_usage(&record.workload_id, &lease, UsageTotals::default())?;
    let statement = Statement {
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
            Ok(escrow) if escrow.is_none_or(|escrow| !escrow.funded) => {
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

/// One pass over the stopped workloads of this Agent. `done` holds the leases
/// that need no more reads until the Agent restarts.
pub async fn sweep(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    local_state: &LocalState,
    now_unix: u64,
    timing: &SubmitTiming,
    done: &mut BTreeSet<u64>,
) -> Result<(), ReleaseError> {
    verifier.readiness().await?;
    let leases: BTreeSet<u64> = local_state
        .workloads()?
        .iter()
        .filter(|record| record.phase == WorkloadPhase::Stopped)
        .filter_map(|record| record.lease_id.parse::<u64>().ok())
        .filter(|lease_id| !done.contains(lease_id))
        .collect();
    for lease_id in leases {
        match close_once(
            verifier,
            identity,
            account,
            local_state,
            lease_id,
            now_unix,
            timing,
        )
        .await
        {
            Ok(CloseOutcome::Closed) => {
                info!(lease_id, "escrow closed with the Agent's final statement")
            }
            Ok(CloseOutcome::Unconfirmed) => warn!(
                lease_id,
                "final statement sent but the escrow is still open; sent again later"
            ),
            Ok(CloseOutcome::NothingToClose) => {
                done.insert(lease_id);
            }
            Ok(CloseOutcome::GaveUp) => {
                error!(
                    lease_id,
                    attempts = MAX_CLOSE_ATTEMPTS,
                    "the escrow of a stopped workload is still open and every try to close it \
                     failed: what it owes is unpaid, and the tenant can take it back after the \
                     refund window"
                );
                done.insert(lease_id);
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
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;
    use agent_core::local_state::WorkloadRecord;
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
                    gpu_devices: Vec::new(),
                    volume_mounts: Vec::new(),
                    volume_uuid: None,
                    security_group_rules: None,
                    security_groups_applied: false,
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
    }

    async fn close(chain: &TestChain, agent: &Agent, head: u64) -> CloseOutcome {
        chain.finalized_number.store(head, Ordering::SeqCst);
        let timing = SubmitTiming {
            finality_wait: Duration::from_millis(20),
            poll_interval: Duration::from_millis(5),
            max_attempts: 1,
            retry_backoff: Duration::from_millis(1),
        };
        close_once(
            chain,
            &agent.identity,
            &agent.account,
            &agent.state,
            7,
            NOW,
            &timing,
        )
        .await
        .unwrap()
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
        let mut head = 100 + CLOSE_GRACE_BLOCKS - 1;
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
}
