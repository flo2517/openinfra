//! The statements of a running lease, sent by the Agent itself on a period
//! (ADR-029 Amendment 2).
//!
//! `stream_settle` pays what was measured so far and leaves the escrow open.
//! The chain sees nothing but what it has accepted, so without these a machine
//! that dies for good is paid nothing for the time it ran.
//!
//! Each lease sends at its own point of the period. One is skipped, never
//! caught up, when there is too little to collect, when the escrow or the
//! lease takes no partial statement, or when the send fails.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use agent_core::local_state::{LocalState, UsageTotals, WorkloadPhase};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::codec::LeaseState;
use crate::metering::{Statement, METERING_SCHEMA_VERSION};
use crate::payout::{
    decode_funded_terms, escrow_paused_storage_key, escrow_storage_key, read_metering_floor,
    read_standing, unsettled_charge, ReleaseError,
};
use crate::submit::sign_and_submit;
use crate::verifier::{ChainError, ChainVerifier};

/// How often the leases are looked at. A period is far longer.
const POLL_EVERY: Duration = Duration::from_secs(60);

/// One measurement of a workload: the window and the lease's running totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub sequence: u64,
    pub period_start: u64,
    pub period_end: u64,
    pub totals: UsageTotals,
}

#[async_trait::async_trait]
pub trait Sampler: Send + Sync {
    async fn sample(&self, workload_id: &str, now_unix: u64) -> Result<Sample, String>;
}

/// The operator's settings.
#[derive(Debug, Clone, Copy)]
pub struct PartialPolicy {
    /// `chain.partial_statement_secs`; `0` sends none.
    pub period_secs: u64,
    /// `chain.partial_statement_min_charge`: a statement that would collect
    /// less is not worth its fee.
    pub min_charge: u64,
}

/// What [`PartialSettler::settle`] did for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartialOutcome {
    /// The escrow or the lease takes no partial statement now.
    NotOpen,
    Paused,
    BelowMinimum {
        charge: u64,
    },
    /// The units left are kept to close and collect the open orders, whose
    /// closing statement charges the same usage (ADR-044 Amendment 11).
    KeptForClosing,
    Sent {
        charge: u64,
    },
}

pub struct PartialSettler {
    pub verifier: Arc<dyn ChainVerifier>,
    pub identity: Arc<dyn IdentityManager>,
    pub local_state: Arc<LocalState>,
    pub sampler: Arc<dyn Sampler>,
    pub account: [u8; 32],
    pub policy: PartialPolicy,
    /// The period each lease was last looked at in.
    slots: HashMap<u64, u64>,
}

/// Where in the period a lease sends, so that leases do not all send at once.
fn offset(genesis: &[u8; 32], lease_id: u64, period_secs: u64) -> u64 {
    let digest = Sha256::new()
        .chain_update(genesis)
        .chain_update(lease_id.to_le_bytes())
        .finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(first) % period_secs.max(1)
}

impl PartialSettler {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        identity: Arc<dyn IdentityManager>,
        local_state: Arc<LocalState>,
        sampler: Arc<dyn Sampler>,
        account: [u8; 32],
        policy: PartialPolicy,
    ) -> Self {
        Self {
            verifier,
            identity,
            local_state,
            sampler,
            account,
            policy,
            slots: HashMap::new(),
        }
    }

    pub async fn run(mut self) {
        if self.policy.period_secs == 0 {
            info!("chain.partial_statement_secs = 0: this Agent sends no partial statement");
            return;
        }
        loop {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            if let Err(error) = self.poll(now).await {
                warn!(%error, "partial statements skipped; retried later");
            }
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// One look at every running workload: those whose turn came are settled.
    pub async fn poll(&mut self, now_unix: u64) -> Result<(), ReleaseError> {
        let period = self.policy.period_secs;
        if period == 0 {
            return Ok(());
        }
        self.verifier.readiness().await?;
        let genesis = self.verifier.signing_genesis_hash().await?;
        for record in self.local_state.chain_workloads()? {
            // ADR-058: a managed database shares its container with the tenant's record, which its starts
            // mark Running and whose stopped time is not counted. That one is metered, never the database's own.
            if record.phase != WorkloadPhase::Running
                || agent_core::local_state::is_database_record_id(&record.workload_id)
            {
                continue;
            }
            let Ok(lease_id) = record.lease_id.parse::<u64>() else {
                continue;
            };
            let slot =
                now_unix.saturating_add(period - offset(&genesis, lease_id, period)) / period;
            // The first look only notes the period: a restart sends nothing early.
            match self.slots.insert(lease_id, slot) {
                Some(last) if last < slot => {}
                _ => continue,
            }
            match self.settle(&record.workload_id, lease_id, now_unix).await {
                Ok(PartialOutcome::Sent { charge }) => {
                    info!(lease_id, charge, "partial statement sent (stream_settle)")
                }
                Ok(outcome) => info!(
                    lease_id,
                    ?outcome,
                    "no partial statement this period: nothing is collected"
                ),
                Err(error) => {
                    warn!(%error, lease_id, "partial statement not sent; the next period tries again")
                }
            }
        }
        Ok(())
    }

    pub async fn settle(
        &self,
        workload_id: &str,
        lease_id: u64,
        now_unix: u64,
    ) -> Result<PartialOutcome, ReleaseError> {
        let verifier = &*self.verifier;
        let Some(bytes) = verifier
            .read_storage_finalized(&escrow_storage_key(lease_id))
            .await?
        else {
            return Ok(PartialOutcome::NotOpen);
        };
        let terms = decode_funded_terms(&bytes)?;
        if terms.provider != self.account {
            return Ok(PartialOutcome::NotOpen);
        }
        let head = verifier.finalized_head().await?.number;
        let facts = crate::payout::decode_escrow_facts(&bytes)?;
        if !read_standing(verifier, lease_id, &facts, head)
            .await?
            .takes_statements
        {
            return Ok(PartialOutcome::NotOpen);
        }
        // Once the lease is over, only the closing statement is taken.
        match verifier.read_lease(lease_id).await? {
            Some(lease)
                if matches!(lease.state, LeaseState::Active | LeaseState::Disputed)
                    && head < u64::from(lease.end) => {}
            _ => return Ok(PartialOutcome::NotOpen),
        }
        let paused = verifier
            .read_storage_finalized(&escrow_paused_storage_key())
            .await?
            .is_some_and(|bytes| bytes != [0]);
        if paused {
            return Ok(PartialOutcome::Paused);
        }
        let Some(settled) = read_metering_floor(verifier, &self.account, lease_id).await? else {
            return Ok(PartialOutcome::NotOpen);
        };
        if self.local_state.fee_status()?.is_some_and(|fees| {
            fees.free
                < fees
                    .reserved
                    .saturating_add(agent_core::fees::STATEMENT_FEE)
        }) {
            return Ok(PartialOutcome::KeptForClosing);
        }
        let lease = lease_id.to_string();
        self.local_state
            .raise_metering_floor(workload_id, &lease, settled)?;
        let sample = self
            .sampler
            .sample(workload_id, now_unix)
            .await
            .map_err(ReleaseError::Sample)?;
        let charge = unsettled_charge(&terms.price, &sample.totals, &settled);
        if charge == 0 || charge < self.policy.min_charge {
            return Ok(PartialOutcome::BelowMinimum { charge });
        }

        let genesis = verifier.signing_genesis_hash().await?;
        let statement = Statement {
            genesis_hash: &genesis,
            workload_id,
            lease_id: &lease,
            sequence: sample.sequence,
            period_start: sample.period_start,
            period_end: sample.period_end,
            schema_version: METERING_SCHEMA_VERSION,
            totals: sample.totals,
            final_statement: false,
        };
        let signature: [u8; 64] = self
            .identity
            .sign(&statement.signed_bytes())
            .await
            .ok()
            .and_then(|signature| signature.try_into().ok())
            .ok_or_else(|| ChainError::Rpc("the identity could not sign the statement".into()))?;
        let call = statement.stream_settle_call(lease_id, &signature);
        sign_and_submit(verifier, &*self.identity, &self.account, &call).await?;
        Ok(PartialOutcome::Sent { charge })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;
    use agent_core::local_state::WorkloadRecord;
    use std::sync::atomic::Ordering;

    const NOW: u64 = 1_700_000_000;

    struct Measures(UsageTotals);

    #[async_trait::async_trait]
    impl Sampler for Measures {
        async fn sample(&self, _workload_id: &str, now_unix: u64) -> Result<Sample, String> {
            Ok(Sample {
                sequence: 4,
                period_start: now_unix - 60,
                period_end: now_unix,
                totals: self.0,
            })
        }
    }

    struct Setup {
        chain: Arc<TestChain>,
        settler: PartialSettler,
        account: [u8; 32],
        _dir: tempfile::TempDir,
    }

    /// An `Escrows` value of lease 7: two units a CPU second.
    fn escrow(chain: &TestChain, provider: &[u8; 32], state: u8) {
        let mut value = vec![0x22; 32];
        value.extend_from_slice(provider);
        value.extend_from_slice(&7u64.to_le_bytes());
        value.extend_from_slice(&1_000u64.to_le_bytes());
        for price in [2u64, 0, 0, 0] {
            value.extend_from_slice(&price.to_le_bytes());
        }
        value.extend_from_slice(&1u16.to_le_bytes());
        value.extend_from_slice(&[0; 8]);
        value.push(state);
        value.extend_from_slice(&[0; 4 + 1 + 1 + 8 + 8 + 1 + 1]);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(escrow_storage_key(7), value);
    }

    /// Records which workloads are sampled.
    #[derive(Default)]
    struct Recording(std::sync::Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl Sampler for Recording {
        async fn sample(&self, workload_id: &str, now_unix: u64) -> Result<Sample, String> {
            self.0.lock().unwrap().push(workload_id.to_string());
            Ok(Sample {
                sequence: 4,
                period_start: now_unix - 60,
                period_end: now_unix,
                totals: UsageTotals {
                    cpu_core_seconds: 60,
                    ..UsageTotals::default()
                },
            })
        }
    }

    /// ADR-058: a lease with a managed database is metered through the tenant's record. The database's own
    /// is Starting after its first start and Running after a pause: neither settles, even when it is read first.
    #[tokio::test]
    async fn a_lease_with_a_managed_database_is_metered_through_the_tenants_record() {
        for own_phase in [WorkloadPhase::Starting, WorkloadPhase::Running] {
            let sampled = sampled_with_a_database(own_phase).await;
            assert!(
                !sampled.is_empty(),
                "{own_phase:?}: the lease must be settled"
            );
            assert!(
                sampled.iter().all(|id| id == "tenant-7"),
                "{own_phase:?}: only the tenant's record is metered: {sampled:?}"
            );
        }
    }

    async fn sampled_with_a_database(own_phase: WorkloadPhase) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("identity.key");
        std::fs::write(&key_path, [9u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let identity = Arc::new(Ed25519IdentityManager::new(key_path).unwrap());
        let account = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let state = Arc::new(LocalState::open(dir.path().join("state")).unwrap());
        let record = |id: &str| WorkloadRecord {
            workload_id: id.into(),
            lease_id: "7".into(),
            image: "example:tag".into(),
            spec_hash: [1; 32],
            container_id: Some(format!("c-{id}")),
            vm_handle: None,
            runtime: Default::default(),
            phase: WorkloadPhase::Running,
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
        };
        let db = "pgdb-6f1d2c3e-0000-4000-8000-000000000004";
        // Sorted after the database's id, so a database record that was not skipped would settle first.
        state.reserve_workload(&record("tenant-7"), 4).unwrap();
        let mut own = record(db);
        own.phase = own_phase;
        state.reserve_workload(&own, 4).unwrap();
        let chain = Arc::new(TestChain::new());
        escrow(&chain, &account, 0);
        chain.with_lease(7, &chain.lease(account, LeaseState::Active));
        let sampler = Arc::new(Recording::default());
        let mut settler = PartialSettler::new(
            chain.clone(),
            identity,
            state,
            sampler.clone(),
            account,
            PartialPolicy {
                period_secs: 3600,
                min_charge: 10,
            },
        );
        // The first look only notes the period; a later period settles.
        settler.poll(NOW).await.unwrap();
        settler.poll(NOW + 10 * 3600).await.unwrap();
        let sampled = sampler.0.lock().unwrap().clone();
        sampled
    }

    fn setup(cpu_core_seconds: u64) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("identity.key");
        std::fs::write(&key_path, [9u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let identity = Arc::new(Ed25519IdentityManager::new(key_path).unwrap());
        let account = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let state = Arc::new(LocalState::open(dir.path().join("state")).unwrap());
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
                    phase: WorkloadPhase::Running,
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
        let chain = Arc::new(TestChain::new());
        escrow(&chain, &account, 0);
        chain.with_lease(7, &chain.lease(account, LeaseState::Active));
        let settler = PartialSettler::new(
            chain.clone(),
            identity,
            state,
            Arc::new(Measures(UsageTotals {
                cpu_core_seconds,
                ..UsageTotals::default()
            })),
            account,
            PartialPolicy {
                period_secs: 3600,
                min_charge: 10,
            },
        );
        Setup {
            chain,
            settler,
            account,
            _dir: dir,
        }
    }

    async fn settle(setup: &Setup) -> PartialOutcome {
        setup.settler.settle("workload-7", 7, NOW).await.unwrap()
    }

    #[tokio::test]
    async fn a_running_lease_is_settled_once_a_period_at_its_own_offset() {
        let mut setup = setup(90);
        let genesis = setup.chain.signing_genesis_hash().await.unwrap();
        let offset = offset(&genesis, 7, 3600);
        // The start of a period of this lease.
        let turn = (NOW / 3600) * 3600 + offset;

        setup.settler.poll(turn - 10).await.unwrap();
        assert_eq!(setup.chain.submission_count(), 0);
        setup.settler.poll(turn).await.unwrap();
        assert_eq!(setup.chain.submission_count(), 1);
        setup.settler.poll(turn + 3599).await.unwrap();
        assert_eq!(setup.chain.submission_count(), 1);
        setup.settler.poll(turn + 3600).await.unwrap();
        assert_eq!(setup.chain.submission_count(), 2);

        // A stream_settle call of the measured totals, signed, not final.
        let extrinsic = setup.chain.submitted_extrinsics().remove(0);
        let signature: [u8; 64] = extrinsic[extrinsic.len() - 64..].try_into().unwrap();
        let statement = Statement {
            genesis_hash: &[0xaa; 32],
            workload_id: "workload-7",
            lease_id: "7",
            sequence: 4,
            period_start: turn - 60,
            period_end: turn,
            schema_version: METERING_SCHEMA_VERSION,
            totals: UsageTotals {
                cpu_core_seconds: 90,
                ..UsageTotals::default()
            },
            final_statement: false,
        };
        assert!(extrinsic.ends_with(&statement.stream_settle_call(7, &signature)));
        ed25519_dalek::VerifyingKey::from_bytes(&setup.account)
            .unwrap()
            .verify_strict(
                &statement.signed_bytes(),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn nothing_is_sent_for_less_than_it_is_worth() {
        // Two units a second: four seconds collect 8, under the minimum of 10.
        let setup = setup(4);
        assert_eq!(
            settle(&setup).await,
            PartialOutcome::BelowMinimum { charge: 8 }
        );
        assert_eq!(setup.chain.submission_count(), 0);
    }

    /// ADR-044 Amendment 11: the units that close and collect the open orders
    /// are not spent on a partial statement.
    #[tokio::test]
    async fn a_statement_leaves_the_fees_of_the_closing() {
        use agent_core::fees::{OPEN_ORDER_FEES, STATEMENT_FEE};
        let setup = setup(90);
        let owed = std::collections::BTreeMap::from([(7, OPEN_ORDER_FEES)]);
        let state = &setup.settler.local_state;
        state
            .record_fees(OPEN_ORDER_FEES + STATEMENT_FEE - 1, owed.clone())
            .unwrap();
        assert_eq!(settle(&setup).await, PartialOutcome::KeptForClosing);
        assert_eq!(setup.chain.submission_count(), 0);
        state
            .record_fees(OPEN_ORDER_FEES + STATEMENT_FEE, owed)
            .unwrap();
        assert_eq!(settle(&setup).await, PartialOutcome::Sent { charge: 180 });
    }

    #[tokio::test]
    async fn only_an_open_escrow_of_a_running_term_is_settled() {
        let setup = setup(90);
        assert_eq!(settle(&setup).await, PartialOutcome::Sent { charge: 180 });

        for state in [
            LeaseState::Created,
            LeaseState::Completed,
            LeaseState::Expired,
        ] {
            setup
                .chain
                .with_lease(7, &setup.chain.lease(setup.account, state));
            assert_eq!(settle(&setup).await, PartialOutcome::NotOpen);
        }
        setup
            .chain
            .with_lease(7, &setup.chain.lease(setup.account, LeaseState::Active));
        setup.chain.finalized_number.store(5_000, Ordering::SeqCst);
        assert_eq!(settle(&setup).await, PartialOutcome::NotOpen);
        setup.chain.finalized_number.store(100, Ordering::SeqCst);

        escrow(&setup.chain, &[8; 32], 0);
        assert_eq!(settle(&setup).await, PartialOutcome::NotOpen);
        escrow(&setup.chain, &setup.account, 1);
        assert_eq!(settle(&setup).await, PartialOutcome::NotOpen);

        escrow(&setup.chain, &setup.account, 0);
        setup
            .chain
            .storage
            .lock()
            .unwrap()
            .insert(escrow_paused_storage_key(), vec![1]);
        assert_eq!(settle(&setup).await, PartialOutcome::Paused);
        assert_eq!(setup.chain.submission_count(), 1);
    }

    /// A funded escrow of lease 7 that prices RAM at one unit a MB second and locks `max_charge`.
    fn ram_escrow(chain: &TestChain, provider: &[u8; 32], max_charge: u64) {
        let mut value = vec![0x22; 32];
        value.extend_from_slice(provider);
        value.extend_from_slice(&7u64.to_le_bytes());
        value.extend_from_slice(&max_charge.to_le_bytes());
        for price in [0u64, 1, 0, 0] {
            value.extend_from_slice(&price.to_le_bytes());
        }
        value.extend_from_slice(&1u16.to_le_bytes());
        value.extend_from_slice(&[0; 8]);
        value.push(0);
        value.extend_from_slice(&[0; 4 + 1 + 1 + 8 + 8 + 1 + 1]);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(escrow_storage_key(7), value);
    }

    /// A 512 MB VM over one 60 second window is 30,720 MB seconds: at one unit each, that is the charge.
    async fn vm_settles(max_charge: u64) -> PartialOutcome {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("identity.key");
        std::fs::write(&key_path, [9u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let identity = Arc::new(Ed25519IdentityManager::new(key_path).unwrap());
        let account = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let state = Arc::new(LocalState::open(dir.path().join("state")).unwrap());
        state
            .reserve_workload(
                &WorkloadRecord {
                    workload_id: "workload-7".into(),
                    lease_id: "7".into(),
                    image: String::new(),
                    spec_hash: [1; 32],
                    container_id: None,
                    vm_handle: Some("vm-7".into()),
                    runtime: Default::default(),
                    phase: WorkloadPhase::Running,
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
        let chain = Arc::new(TestChain::new());
        ram_escrow(&chain, &account, max_charge);
        chain.with_lease(7, &chain.lease(account, LeaseState::Active));
        let settler = PartialSettler::new(
            chain.clone(),
            identity,
            state,
            Arc::new(Measures(UsageTotals {
                ram_mb_seconds: 512 * 60,
                ..UsageTotals::default()
            })),
            account,
            PartialPolicy {
                period_secs: 60,
                min_charge: 1,
            },
        );
        settler.settle("workload-7", 7, NOW).await.unwrap()
    }

    #[tokio::test]
    async fn a_vm_statement_is_sent_in_full_when_the_escrow_is_large_enough() {
        match vm_settles(200_000).await {
            PartialOutcome::Sent { charge } => assert_eq!(charge, 512 * 60),
            other => panic!("expected a statement of 30720, got {other:?}"),
        }
    }

    /// The settler does not check the escrow's remaining balance: the chain caps the payout and moves
    /// the escrow to Degraded. A local refusal here would stop the lease's charge without that check.
    #[tokio::test]
    async fn a_vm_statement_is_still_sent_when_the_escrow_is_only_600() {
        match vm_settles(600).await {
            PartialOutcome::Sent { charge } => assert_eq!(charge, 512 * 60),
            other => panic!("the settler refused locally, which it must not do: {other:?}"),
        }
    }
}
