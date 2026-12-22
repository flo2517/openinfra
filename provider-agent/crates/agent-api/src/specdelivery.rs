//! The pull path's deploy hook (ADR-045 §3-§4, issue #229 slice 2): the
//! implementation of agent-chain's [`VerifiedSpecHandler`]
//! (crate::delivery's seam) -- what happens AFTER the watcher's delivery
//! component has polled a mailbox, opened the HPKE envelope, and verified
//! the spec against the finalized commitment.
//!
//! This lives in agent-api (not agent-chain) because deploying needs the
//! pieces the chain-access layer must not know: the proto [`DeployRequest`],
//! the [`Executor`], the confirmation queue, and the local state -- the
//! same pieces the gRPC push path's deploy handler uses. The verification
//! split is deliberate:
//!
//! - agent-chain's delivery component verifies what the CHANNEL can vouch
//!   for: the envelope opens under the bound `info`, and
//!   `spec_commitment(spec_bytes)` equals the finalized lease's
//!   `resource_hash` (ADR-045's "the Agent refuses any spec whose hash does
//!   not match the finalized commitment").
//! - This hook verifies what only the deploy side can: the spec's limits
//!   against the committed capacity (check 3's on-chain bound, J7's
//!   millicores rounding), the lease-binding checks (check 4), and the
//!   chain-sourced fields the deploy MUST NOT take from the spec body.
//!
//! **The chain fills the lease-sourced fields, never the spec.** The tenant
//! could not know the chain-allocated `lease_id` when it committed the spec
//! (the chain allocates it inside `schedule_workload`), and the lease's term
//! is an on-chain fact. So the hook OVERWRITES, from the verified delivery:
//!
//! - `lease_id` -- the decimal lease id (the chain's, not the spec's);
//! - `lease_end` -- the wall-clock estimate of the lease's end block:
//!   `Timestamp::Now` at the finalized head (a chain fact, read by the
//!   delivery component -- never the Agent's host clock) plus the remaining
//!   blocks times [`BLOCK_TIME_MILLIS`];
//! - `scheduling_block_hash` -- the finalized head hash the verification
//!   read (the audit-correlation field's own purpose, design J6).
//!
//! The block-time estimate is named honestly: [`BLOCK_TIME_MILLIS`] mirrors
//! the runtime's Aura slot duration (MinimumPeriodTimesTwo = 2 × 1500 ms;
//! the Control Plane's worker carries the same 3 s mirror as `blockTime`).
//! A chain whose real block time differs makes the estimate drift with it;
//! the direction is stated -- a slower chain than mirrored ESTIMATES the end
//! too early (the workload is stopped locally at the estimate; the on-chain
//! lifecycle -- expiry, terminal hooks, `request_completion` -- remains the
//! authority, and ADR-044 §6's terminal-stop path converges the container
//! regardless). The custodial path's own `lease_end` is the same kind of
//! estimate (worker.go computes it from wall-clock `now + duration`).
//!
//! **Fail closed everywhere.** Every refusal is named (the watcher logs it
//! once per lease per class); a verification that cannot complete is a
//! refusal, never a pass (design §3.4's rule, unchanged); the executor's own
//! validations (limits required, lease_end required, …) run exactly as they
//! do for the push path.

use std::sync::Arc;

use agent_chain::delivery::{VerifiedSpec, VerifiedSpecHandler};
use agent_chain::submit::ConfirmationSubmitter;
use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::LocalState;
use agent_core::tenant::TenantAccount;
use async_trait::async_trait;
use prost::Message as _;
use tracing::info;

use crate::proto::{DatabaseBlock, DeployRequest, ResourceLimits};
use crate::Executor;

/// The database path's admission of a verified spec's database block (ADR-058 §1, ADR-079 §6).
/// No Agent wires one by default: while none is set, a spec that carries field 19 is refused and
/// nothing is created.
/// The lease a database block is admitted under, taken from the verified lease (DP11): its id, its
/// tenant (the account that signed the spec) and its end. The tenant's workload id is not part of
/// it, so an admission can never be keyed by a name the tenant chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDatabaseLease {
    pub lease_id: String,
    pub tenant: TenantAccount,
    pub lease_end_unix: i64,
}

#[async_trait]
pub trait DatabaseAdmission: Send + Sync {
    /// Admits (or refuses) the block for the verified lease.
    async fn admit(
        &self,
        block: &DatabaseBlock,
        lease: &VerifiedDatabaseLease,
    ) -> Result<(), String>;

    /// Undoes an admission whose workload deploy failed (DP14): the database placed for this lease
    /// is stopped and its volume is removed, or it is refused if it cannot be undone.
    async fn withdraw(&self, lease: &VerifiedDatabaseLease) -> Result<(), String>;
}

/// The decision for a spec's database block. `None` in the spec means nothing to decide. A block
/// is refused when no admission is wired, and otherwise goes to the admission with the verified
/// lease.
pub async fn decide_database_block(
    admission: Option<&dyn DatabaseAdmission>,
    block: Option<&DatabaseBlock>,
    lease: &VerifiedDatabaseLease,
) -> Result<(), String> {
    match (admission, block) {
        (_, None) => Ok(()),
        // ADR-075 Amendment 1: reuse of a retained volume is refused until its path is accepted.
        (_, Some(block)) if !block.reuse_lease_id.is_empty() => Err(
            "this spec asks to reuse a retained database volume (ADR-075 Amendment 1); reuse is \
             refused until its path is accepted, so nothing was created"
                .into(),
        ),
        (None, Some(_)) => Err(
            "this spec carries a managed database block (ADR-058): the database path is not \
             enabled on this Agent, so nothing was created"
                .into(),
        ),
        (Some(admission), Some(block)) => admission.admit(block, lease).await,
    }
}

/// The block-time mirror for the lease_end estimate (module doc): the
/// runtime's Aura slot duration in milliseconds (MinimumPeriodTimesTwo =
/// 2 × MinimumPeriod 1500 ms, blockchain/runtime/src/lib.rs), the same
/// value the Control Plane's worker mirrors as `blockTime: 3 * time.Second`
/// (orchestrator/worker.go). A runtime that changes its slot duration
/// changes this mirror -- named here so the sync is deliberate, like
/// agent-chain's DEPLOYMENT_TIMEOUT_BLOCKS mirror.
pub const BLOCK_TIME_MILLIS: u64 = 3_000;

/// The salt prefix length: ADR-045 §2's WorkloadSpec carries a 32-byte
/// random salt (the commitment's hiding field); this repository's pinned
/// spec serialization is `salt(32) ‖ proto3-encoded DeployRequest` (the PR
/// body names the decision). The salt is part of the committed bytes (the
/// hash covers all of `spec_bytes`) but carries no deploy meaning -- the
/// hook strips it and decodes the payload.
pub const SPEC_SALT_LEN: usize = agent_chain::codec::SPEC_SALT_BYTES;

/// The pull path's deploy hook. Constructed once per process (agent-cli,
/// pull mode) from the executor, the confirmation queue, the chain verifier
/// and the local state; handed to agent-chain's delivery component as the
/// [`VerifiedSpecHandler`].
pub struct SpecDeliveryHandler {
    executor: Arc<dyn Executor>,
    confirmations: Option<Arc<ConfirmationSubmitter>>,
    verifier: Arc<dyn ChainVerifier>,
    local_state: Arc<LocalState>,
    database: Option<Arc<dyn DatabaseAdmission>>,
}

impl SpecDeliveryHandler {
    pub fn new(
        executor: Arc<dyn Executor>,
        confirmations: Option<Arc<ConfirmationSubmitter>>,
        verifier: Arc<dyn ChainVerifier>,
        local_state: Arc<LocalState>,
    ) -> Self {
        Self {
            executor,
            confirmations,
            verifier,
            local_state,
            database: None,
        }
    }

    /// Wires the database path. Without this call, field 19 is refused (the default).
    pub fn with_database_admission(mut self, admission: Arc<dyn DatabaseAdmission>) -> Self {
        self.database = Some(admission);
        self
    }
}

#[async_trait]
impl VerifiedSpecHandler for SpecDeliveryHandler {
    async fn on_verified_spec(&self, verified: VerifiedSpec) -> Result<(), String> {
        let tenant = verified.tenant();
        let VerifiedSpec {
            lease_id,
            spec_bytes,
            lease,
            scheduled,
            chain_now_ms,
            head_number,
            head_hash,
        } = verified;

        // -- The pinned serialization: salt(32) ‖ payload. A shorter input
        // cannot carry the salt -- a refusal, never a guess.
        if spec_bytes.len() < SPEC_SALT_LEN {
            return Err(format!(
                "spec_bytes are {} bytes, below the {}-byte salt prefix: the serialization \
                 is not the pinned salt ‖ payload form",
                spec_bytes.len(),
                SPEC_SALT_LEN
            ));
        }
        let mut request = DeployRequest::decode(&spec_bytes[SPEC_SALT_LEN..]).map_err(|error| {
            format!(
                "the spec payload does not decode as a DeployRequest: {error} (the envelope \
                 opened and the commitment matched, so the bytes are the tenant's -- the \
                 serialization is not this Agent's pinned form)"
            )
        })?;

        // -- ADR-051 §3: the sealed spec's secret section is checked against
        // the accepted limits here, before any chain read; the executor then
        // writes the values to the workload's memory-backed secret directory
        // and mounts it read-only (agent-executor's SecretStore). A refusal
        // names the secret, never its value.
        if !request.secrets.is_empty() {
            crate::secrets::validate_secrets(&request.secrets)
                .map_err(|reason| format!("the spec's secrets are refused: {reason}"))?;
        }

        // -- ADR-051 §4: persist the lease's rotation binding (the TSI public
        // key the sealed spec commits, and the secret names) before the deploy,
        // so a restarted Agent can still verify and apply SecretUpdates. It is
        // written from the consumer-signed spec only, and write-once: a binding
        // that differs from a stored one is refused, never replaced.
        if !request.tsi_public_key.is_empty() || !request.secrets.is_empty() {
            let binding = agent_core::local_state::RotationBinding {
                tsi_public_key: request.tsi_public_key.clone(),
                secret_names: request.secrets.iter().map(|s| s.name.clone()).collect(),
            };
            self.local_state
                .store_rotation_binding(&lease_id.to_string(), &binding)
                .map_err(|error| format!("the rotation binding is not stored: {error}"))?;
        }

        // -- The chain fills the lease-sourced fields (module doc): the
        // spec body's own lease_id/lease_end are overwritten, never trusted.
        if request.workload_id.is_empty() {
            return Err(
                "the spec carries no workload_id: one lease binds one named workload, and \
                 an empty id would collide across leases in the local state"
                    .into(),
            );
        }
        request.lease_id = lease_id.to_string();
        request.lease_end = Some(estimates_lease_end(chain_now_ms, head_number, lease.end));
        request.scheduling_block_hash = head_hash.to_vec();

        // -- Check 3 (the on-chain bound, mirroring the push path's (b)
        // branch): the limits the Agent will enforce must not exceed what
        // schedule_workload committed for this provider. J7's rounding rule
        // (round(cpu_cores × 1000), half away from zero) is the push path's.
        if let Some(limits) = request.limits.as_ref() {
            check_limits_within_commitment(limits, &scheduled, lease_id)?;
        }
        // DP8: the workload and the database block together must fit the commitment.
        if let Some(block) = request.database.as_ref() {
            check_database_within_commitment(block, request.limits.as_ref(), &scheduled, lease_id)?;
        }

        // -- Check 4 (the push path's, unchanged): a confirmed lease needs
        // its local record still visible (lost state / foreign confirmation
        // = fail closed), and one lease binds at most one workload_id (the
        // executor's reserve_workload idempotence makes a SAME-id retry a
        // no-or-reconcile, never a second container).
        let confirmation = self
            .verifier
            .read_confirmation(lease_id)
            .await
            .map_err(|error| format!("chain read failed: {error}"))?;
        // DP14: a database recorded under this lease is not one of the lease's workloads, so it
        // neither blocks the workload nor stands in for it.
        let records: Vec<_> = self
            .local_state
            .workloads_for_lease(&request.lease_id)
            .map_err(|error| format!("local state read failed: {error}"))?
            .into_iter()
            .filter(|record| !agent_core::local_state::is_database_record_id(&record.workload_id))
            .collect();
        if confirmation != 0
            && !records
                .iter()
                .any(|record| record.phase.consumes_capacity())
        {
            return Err(format!(
                "lease {lease_id} is confirmed on chain but no local record of it is visible \
                 (lost state or a foreign confirmation): refusing a second deploy"
            ));
        }
        for record in &records {
            if record.workload_id != request.workload_id {
                return Err(format!(
                    "lease {lease_id} is already bound to workload {} on this Agent: one \
                     lease <-> one workload",
                    record.workload_id
                ));
            }
        }

        // -- ADR-058 (tenant side, amendment 3), after every lease check (DP6): a database
        // block is decided only for a spec that passed them, so nothing is created for a
        // refused spec.
        let database_lease = VerifiedDatabaseLease {
            lease_id: lease_id.to_string(),
            tenant,
            lease_end_unix: request.lease_end.as_ref().map(|t| t.seconds).unwrap_or(0),
        };
        decide_database_block(
            self.database.as_deref(),
            request.database.as_ref(),
            &database_lease,
        )
        .await
        .map_err(|reason| format!("the spec's database block is refused: {reason}"))?;

        // -- Deploy through the SAME executor the push path uses (its own
        // validations -- limits required, lease_end required, capacity --
        // run unchanged), then queue the confirmation exactly as the push
        // path does: the executor persisted the lease_id -> container
        // record BEFORE returning, so the submission can never precede the
        // durable mapping.
        let container_id = match self
            .executor
            .deploy_for_tenant(request.clone(), tenant)
            .await
        {
            Ok(container_id) => container_id,
            Err(error) => {
                // DP14: a database placed for this spec is undone when the workload's deploy fails,
                // so a retry starts from nothing.
                if let (Some(admission), Some(_)) =
                    (self.database.as_deref(), request.database.as_ref())
                {
                    if let Err(undo) = admission.withdraw(&database_lease).await {
                        return Err(format!("executor refused the deploy: {error}; the database could not be withdrawn: {undo}"));
                    }
                }
                return Err(format!("executor refused the deploy: {error}"));
            }
        };
        info!(
            lease_id,
            workload_id = %request.workload_id,
            %container_id,
            "pull-path deploy succeeded from a verified tenant-signed spec (ADR-045 §3/§4)"
        );
        if let Some(submitter) = self.confirmations.as_ref() {
            let queued = submitter.enqueue(lease_id);
            info!(
                lease_id,
                queued, "deploy confirmation enqueued (single-flight queue)"
            );
        }
        Ok(())
    }
}

/// Check 3's on-chain bound for the pull path: the spec's limits against the
/// `ScheduledLeases` record's committed capacity. The storage commitment has
/// no push-side counterpart either (ResourceLimits carries cpu/memory/
/// egress only -- storage is committed and enforced at scheduling time), and
/// egress has no on-chain bound here: the spec's own declared egress is
/// covered by the v2 commitment (tampering is impossible; under-declaration
/// is the tenant's loss, ADR-045 §2).
fn check_limits_within_commitment(
    limits: &ResourceLimits,
    scheduled: &agent_chain::codec::SchedulingRecord,
    lease_id: u64,
) -> Result<(), String> {
    let millicores = (f64::from(limits.cpu_cores) * 1000.0).round() as u64;
    if millicores > u64::from(scheduled.cpu) {
        return Err(format!(
            "limits.cpu_cores {} (~{millicores} millicores) exceeds the on-chain commitment \
             of {} millicores for lease {lease_id}",
            limits.cpu_cores, scheduled.cpu
        ));
    }
    if limits.memory_mb > 0 && (limits.memory_mb as u128) > scheduled.ram as u128 {
        return Err(format!(
            "limits.memory_mb {} exceeds the on-chain commitment of {} MB for lease {lease_id}",
            limits.memory_mb, scheduled.ram
        ));
    }
    Ok(())
}

/// DP8: the database's CPU and memory, added to the workload's own, must fit the on-chain
/// commitment. Figures round up, so a partial unit counts as a whole one. The storage figure is
/// checked against the commitment's storage too.
fn check_database_within_commitment(
    block: &crate::proto::DatabaseBlock,
    workload: Option<&ResourceLimits>,
    scheduled: &agent_chain::codec::SchedulingRecord,
    lease_id: u64,
) -> Result<(), String> {
    const MIB: u128 = 1024 * 1024;
    const GIB: u128 = 1024 * 1024 * 1024;
    let workload_millicores = workload
        .map(|l| (f64::from(l.cpu_cores) * 1000.0).round().max(0.0) as u128)
        .unwrap_or(0);
    let database_millicores = u128::try_from(block.nano_cpus.max(0))
        .unwrap_or(0)
        .div_ceil(1_000_000);
    if workload_millicores + database_millicores > u128::from(scheduled.cpu) {
        return Err(format!(
            "the workload and the database need {} millicores together, above the on-chain \
             commitment of {} millicores for lease {lease_id}",
            workload_millicores + database_millicores,
            scheduled.cpu
        ));
    }
    let workload_mb = workload.map(|l| l.memory_mb.max(0) as u128).unwrap_or(0);
    let database_mb = u128::try_from(block.memory_bytes.max(0))
        .unwrap_or(0)
        .div_ceil(MIB);
    if workload_mb + database_mb > u128::from(scheduled.ram) {
        return Err(format!(
            "the workload and the database need {} MB together, above the on-chain commitment \
             of {} MB for lease {lease_id}",
            workload_mb + database_mb,
            scheduled.ram
        ));
    }
    let database_gb = u128::from(block.storage_bytes).div_ceil(GIB);
    if database_gb > u128::from(scheduled.storage) {
        return Err(format!(
            "the database storage of {database_gb} GB is above the on-chain commitment of {} GB \
             for lease {lease_id}",
            scheduled.storage
        ));
    }
    Ok(())
}

/// The lease_end wall-clock estimate (module doc's named mirror): the
/// chain's own clock at the finalized head plus the remaining blocks times
/// the block-time mirror. Saturating in every direction: a lease whose term
/// already ran (the watcher's state guard should have caught it) estimates
/// "now", never a past or wrapped time.
fn estimates_lease_end(
    chain_now_ms: u64,
    head_number: u64,
    end_block: u32,
) -> prost_types::Timestamp {
    let remaining_blocks = u64::from(end_block).saturating_sub(head_number);
    let end_ms = chain_now_ms.saturating_add(remaining_blocks.saturating_mul(BLOCK_TIME_MILLIS));
    prost_types::Timestamp {
        seconds: (end_ms / 1000) as i64,
        nanos: ((end_ms % 1000) * 1_000_000) as i32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::SecretFile;
    use agent_chain::codec::{Lease, LeaseState, SchedulingRecord};

    /// A recording executor double: captures every DeployRequest, returns a
    /// fixed container id. The REAL executor's validations are the push
    /// path's own (tested there); this double isolates THIS hook's logic.
    struct RecordingExecutor {
        deploys: std::sync::Mutex<Vec<DeployRequest>>,
    }

    #[async_trait]
    impl Executor for RecordingExecutor {
        async fn deploy(&self, req: DeployRequest) -> anyhow::Result<String> {
            self.deploys.lock().unwrap().push(req);
            Ok("container-pull-1".to_string())
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<crate::WorkloadStatus> {
            anyhow::bail!("not needed by this hook")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<crate::UsageSample> {
            anyhow::bail!("not needed by this hook")
        }
    }

    /// The minimal chain double this hook reads: the confirmation marker.
    struct ConfirmationChain {
        confirmation: u32,
    }

    #[async_trait]
    impl ChainVerifier for ConfirmationChain {
        fn source_name(&self) -> &'static str {
            "mock"
        }
        async fn finalized_head(
            &self,
        ) -> Result<agent_chain::verifier::FinalizedHead, agent_chain::verifier::ChainError>
        {
            unimplemented!()
        }
        async fn runtime_version(
            &self,
        ) -> Result<agent_chain::verifier::RuntimeVersionInfo, agent_chain::verifier::ChainError>
        {
            unimplemented!()
        }
        async fn lag_status(
            &self,
        ) -> Result<agent_chain::verifier::LagStatus, agent_chain::verifier::ChainError> {
            unimplemented!()
        }
        async fn read_storage_finalized(
            &self,
            _key: &[u8],
        ) -> Result<Option<Vec<u8>>, agent_chain::verifier::ChainError> {
            Ok(None)
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, agent_chain::verifier::ChainError> {
            Ok(Vec::new())
        }
        fn genesis_hash(&self) -> Option<[u8; 32]> {
            None
        }
        async fn signing_genesis_hash(
            &self,
        ) -> Result<[u8; 32], agent_chain::verifier::ChainError> {
            unimplemented!()
        }
        async fn account_nonce(
            &self,
            _account: &[u8; 32],
        ) -> Result<u64, agent_chain::verifier::ChainError> {
            unimplemented!()
        }
        async fn submit_extrinsic(
            &self,
            _extrinsic: &[u8],
        ) -> Result<(), agent_chain::verifier::ChainError> {
            unimplemented!()
        }
        fn expected_runtime_version(&self) -> agent_chain::verifier::ExpectedRuntimeVersion {
            agent_chain::verifier::ExpectedRuntimeVersion {
                // main's current pair at the time of writing (#296's
                // delivery runtime): this double's expected side is never
                // consumed by the hook (it reads the confirmation marker
                // only), but it tracks main so the fixture never models a
                // stale chain.
                spec_version: 13,
                transaction_version: 6,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
        async fn read_confirmation(
            &self,
            _lease_id: u64,
        ) -> Result<u32, agent_chain::verifier::ChainError> {
            Ok(self.confirmation)
        }
    }

    fn spec_bytes(workload_id: &str, cpu_cores: f32, memory_mb: i64) -> Vec<u8> {
        let request = DeployRequest {
            workload_id: workload_id.to_string(),
            image: "docker.io/library/nginx:latest".to_string(),
            limits: Some(ResourceLimits {
                cpu_cores,
                memory_mb,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut out = vec![0xa5u8; SPEC_SALT_LEN];
        out.extend_from_slice(&request.encode_to_vec());
        out
    }

    fn verified(spec: Vec<u8>) -> VerifiedSpec {
        VerifiedSpec {
            lease_id: 4294967303,
            spec_bytes: spec,
            lease: Lease {
                provider: [0x11; 32],
                consumer: [0x22; 32],
                resource_hash: [0x33; 32],
                start: 100,
                end: 5000,
                state: LeaseState::Created,
            },
            scheduled: SchedulingRecord {
                workload_id_hash: [0x44; 32],
                provider: [0x11; 32],
                cpu: 2000,
                ram: 512,
                storage: 10,
                scheduled_at: 90,
            },
            chain_now_ms: 1_700_000_000_000,
            head_number: 100,
            head_hash: [0x77; 32],
        }
    }

    /// A fresh LocalState per test (unique directory; the TempDir guard is
    /// returned so the caller keeps it alive for the test's duration).
    fn local_state() -> (Arc<LocalState>, tempfile::TempDir) {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join(format!("state-{n}"));
        let state = Arc::new(LocalState::open(&path).expect("open state"));
        (state, dir)
    }

    fn handler<E: Executor + 'static>(
        executor: Arc<E>,
        confirmation: u32,
    ) -> (SpecDeliveryHandler, tempfile::TempDir) {
        let (state, dir) = local_state();
        (
            SpecDeliveryHandler::new(
                executor,
                None,
                Arc::new(ConfirmationChain { confirmation }),
                state,
            ),
            dir,
        )
    }

    struct TenantRecorder(std::sync::Mutex<Vec<agent_core::TenantAccount>>);

    #[async_trait]
    impl Executor for TenantRecorder {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            anyhow::bail!("a verified spec has a tenant")
        }
        async fn deploy_for_tenant(
            &self,
            _req: DeployRequest,
            tenant: agent_core::TenantAccount,
        ) -> anyhow::Result<String> {
            self.0.lock().unwrap().push(tenant);
            Ok("container-pull-1".to_string())
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<crate::WorkloadStatus> {
            anyhow::bail!("not needed by this hook")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<crate::UsageSample> {
            anyhow::bail!("not needed by this hook")
        }
    }

    #[tokio::test]
    async fn the_tenant_is_the_lease_consumer_whatever_the_spec_says() {
        let executor = Arc::new(TenantRecorder(std::sync::Mutex::new(Vec::new())));
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;

        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.5, 256)))
            .await
            .expect("deploy must succeed");

        assert_eq!(
            *executor.0.lock().unwrap(),
            vec![agent_core::TenantAccount::from_committed_lease([0x22; 32])]
        );
    }

    #[tokio::test]
    async fn a_requested_gpu_count_reaches_the_executor() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let mut request =
            DeployRequest::decode(&spec_bytes("tenant-wl-gpu", 1.0, 256)[SPEC_SALT_LEN..])
                .expect("decode");
        request.limits.as_mut().expect("limits").gpu_count = 2;
        let mut spec = vec![0xa5u8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());

        handler
            .on_verified_spec(verified(spec))
            .await
            .expect("deploy must succeed");

        let deploys = executor.deploys.lock().unwrap();
        assert_eq!(deploys[0].limits.as_ref().expect("limits").gpu_count, 2);
    }

    #[tokio::test]
    async fn a_verified_spec_deploys_with_the_chain_sourced_fields() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;

        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.5, 256)))
            .await
            .expect("deploy must succeed");

        let deploys = executor.deploys.lock().unwrap();
        assert_eq!(deploys.len(), 1);
        let deployed = &deploys[0];
        assert_eq!(deployed.workload_id, "tenant-wl-1");
        assert_eq!(deployed.image, "docker.io/library/nginx:latest");
        // The chain fills the lease-sourced fields (module doc).
        assert_eq!(deployed.lease_id, "4294967303");
        assert_eq!(deployed.scheduling_block_hash, vec![0x77; 32]);
        // lease_end = chain_now + (5000 - 100) × 3000 ms.
        let expected_ms = 1_700_000_000_000u64 + 4900 * BLOCK_TIME_MILLIS;
        let lease_end = deployed.lease_end.as_ref().expect("lease_end set");
        assert_eq!(
            lease_end.seconds as u64 * 1000 + (lease_end.nanos as u64) / 1_000_000,
            expected_ms
        );
    }

    #[tokio::test]
    async fn a_spec_with_secrets_reaches_the_executor_and_a_bad_set_does_not() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let with_secrets = |secrets: Vec<SecretFile>| {
            let request = DeployRequest {
                workload_id: "tenant-wl-s".to_string(),
                image: "docker.io/library/nginx:latest".to_string(),
                secrets,
                ..Default::default()
            };
            let mut out = vec![0xa5u8; SPEC_SALT_LEN];
            out.extend_from_slice(&request.encode_to_vec());
            out
        };
        let canary = b"CANARY-VALUE-123".to_vec();

        // A bad name is refused for its own reason and never deployed.
        let error = handler
            .on_verified_spec(verified(with_secrets(vec![SecretFile {
                name: "../x".into(),
                value: canary.clone(),
            }])))
            .await
            .expect_err("a bad name must refuse");
        assert!(error.contains("secrets are refused"), "got: {error}");
        assert!(!error.contains("CANARY-VALUE-123"));
        assert!(executor.deploys.lock().unwrap().is_empty());

        // A valid set is handed to the executor with the request.
        handler
            .on_verified_spec(verified(with_secrets(vec![SecretFile {
                name: "db-password".into(),
                value: canary.clone(),
            }])))
            .await
            .expect("a valid set deploys");
        let deploys = executor.deploys.lock().unwrap();
        assert_eq!(deploys.len(), 1);
        assert_eq!(deploys[0].secrets.len(), 1);
        assert_eq!(deploys[0].secrets[0].value, canary);
    }

    #[tokio::test]
    async fn limits_above_the_on_chain_commitment_are_refused() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;

        // 3 cores = 3000 millicores > the committed 2000.
        let error = handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-2", 3.0, 256)))
            .await
            .expect_err("over-commitment must refuse");
        assert!(error.contains("millicores"), "got: {error}");
        // RAM over the committed record.
        let error = handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-2", 1.0, 1024)))
            .await
            .expect_err("over-commitment must refuse");
        assert!(error.contains("memory_mb"), "got: {error}");
        // At the bound: accepted (the boundary must not refuse legitimate
        // deploys -- check 3's own liveness note, mirrored).
        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-3", 2.0, 512)))
            .await
            .expect("at the bound must deploy");
        assert_eq!(executor.deploys.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_confirmed_lease_without_a_local_record_is_refused() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 95);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let error = handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-4", 1.0, 256)))
            .await
            .expect_err("a foreign confirmation must refuse");
        assert!(error.contains("confirmed on chain"), "got: {error}");
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn malformed_serializations_are_refused_by_name() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;

        // Too short for the salt prefix.
        let error = handler
            .on_verified_spec(verified(vec![0xa5; 10]))
            .await
            .expect_err("short spec must refuse");
        assert!(error.contains("salt prefix"), "got: {error}");
        // Salt + garbage payload: not a DeployRequest.
        let mut bad = vec![0xa5u8; SPEC_SALT_LEN];
        bad.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        let error = handler
            .on_verified_spec(verified(bad))
            .await
            .expect_err("garbage payload must refuse");
        assert!(error.contains("DeployRequest"), "got: {error}");
        // A payload with no workload_id.
        let request = DeployRequest {
            image: "x".to_string(),
            ..Default::default()
        };
        let mut no_id = vec![0xa5u8; SPEC_SALT_LEN];
        no_id.extend_from_slice(&request.encode_to_vec());
        let error = handler
            .on_verified_spec(verified(no_id))
            .await
            .expect_err("no workload_id must refuse");
        assert!(error.contains("workload_id"), "got: {error}");
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    #[test]
    fn lease_end_estimate_saturates_and_mirrors_the_block_time() {
        // The remaining-blocks arithmetic, both directions of the bound.
        let ts = estimates_lease_end(1_000_000, 100, 200);
        assert_eq!(
            ts.seconds,
            (1_000_000 / 1000 + 100 * BLOCK_TIME_MILLIS / 1000) as i64
        );
        // head >= end (a term that ran): "now", never a past time.
        let ts = estimates_lease_end(1_000_000, 300, 200);
        assert_eq!(ts.seconds, 1_000_000 / 1000);
    }
}

#[cfg(test)]
mod database_admission_tests {
    use super::*;
    use std::sync::Mutex;

    struct Recording {
        withdrawn: Mutex<Vec<String>>,
        seen: Mutex<Vec<(String, [u8; 32])>>,
        answer: Result<(), String>,
    }

    #[async_trait]
    impl DatabaseAdmission for Recording {
        async fn withdraw(&self, lease: &VerifiedDatabaseLease) -> Result<(), String> {
            self.withdrawn.lock().unwrap().push(lease.lease_id.clone());
            Ok(())
        }

        async fn admit(
            &self,
            _block: &DatabaseBlock,
            lease: &VerifiedDatabaseLease,
        ) -> Result<(), String> {
            self.seen
                .lock()
                .unwrap()
                .push((lease.lease_id.clone(), lease.tenant.account()));
            self.answer.clone()
        }
    }

    fn tenant() -> TenantAccount {
        TenantAccount::from_committed_lease([7u8; 32])
    }

    fn lease(id: &str) -> VerifiedDatabaseLease {
        VerifiedDatabaseLease {
            lease_id: id.to_string(),
            tenant: tenant(),
            lease_end_unix: 1_900_000_000,
        }
    }

    #[tokio::test]
    async fn no_block_decides_nothing_and_no_admission_is_asked() {
        let rec = Recording {
            withdrawn: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
            answer: Ok(()),
        };
        assert!(decide_database_block(Some(&rec), None, &lease("11"))
            .await
            .is_ok());
        assert!(rec.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_block_is_refused_by_default_when_no_admission_is_wired() {
        let block = DatabaseBlock::default();
        let refused = decide_database_block(None, Some(&block), &lease("11")).await;
        assert!(refused.unwrap_err().contains("not enabled on this Agent"));
    }

    #[tokio::test]
    async fn a_wired_admission_gets_the_block_with_the_verified_tenant() {
        let rec = Recording {
            withdrawn: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
            answer: Ok(()),
        };
        let block = DatabaseBlock::default();
        decide_database_block(Some(&rec), Some(&block), &lease("11"))
            .await
            .unwrap();
        assert_eq!(
            rec.seen.lock().unwrap().as_slice(),
            &[("11".to_string(), [7u8; 32])]
        );
    }

    #[tokio::test]
    async fn a_refusal_from_the_admission_is_returned_unchanged() {
        let rec = Recording {
            withdrawn: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
            answer: Err("no network".into()),
        };
        let block = DatabaseBlock::default();
        assert_eq!(
            decide_database_block(Some(&rec), Some(&block), &lease("11")).await,
            Err("no network".to_string())
        );
    }

    #[tokio::test]
    async fn a_withdrawal_is_handed_to_the_admission_by_its_lease() {
        let rec = Recording {
            withdrawn: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
            answer: Ok(()),
        };
        rec.withdraw(&lease("11")).await.unwrap();
        assert_eq!(
            rec.withdrawn.lock().unwrap().as_slice(),
            &["11".to_string()]
        );
    }

    /// ADR-075 Amendment 1: a block that names a lease to reuse is refused before any admission sees it,
    /// even when an admission is wired.
    #[tokio::test]
    async fn a_reuse_request_is_refused_before_the_admission() {
        let rec = Recording {
            withdrawn: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
            answer: Ok(()),
        };
        let block = DatabaseBlock {
            reuse_lease_id: "lease-old".into(),
            ..DatabaseBlock::default()
        };
        assert!(
            decide_database_block(Some(&rec), Some(&block), &lease("11"))
                .await
                .is_err()
        );
        assert!(rec.seen.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod database_commitment_tests {
    use super::*;

    fn committed() -> agent_chain::codec::SchedulingRecord {
        agent_chain::codec::SchedulingRecord {
            workload_id_hash: [0u8; 32],
            provider: [0u8; agent_chain::codec::ACCOUNT_ID_LEN],
            cpu: 2000,
            ram: 2048,
            storage: 10,
            scheduled_at: 1,
        }
    }

    fn block(nano_cpus: i64, memory_bytes: i64, storage_bytes: u64) -> DatabaseBlock {
        DatabaseBlock {
            nano_cpus,
            memory_bytes,
            storage_bytes,
            ..Default::default()
        }
    }

    fn workload(cpu_cores: f32, memory_mb: i64) -> ResourceLimits {
        ResourceLimits {
            cpu_cores,
            memory_mb,
            ..Default::default()
        }
    }

    #[test]
    fn a_database_that_fits_with_the_workload_passes() {
        let r = check_database_within_commitment(
            &block(500_000_000, 512 << 20, 1 << 30),
            Some(&workload(1.0, 1024)),
            &committed(),
            7,
        );
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn cpu_memory_and_storage_are_each_bounded_together_with_the_workload() {
        // 1.5 cores of database plus 1.0 of workload is above 2 cores.
        assert!(check_database_within_commitment(
            &block(1_500_000_000, 1 << 20, 1 << 30),
            Some(&workload(1.0, 0)),
            &committed(),
            7,
        )
        .is_err());
        // Memory: 1 GiB of database plus 1100 MB of workload is above 2048 MB.
        assert!(check_database_within_commitment(
            &block(0, 1 << 30, 1 << 30),
            Some(&workload(0.0, 1100)),
            &committed(),
            7,
        )
        .is_err());
        // Storage: 11 GiB is above the 10 GB commitment.
        assert!(
            check_database_within_commitment(&block(0, 0, 11 << 30), None, &committed(), 7,)
                .is_err()
        );
    }

    #[test]
    fn a_huge_database_figure_is_refused_and_never_wraps() {
        assert!(check_database_within_commitment(
            &block(i64::MAX, i64::MAX, u64::MAX),
            None,
            &committed(),
            7,
        )
        .is_err());
    }
}
