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
//! too early ([`crate::leaseclock`] estimates it again while the chain can be
//! read, ADR-028 Amendment 1; without a chain the workload is stopped locally at the estimate; the on-chain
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

use agent_chain::delivery::{DeployRefusal, VerifiedSpec, VerifiedSpecHandler};
use agent_chain::submit::ConfirmationSubmitter;
use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::{LocalState, VerifiedDeploy};
use agent_core::tenant::TenantAccount;
use async_trait::async_trait;
use prost::Message as _;
use tracing::{info, warn};

use crate::proto::{DatabaseBlock, DeployRequest, ResourceLimits};
use crate::Executor;

/// True when the finalized lease is live at the head: Created or Active, and the head is before its end. A
/// lease is Created until its first deploy is confirmed, so every retry of a first deploy sees Created; an
/// abandoned lease keeps Created and has its end moved back. Read from the verified spec only, never from
/// the Agent's clock.
fn lease_is_active(lease: &agent_chain::codec::Lease, head_number: u64) -> bool {
    use agent_chain::codec::LeaseState;
    matches!(lease.state, LeaseState::Created | LeaseState::Active)
        && head_number < u64::from(lease.end)
}

/// The lease a database block is admitted under, taken from the verified lease (DP11): its id, its
/// tenant (the account that signed the spec) and its end. The tenant's workload id is not part of
/// it, so an admission can never be keyed by a name the tenant chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDatabaseLease {
    pub lease_id: String,
    /// The workload id the customer signed in the spec: the database's name on its network is made from it, as
    /// the name in the customer's certificate is.
    pub workload_id: String,
    pub tenant: TenantAccount,
    pub lease_end_unix: i64,
    /// The lease is live (Created or Active, before its end) on the finalized chain at the head this spec
    /// was verified at (DP20: a withdrawn database is placed again only under a live lease).
    pub lease_active: bool,
    /// The finalized lease's resource hash: the commitment of the whole signed spec, database block
    /// included. The database record keeps it, as a workload's verified deploy does.
    pub resource_hash: [u8; 32],
}

/// What an admitted database is: the managed container, which is the lease's only container when the
/// spec carries a database block (ADR-058). `created_here` is false when an earlier delivery of the same
/// spec placed it (DP19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedDatabase {
    pub created_here: bool,
    pub container_id: String,
}

#[async_trait]
pub trait DatabaseAdmission: Send + Sync {
    /// Admits (or refuses) the block for the verified lease, and returns the managed container.
    async fn admit(
        &self,
        block: &DatabaseBlock,
        lease: &VerifiedDatabaseLease,
        secrets: &[crate::proto::SecretFile],
    ) -> Result<AdmittedDatabase, String>;

    /// Undoes an admission whose workload deploy failed (DP14): the database placed for this lease
    /// is stopped and its volume is removed, or it is refused if it cannot be undone.
    async fn withdraw(&self, lease: &VerifiedDatabaseLease) -> Result<(), String>;

    /// Whether new databases are accepted now (ADR-058: a missing prerequisite closes it). Only new
    /// placements look at this; databases already held keep their admit, withdraw and erase paths.
    fn accepting_new(&self) -> bool {
        true
    }

    /// Whether this lease already holds a served database here: its record is kept, its container is
    /// known and it is not withdrawn. Only such a delivery is answered while new databases are closed
    /// (the switch is off, or a prerequisite is missing); it is then served from the record and nothing
    /// is created. No default: an admission that wraps another one must pass the question on.
    fn serves_held(&self, block: &DatabaseBlock, lease: &VerifiedDatabaseLease) -> bool;

    /// The refusal of a new database while `accepting_new` is false. Says why it is closed.
    fn closed_reason(&self) -> String {
        "new managed databases are refused while a prerequisite is missing (ADR-058): nothing was created"
            .into()
    }
}

/// The decision for a spec's database block. `None` in the spec means nothing to decide. A block
/// is refused when no admission is wired, and otherwise goes to the admission with the verified
/// lease.
pub async fn decide_database_block(
    admission: Option<&dyn DatabaseAdmission>,
    block: Option<&DatabaseBlock>,
    lease: &VerifiedDatabaseLease,
    secrets: &[crate::proto::SecretFile],
) -> Result<Option<AdmittedDatabase>, String> {
    match (admission, block) {
        (_, None) => Ok(None),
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
        // A closed admission refuses a new database, but serves a held one from its record.
        (Some(admission), Some(block))
            if !admission.accepting_new() && !admission.serves_held(block, lease) =>
        {
            Err(admission.closed_reason())
        }
        (Some(admission), Some(block)) => admission.admit(block, lease, secrets).await.map(Some),
    }
}

/// DP8: the database's CPU and memory, added to the workload's own, must fit the on-chain
/// commitment. Figures round up, so a partial unit counts as a whole one. The storage figure is
/// checked against the commitment's storage too.
/// PQ18: the executor's refusal of a deploy. A busy Agent (`BusyRefusal`) is a "come back soon";
/// every other refusal is a failed deploy.
fn executor_refusal(error: &anyhow::Error) -> DeployRefusal {
    let reason = format!("executor refused the deploy: {error}");
    if error.downcast_ref::<crate::BusyRefusal>().is_some() {
        DeployRefusal::Later(reason)
    } else {
        DeployRefusal::Failed(reason)
    }
}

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

/// DeployRequest field 19: the database block (ADR-058).
const DATABASE_BLOCK_FIELD: u32 = 19;
/// The highest sub-field number DatabaseBlock defines (group_id = 13).
const DATABASE_BLOCK_LAST_FIELD: u32 = 13;

/// Wall-clock unix seconds (0 if the clock is before the epoch).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The pull path's deploy hook. Constructed once per process (agent-cli,
/// pull mode) from the executor, the confirmation queue, the chain verifier
/// and the local state; handed to agent-chain's delivery component as the
/// [`VerifiedSpecHandler`].
pub struct SpecDeliveryHandler {
    executor: Arc<dyn Executor>,
    confirmations: Option<Arc<ConfirmationSubmitter>>,
    verifier: Arc<dyn ChainVerifier>,
    local_state: Arc<LocalState>,
    functions: Option<Arc<dyn agent_core::invocation_service::FunctionRegistry>>,
    /// When set, a delivered function waits here for its image (FN7): it is not registered,
    /// made live, or confirmed at delivery. The pass does that once the image is fetched and pulled.
    pending_ties: Option<Arc<crate::functionsweep::PendingTies>>,
    /// Caps on delivered functions, when set (required when there is no static lease).
    delivered_caps: Option<DeliveredCaps>,
    /// Serializes the admission of function deliveries, so two deliveries cannot both
    /// pass the cap check before either is stored.
    function_gate: tokio::sync::Mutex<()>,
    /// The provider's minimum terms and its chain account. When set, a lease
    /// starts only on an escrow that meets them.
    payment: Option<(agent_core::PaymentSettings, [u8; 32])>,
    /// The provider's chain account, when `chain.exhausted_stop_secs` is on: a
    /// lease whose escrow to it can pay nothing more is not started.
    exhausted_for: Option<[u8; 32]>,
    /// Records the RUNNING state of a deployed lease on the Agent's own chain
    /// (ADR-039 Amendment 1), when the attestation switch is on. Unset = nothing
    /// is written.
    attestor: Option<Arc<dyn RunningAttestor>>,
    /// Makes an ordinary deploy's image from the lease's layers (ADR-077, field 17). Unset while the
    /// image layers source is off: such a spec is then refused with that reason.
    image_layers: Option<Arc<dyn ImageLayersPrepare>>,
    /// The managed-database admission (ADR-058 §1). Unset: a database block is refused.
    database: Option<Arc<dyn DatabaseAdmission>>,
}

/// ADR-077 (field 17): makes an ordinary deploy's image available from the lease's layers, and
/// returns the local mirror reference the container is created from. An `Err` is the deployment's
/// refusal for now: the pull watcher keeps the lease tracked and tries again until its deployment
/// timeout, which is the start limit (LY11).
#[async_trait]
pub trait ImageLayersPrepare: Send + Sync {
    /// The mirror reference to deploy, once the layers are here. An `Err` is a refusal or a try
    /// later; the reason says which. The fetch runs aside, so this returns at once (IL6).
    async fn prepare(
        &self,
        tenant: agent_core::TenantAccount,
        lease_id: u64,
        manifest_digest: &str,
    ) -> Result<String, DeployRefusal>;
    /// The deploy of a prepared lease was refused. `Some` is a refusal for good: the layers are
    /// given back. `None` is a try later: the prepared layers are kept, so the next try does not
    /// download again (IL11).
    async fn deploy_refused(
        &self,
        tenant: agent_core::TenantAccount,
        lease_id: u64,
        final_reason: Option<String>,
    );
    /// The lease is abandoned or ended with nothing deployed: its layers are given back (IL7, IL7b).
    async fn abandoned(&self, lease_id: u64);
    /// The leases this prepare holds layers for (IL7b). The default holds none.
    async fn kept_leases(&self) -> Vec<u64> {
        Vec::new()
    }
    /// IL14: binds the lease's layers to the chain and its commitment; layers stored for another
    /// binding are given back. The default holds none.
    async fn bind(
        &self,
        _tenant: agent_core::TenantAccount,
        _lease_id: u64,
        _genesis: [u8; 32],
        _commitment: [u8; 32],
    ) {
    }
}

/// Records a workload's RUNNING state (ADR-039 Amendment 1). The attestation
/// emitter implements it; tests use a recorder.
pub trait RunningAttestor: Send + Sync {
    fn record_running(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>);

    /// A NOTICE entry (ADR-039 Amendment 5). Default: nothing recorded.
    fn record_notice(&self, _workload_id: &str, _lease_id: u64, _payload: Vec<u8>) {}
}

/// The caps on delivered functions (ADR-061 Stage 1, config `functions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveredCaps {
    pub max_count: u32,
    pub max_memory_mb: u64,
}

impl SpecDeliveryHandler {
    /// Turns on the caps on delivered functions. A delivery past either cap is
    /// refused before it is stored or registered.
    pub fn with_delivered_caps(mut self, caps: DeliveredCaps) -> Self {
        self.delivered_caps = Some(caps);
        self
    }

    /// Turns on image layers for ordinary deploys (field 17). Without it such a spec is refused.
    pub fn with_image_layers(mut self, prepare: Arc<dyn ImageLayersPrepare>) -> Self {
        self.image_layers = Some(prepare);
        self
    }

    /// Records each pull deploy's RUNNING state through `attestor`. Without it
    /// nothing is written.
    pub fn with_database_admission(mut self, admission: Arc<dyn DatabaseAdmission>) -> Self {
        self.database = Some(admission);
        self
    }

    pub fn with_attestor(mut self, attestor: Arc<dyn RunningAttestor>) -> Self {
        self.attestor = Some(attestor);
        self
    }

    /// Turns on function specs (ADR-045 Amendment 5). Without it a spec with a
    /// function block is refused, never run as a workload.
    pub fn with_functions(
        mut self,
        registry: Arc<dyn agent_core::invocation_service::FunctionRegistry>,
    ) -> Self {
        self.functions = Some(registry);
        self
    }

    /// Delivered functions wait in `ties` for their image instead of being registered here (FN7).
    pub fn with_pending_ties(mut self, ties: Arc<crate::functionsweep::PendingTies>) -> Self {
        self.pending_ties = Some(ties);
        self
    }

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
            functions: None,
            pending_ties: None,
            delivered_caps: None,
            function_gate: tokio::sync::Mutex::new(()),
            payment: None,
            exhausted_for: None,
            attestor: None,
            image_layers: None,
            database: None,
        }
    }

    /// Turns on the provider's minimum terms (`[chain.payment]`).
    pub fn with_payment_terms(
        mut self,
        settings: agent_core::PaymentSettings,
        account: [u8; 32],
    ) -> Self {
        self.payment = Some((settings, account));
        self
    }

    /// Refuses to start a lease whose money already ran out.
    pub fn with_exhaustion_check(mut self, account: [u8; 32]) -> Self {
        self.exhausted_for = Some(account);
        self
    }

    /// Starts again the kept container of a failed workload of `consumer`,
    /// once the lease's escrow passes the same check as before a first start
    /// (ADR-079 §4). The caller has checked the finalized lease. Returns
    /// whether it started one.
    pub async fn restart_kept(
        &self,
        workload_id: &str,
        consumer: [u8; 32],
    ) -> Result<bool, String> {
        let record = self
            .local_state
            .workload(workload_id)
            .map_err(|error| format!("local state read failed: {error}"))?;
        let Some(deploy) = record.verified_deploy else {
            return Ok(false);
        };
        let lease_id: u64 = record
            .lease_id
            .parse()
            .map_err(|_| "the lease id is not a chain lease id".to_string())?;
        let asked = agent_chain::payout::Limits {
            cpu_millicores: deploy.cpu_millicores,
            ram_mb: deploy.ram_mb,
            storage_gb: deploy.storage_gb,
            network_mb_per_second: deploy.network_mb_per_second,
        };
        self.check_payment(lease_id, Some(workload_id), &asked)
            .await?;
        self.executor
            .restart_kept(workload_id, consumer)
            .await
            .map_err(|error| format!("executor refused the restart: {error}"))
    }

    /// Refused while the lease's escrow does not meet the provider's terms.
    /// The delivery is tried again at the next cycle, so a tenant may fund
    /// after scheduling, up to the deployment timeout.
    async fn check_payment(
        &self,
        lease_id: u64,
        workload_id: Option<&str>,
        asked: &agent_chain::payout::Limits,
    ) -> Result<(), DeployRefusal> {
        // A lease whose money ran out is not started again. What this Agent
        // already measured counts. A chain that cannot be read refuses
        // nothing here.
        if let Some(account) = self.exhausted_for.as_ref() {
            let measured = match workload_id {
                Some(workload_id) => self
                    .local_state
                    .metering_totals(workload_id, &lease_id.to_string())
                    .map_err(|error| format!("local state read failed: {error}"))?,
                None => Default::default(),
            };
            let exhausted =
                agent_chain::terms::exhausted(&*self.verifier, lease_id, account, &measured).await;
            if matches!(exhausted, Ok(true)) {
                return Err(DeployRefusal::from(format!(
                    "lease {lease_id} is not started, its escrow can pay nothing more"
                )));
            }
        }
        let Some((settings, account)) = self.payment.as_ref() else {
            return Ok(());
        };
        // PQ18: an escrow that is not funded yet is a "come back soon": the money may arrive.
        agent_chain::terms::check(&*self.verifier, settings, lease_id, account, asked)
            .await
            .map_err(|refusal| {
                DeployRefusal::Later(format!(
                    "lease {lease_id} is not started, its escrow is refused: {refusal}"
                ))
            })
    }

    /// A verified function spec: validated, checked against the lease and its
    /// commitment, then registered -- never deployed as a workload.
    async fn register_function(
        &self,
        lease_id: u64,
        block: &crate::proto::FunctionSpec,
        lease: &agent_chain::codec::Lease,
        scheduled: &agent_chain::codec::SchedulingRecord,
        chain_now_ms: u64,
        head_number: u64,
    ) -> Result<(), String> {
        let Some(registry) = self.functions.as_ref() else {
            return Err(format!(
                "lease {lease_id} carries a function spec, but this Agent has no functions \
                 enabled: refusing it (never run as a workload)"
            ));
        };
        let declaration = agent_core::invocation_service::FunctionDeclaration {
            image_digest: block.image_digest.clone(),
            memory_mb: block.memory_mb,
            max_duration_ms: block.max_duration_ms,
            // ADR-077 I2: the tenant is the finalized lease's consumer, never the spec's word.
            tenant: Some(agent_core::TenantAccount::from_committed_lease(
                lease.consumer,
            )),
        };
        agent_core::invocation_service::validate_declaration(&declaration)
            .map_err(|reason| format!("the function block is refused: {reason}"))?;
        // FC2: a function may run PER_FUNCTION_CONCURRENCY invocations at once, each with the
        // function's memory, so the lease must cover all of them.
        let slots = agent_core::invocation::PER_FUNCTION_CONCURRENCY as u64;
        if u64::from(block.memory_mb) * slots > scheduled.ram {
            return Err(format!(
                "function memory {} MB x {slots} slots exceeds the on-chain commitment of {} MB for lease {lease_id}",
                block.memory_mb, scheduled.ram
            ));
        }
        agent_chain::chain_records::compare_with_lease(
            &self.local_state,
            // The watcher only delivers leases of this provider.
            &lease.provider,
            lease_id,
            lease,
        )
        .map_err(|error| format!("local state read failed: {error}"))?;
        let records = self
            .local_state
            .workloads_for_lease(&lease_id.to_string())
            .map_err(|error| format!("local state read failed: {error}"))?;
        if !records.is_empty() {
            return Err(format!(
                "lease {lease_id} already has a workload on this Agent: a function cannot share it"
            ));
        }
        // Check 4 for functions, as for workloads: a lease the chain already confirmed
        // must still have its stored function here, or the Agent has lost state (or a
        // foreign confirmation) and refuses rather than registering again.
        let confirmation = self
            .verifier
            .read_confirmation(lease_id)
            .await
            .map_err(|error| format!("chain read failed: {error}"))?;
        let stored = self
            .local_state
            .functions()
            .map_err(|error| format!("local state read failed: {error}"))?
            .iter()
            .any(|record| record.lease_id == lease_id);
        if confirmation != 0 && !stored {
            return Err(format!(
                "lease {lease_id} is confirmed on chain but no stored function for it is visible \
                 (lost state or a foreign confirmation): refusing to register it again"
            ));
        }
        // Admission: the caps count what is stored now, excluding this lease, so the
        // share of a lease that ended is free again once its record is removed.
        if !stored {
            // A function's CPU and storage are the lease's on-chain resources,
            // which the chain already makes the funded limits.
            let asked = agent_chain::payout::Limits {
                cpu_millicores: 0,
                ram_mb: u64::from(block.memory_mb),
                storage_gb: 0,
                network_mb_per_second: 0,
            };
            self.check_payment(lease_id, None, &asked).await?;
        }
        let _admission = self.function_gate.lock().await;
        // FC1: without both caps a delivered function is refused, whatever else the
        // config holds. A missing cap is no limit, so there is no admission without them.
        let Some(caps) = self.delivered_caps else {
            return Err(format!(
                "delivered functions need both functions.max_delivered and \
                 functions.max_delivered_memory_mb above zero: lease {lease_id} refused"
            ));
        };
        let held = self
            .local_state
            .functions()
            .map_err(|error| format!("local state read failed: {error}"))?;
        let others: Vec<_> = held.iter().filter(|r| r.lease_id != lease_id).collect();
        if others.len() as u64 + 1 > u64::from(caps.max_count) {
            return Err(format!(
                "delivered functions are at their cap of {} on this Agent: lease {lease_id} refused",
                caps.max_count
            ));
        }
        // FC2: a function may run up to PER_FUNCTION_CONCURRENCY invocations at once, each
        // with its own memory, so the cap counts that many slots per function.
        let slots = agent_core::invocation::PER_FUNCTION_CONCURRENCY as u64;
        let total: u64 = others
            .iter()
            .map(|r| u64::from(r.memory_mb) * slots)
            .sum::<u64>()
            + u64::from(block.memory_mb) * slots;
        if total > caps.max_memory_mb {
            return Err(format!(
                "delivered functions would total {total} MB on this Agent, over its cap of {} MB: lease {lease_id} refused",
                caps.max_memory_mb
            ));
        }
        let end = estimates_lease_end(chain_now_ms, head_number, lease.end);
        let end_unix = u64::try_from(end.seconds).unwrap_or(0);
        // Durable before registered: a restart re-registers from the store, because
        // the pull watcher does not re-deliver a confirmed lease with no workload record.
        if let Some(reason) = self
            .local_state
            .function_refusal(lease_id)
            .map_err(|error| format!("function refusal read failed: {error}"))?
        {
            return Err(format!(
                "lease {lease_id}: the function was refused for good and stays refused: {reason}"
            ));
        }
        self.local_state
            .store_function(&agent_core::local_state::StoredFunction {
                lease_id,
                image_digest: block.image_digest.clone(),
                memory_mb: block.memory_mb,
                max_duration_ms: declaration.max_duration_ms,
                lease_end_unix: end_unix,
            })
            .map_err(|error| format!("function store write failed: {error}"))?;
        if let Some(ties) = self.pending_ties.as_ref() {
            // FN7: nothing is fetched or pulled here. The pass prepares the image, then registers
            // the function, makes it live and confirms it, so a function is never live before its
            // image is in place. The pass is woken at once.
            ties.enqueue(
                lease_id,
                crate::functionsweep::PendingTie::new(declaration, end_unix),
            );
            info!(
                lease_id,
                memory_mb = block.memory_mb,
                "function delivered: waiting for its image before it is registered (ADR-077)"
            );
            return Ok(());
        }
        registry.register(lease_id, &declaration, end_unix)?;
        // The chain read above showed the lease live, so calls may run now.
        registry.mark_live(lease_id, now_unix());
        // The same confirmation the workload path queues after its deploy: the chain
        // learns the function is live, single-flight through the submitter.
        if let Some(submitter) = self.confirmations.as_ref() {
            submitter.enqueue(lease_id);
        }
        info!(
            lease_id,
            memory_mb = block.memory_mb,
            "function registered from a verified spec (ADR-045 Amendment 5); not deployed as a workload"
        );
        Ok(())
    }
}

#[async_trait]
impl VerifiedSpecHandler for SpecDeliveryHandler {
    async fn on_verified_spec(&self, verified: VerifiedSpec) -> Result<(), DeployRefusal> {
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
            return Err(DeployRefusal::from(format!(
                "spec_bytes are {} bytes, below the {}-byte salt prefix: the serialization \
                 is not the pinned salt ‖ payload form",
                spec_bytes.len(),
                SPEC_SALT_LEN
            )));
        }
        let mut request = DeployRequest::decode(&spec_bytes[SPEC_SALT_LEN..]).map_err(|error| {
            format!(
                "the spec payload does not decode as a DeployRequest: {error} (the envelope \
                 opened and the commitment matched, so the bytes are the tenant's -- the \
                 serialization is not this Agent's pinned form)"
            )
        })?;

        // ADR-052 amendment 2, stage 2: a spec with a signer policy is checked here, before any pull
        // and before the payment. Without a policy this changes nothing.
        enforce_signer_policy(&request, image_signature_enforce_enabled())?;

        // ADR-052 amendment 2, stage 1 (report-only): the carried signatures are checked and logged.
        // Off unless OPENINFRA_AGENT_IMAGE_SIGNATURE_REPORT is "true". It never refuses or delays.
        if image_signature_report_enabled() {
            report_carried_signatures(lease_id, &request);
        }

        // -- DP18 (ADR-058): the generated decoder drops unknown fields, so the database block's
        // sub-fields are read from the wire bytes. A field the block does not define is refused,
        // whatever its number, before any branch below reads the block.
        let database_fields = agent_chain::codec::nested_field_numbers(
            &spec_bytes[SPEC_SALT_LEN..],
            DATABASE_BLOCK_FIELD,
        )
        .map_err(|error| format!("the spec's database block does not scan as protobuf: {error}"))?;
        if let Some(unknown) = database_fields
            .iter()
            .find(|f| !(1..=DATABASE_BLOCK_LAST_FIELD).contains(*f))
        {
            return Err(DeployRefusal::from(format!(
                "the spec's database block carries field {unknown}, which this Agent does not \
                 define: the block is refused, not read past it"
            )));
        }

        // -- IL31: image layers (field 17) are not combined with a function block (field 18) or a
        // database block (field 19). Refused before any branch below, so the layers are never looked
        // at for such a spec, and no fetch or deploy can start from it.
        if request.image_layers.is_some() && request.function.is_some() {
            return Err(DeployRefusal::from(
                "the spec carries image layers (field 17) and a function block (field 18): this mix is refused"
                    .to_string(),
            ));
        }
        if request.image_layers.is_some() && request.database.is_some() {
            return Err(DeployRefusal::from(
                "the spec carries image layers (field 17) and a database block (field 19): this mix is refused"
                    .to_string(),
            ));
        }

        // Before the function and database branches, which never mount a volume.
        crate::refuse_unmounted_volumes(&request).map_err(|reason| {
            DeployRefusal::from(format!("the spec's volumes are refused: {reason}"))
        })?;

        // -- ADR-045 Amendment 5: a spec with a function block is a function, never
        // a workload. Returning here keeps it off the deploy path below.
        if let Some(block) = request.function.as_ref() {
            return self
                .register_function(
                    lease_id,
                    block,
                    &lease,
                    &scheduled,
                    chain_now_ms,
                    head_number,
                )
                .await
                .map_err(DeployRefusal::from);
        }

        // -- ADR-077 (field 17): an ordinary deploy's image comes from the lease's layers. The
        // digest must be the one the image is pinned to, and the image is the mirror reference the
        // layers make. With the source off, the spec is refused with that reason.
        if let Some(block) = request.image_layers.as_ref() {
            crate::validate_image_layers(block)
                .map_err(|reason| format!("the spec's image layers are refused: {reason}"))?;
            if !request
                .image
                .ends_with(&format!("@{}", block.manifest_digest))
            {
                return Err(DeployRefusal::from(
                    "the spec's image is not pinned to the digest of its image layers".to_string(),
                ));
            }
            if self.image_layers.is_none() {
                return Err(DeployRefusal::from(
                    "the spec carries image layers (field 17), and this Agent's image layers source is off"
                        .to_string(),
                ));
            }
        }

        // -- ADR-051 §3: the sealed spec's secret section is checked against
        // the accepted limits here, before any chain read; the executor then
        // writes the values to the workload's memory-backed secret directory
        // and mounts it read-only (agent-executor's SecretStore). A refusal
        // names the secret, never its value.
        if !request.secrets.is_empty() {
            crate::secrets::validate_secrets(&request.secrets)
                .map_err(|reason| format!("the spec's secrets are refused: {reason}"))?;
        }

        // -- ADR-058 (tenant side, amendment 3): the database block is refused by default. It is
        // accepted only when this Agent wired a database admission (the flag, off by default), and then
        // it goes to that admission with the spec's secrets, after the checks above.
        if self.database.is_none() {
            crate::secrets::refuse_database_block(request.database.as_ref())
                .map_err(|reason| format!("the spec's database block is refused: {reason}"))?;
        }

        // -- ADR-051 §4: persist the lease's rotation binding (the TSI public
        // key the sealed spec commits, and the secret names) before the deploy,
        // so a restarted Agent can still verify and apply SecretUpdates. It is
        // written from the consumer-signed spec only, and write-once: a binding
        // that differs from a stored one is refused, never replaced.
        if !request.tsi_public_key.is_empty() || !request.secrets.is_empty() {
            let binding = agent_core::local_state::RotationBinding {
                tsi_public_key: request.tsi_public_key.clone(),
                // DP45: with a database block, the database-only names are not rotatable: they are not bound.
                secret_names: request
                    .secrets
                    .iter()
                    .filter(|s| {
                        request.database.is_none()
                            || !agent_core::DATABASE_ONLY_SECRET_NAMES.contains(&s.name.as_str())
                    })
                    .map(|s| s.name.clone())
                    .collect(),
                commitment: Some(lease.resource_hash),
            };
            self.local_state
                .store_rotation_binding(&lease_id.to_string(), &binding)
                .map_err(|error| format!("the rotation binding is not stored: {error}"))?;
        }

        // -- The chain fills the lease-sourced fields (module doc): the
        // spec body's own lease_id/lease_end are overwritten, never trusted.
        if request.workload_id.is_empty() {
            return Err(DeployRefusal::from(
                "the spec carries no workload_id: one lease binds one named workload, and \
                 an empty id would collide across leases in the local state"
                    .to_string(),
            ));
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
            if limits.gpu_count > 0 {
                let reserved = self
                    .verifier
                    .read_scheduled_gpus(lease_id)
                    .await
                    .map_err(|error| format!("chain read failed: {error}"))?;
                if limits.gpu_count > i32::from(reserved) {
                    return Err(DeployRefusal::from(format!(
                        "limits.gpu_count {} exceeds the on-chain reservation of {reserved} \
                         GPU(s) for lease {lease_id}",
                        limits.gpu_count
                    )));
                }
            }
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
        agent_chain::chain_records::compare_with_lease(
            &self.local_state,
            // The watcher only delivers leases of this provider.
            &lease.provider,
            lease_id,
            &lease,
        )
        .map_err(|error| format!("local state read failed: {error}"))?;
        // DP14: a database recorded under this lease is not one of the lease's workloads.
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
            return Err(DeployRefusal::from(format!(
                "lease {lease_id} is confirmed on chain but no local record of it is visible \
                 (lost state or a foreign confirmation): refusing a second deploy"
            )));
        }
        for record in &records {
            if record.workload_id != request.workload_id {
                return Err(DeployRefusal::from(format!(
                    "lease {lease_id} is already bound to workload {} on this Agent: one \
                     lease <-> one workload",
                    record.workload_id
                )));
            }
        }

        // The next two checks are for a workload not started yet: a running one's spec passed them, and
        // the lease's commitment binds the same bytes.
        let already_running = records
            .iter()
            .any(|record| record.phase.consumes_capacity());

        // -- ADR-057 Amendment 4, rule 5: the tenant's composite key (field 20),
        // when the spec carries one, is checked against the finalized lease's
        // consumer before the deploy. The spec's commitment already binds the
        // key's bytes. An account whose key is not Ed25519 (sr25519, multisig)
        // cannot match and is refused with that reason.
        // The key must be the one in force for the consumer. It is read
        // from the finalized state now: the lease was read at the spec's head, and a read that fails
        // refuses the spec. A key replaced since the workload started changes nothing for it.
        if !already_running && !request.tenant_public_key.is_empty() {
            let signer =
                agent_chain::rotation::present_key(self.verifier.as_ref(), &lease.consumer)
                    .await
                    .map_err(|error| DeployRefusal::from(format!("chain read failed: {error}")))?;
            verify_tenant_key_in_force(&request.tenant_public_key, &lease.consumer, &signer)?;
        }

        // -- The provider's minimum terms, for a workload not yet started: a
        // running one is never refused here.
        // RUNNING is written once per container: unless an earlier record
        // already holds the container the deploy returns. A failed first deploy
        // leaves a record with no such container, so its retry still records.
        let records_before = records.clone();
        if !already_running {
            self.check_payment(
                lease_id,
                Some(&request.workload_id),
                &crate::asked_limits(&request),
            )
            .await?;
        }

        // -- ADR-077 (IL6, IL7): the layers are fetched only now, after every check above, and
        // aside: a fetch that is not finished is a try later, so the pull watcher is not held. The
        // prepared reference is what the deploy runs.
        // IL11: the executor's own request checks run before any layer is fetched for the request.
        if request.image_layers.is_some() {
            self.executor
                .check_deploy(&request)
                .await
                .map_err(|error| executor_refusal(&error))?;
        }
        let prepared = match request.image_layers.as_ref() {
            Some(block) => {
                let prepare = self
                    .image_layers
                    .as_ref()
                    .ok_or_else(|| "this Agent's image layers source is off".to_string())?;
                // IL14: a stored layer is tied to the chain and the commitment it was fetched for. A
                // workload record of the number keeps its layers: another chain's workloads are never
                // stopped or deleted without the operator, so the layers follow the same rule.
                let held = self
                    .local_state
                    .workloads_for_lease(&lease_id.to_string())
                    .map(|records| !records.is_empty())
                    .unwrap_or(true);
                if !held {
                    let genesis = self
                        .verifier
                        .signing_genesis_hash()
                        .await
                        .map_err(|error| format!("the chain genesis is not read: {error}"))?;
                    prepare
                        .bind(tenant, lease_id, genesis, lease.resource_hash)
                        .await;
                }
                request.image = prepare
                    .prepare(tenant, lease_id, &block.manifest_digest)
                    .await?;
                Some(Arc::clone(prepare))
            }
            None => None,
        };

        // -- Deploy through the SAME executor the push path uses (its own
        // validations -- limits required, lease_end required, capacity --
        // run unchanged), then queue the confirmation exactly as the push
        // path does: the executor persisted the lease_id -> container
        // record BEFORE returning, so the submission can never precede the
        // durable mapping.
        // ADR-058 (tenant side, amendment 3), after every lease check (DP6): a database block is
        // decided only for a spec that passed them, so nothing is created for a refused spec.
        let database_lease = VerifiedDatabaseLease {
            lease_id: lease_id.to_string(),
            workload_id: request.workload_id.clone(),
            tenant,
            lease_end_unix: request.lease_end.as_ref().map(|t| t.seconds).unwrap_or(0),
            lease_active: lease_is_active(&lease, head_number),
            resource_hash: lease.resource_hash,
        };
        if let Some(block) = request.database.as_ref() {
            check_database_within_commitment(block, request.limits.as_ref(), &scheduled, lease_id)?;
        }
        self.local_state
            .expect_workload(&request.workload_id, &request.lease_id, lease.resource_hash)
            .map_err(|error| format!("the lease's commitment is not kept: {error}"))?;
        // DP19: only a database this call created is withdrawn when the deploy fails; one placed by an
        // earlier delivery of the same spec is left alone.
        let admitted = decide_database_block(
            self.database.as_deref(),
            request.database.as_ref(),
            &database_lease,
            &request.secrets,
        )
        .await
        .map_err(|reason| format!("the spec's database block is refused: {reason}"))?;
        let database_created_here = admitted.as_ref().is_some_and(|a| a.created_here);
        // Deploy through the same executor, then refuse or record. IL11: a refused deploy keeps the
        // prepared layers for the next try, unless the request itself is refused for good, in which
        // case they are given back.
        // ADR-058: with a database block the managed container is the lease's only container, so the
        // ordinary deploy is not run; a spec without a block takes the ordinary deploy, as before.
        // DP45: the ordinary container gets the secrets without the database-only names. The database
        // gets them from the admission above, in its own mount.
        let mut ordinary = request.clone();
        if request.database.is_some() {
            ordinary
                .secrets
                .retain(|s| !agent_core::DATABASE_ONLY_SECRET_NAMES.contains(&s.name.as_str()));
        }
        let deployed = match admitted.as_ref() {
            // The lease's record names the managed container, so every consumer that reads the workload's
            // container finds the one that runs. A record that cannot be written refuses the deploy, and
            // the database is withdrawn (DP14).
            Some(database) => self
                .executor
                .attach_managed_container(&request, tenant, &database.container_id)
                .await
                .map(|()| database.container_id.clone())
                .map_err(|error| anyhow::anyhow!("the managed container is not recorded: {error}")),
            None => self.executor.deploy_for_tenant(ordinary, tenant).await,
        };
        if let (Some(prepare), Err(error)) = (prepared.as_ref(), deployed.as_ref()) {
            let final_reason = self
                .executor
                .refused_for_good(error)
                .then(|| format!("executor refused the deploy: {error}"));
            prepare.deploy_refused(tenant, lease_id, final_reason).await;
        }
        let container_id = match deployed {
            Ok(container_id) => container_id,
            Err(error) => {
                // DP14: a database placed for this spec is undone when the workload's deploy fails.
                if let (Some(admission), true) = (self.database.as_deref(), database_created_here) {
                    if let Err(undo) = admission.withdraw(&database_lease).await {
                        return Err(DeployRefusal::from(format!(
                            "executor refused the deploy: {error}; the database could not be withdrawn: {undo}"
                        )));
                    }
                }
                return Err(executor_refusal(&error));
            }
        };
        info!(
            lease_id,
            workload_id = %request.workload_id,
            %container_id,
            "pull-path deploy succeeded from a verified tenant-signed spec (ADR-045 §3/§4)"
        );
        // ADR-079 §4: what a later restart of this container is checked
        // against. A workload with secrets gets none: they cannot be written
        // again without the spec.
        if request.secrets.is_empty() {
            let asked = crate::asked_limits(&request);
            if let Err(error) = self.local_state.set_verified_deploy(
                &request.workload_id,
                &container_id,
                VerifiedDeploy {
                    commitment: lease.resource_hash,
                    cpu_millicores: asked.cpu_millicores,
                    ram_mb: asked.ram_mb,
                    storage_gb: asked.storage_gb,
                    network_mb_per_second: asked.network_mb_per_second,
                },
            ) {
                warn!(lease_id, %error, "the verified deploy is not recorded: this workload cannot be restarted if it fails");
            }
        }
        // ADR-039 Amendment 1: RUNNING for the deploy's container, unless an
        // earlier record already holds it (a restarted Agent that finds it).
        let container_recorded = records_before
            .iter()
            .any(|record| record.container_id.as_deref() == Some(container_id.as_str()));
        if !container_recorded {
            if let Some(attestor) = self.attestor.as_ref() {
                match crate::attestation_payload::running(
                    &container_id,
                    crate::attestation_payload::Commitment::Verified(lease.resource_hash),
                ) {
                    Ok(payload) => {
                        attestor.record_running(&request.workload_id, lease_id, payload);
                        // ADR-039 Amendment 5: the term's end is known now, so the
                        // tenant can read the planned stop before it happens.
                        attestor.record_notice(
                            &request.workload_id,
                            lease_id,
                            crate::attestation_payload::lease_end_notice(u64::from(lease.end)),
                        );
                    }
                    Err(reason) => warn!(
                        lease_id,
                        "deploy succeeded but the attestation was refused ({reason}): not attested"
                    ),
                }
            }
        }
        // ADR-058 Amendment 7: a managed database is confirmed at its first start (the start hook),
        // not at placement, so a database that never starts never makes its lease Active.
        if admitted.is_none() {
            if let Some(submitter) = self.confirmations.as_ref() {
                let queued = submitter.enqueue(lease_id);
                info!(
                    lease_id,
                    queued, "deploy confirmation enqueued (single-flight queue)"
                );
            }
        }
        // -- The verified key is stored in the record when the executor creates it
        // (before the first start), so a restart reads the same key. The consumer
        // account is not written here: the record's `tenant` picks the workload's
        // network, and a value set after the first start would move the workload
        // on the next restart. It is set by the tenant-aware deploy, before a start.
        Ok(())
    }

    async fn kept_leases(&self) -> Vec<u64> {
        match self.image_layers.as_ref() {
            Some(prepare) => prepare.kept_leases().await,
            None => Vec::new(),
        }
    }

    async fn on_abandoned(&self, lease_id: u64) {
        // IL7: a lease with no workload record holds nothing of the Agent's, so its layers (kept
        // aside by the prepare) are given back. A lease with a record keeps them: its deploy
        // owns them.
        let Some(prepare) = self.image_layers.as_ref() else {
            return;
        };
        let held = self
            .local_state
            .workloads_for_lease(&lease_id.to_string())
            .map(|records| !records.is_empty())
            .unwrap_or(true);
        // IL13: a function lease has no workload record. Its stored function, or its function waiting
        // for an image, holds the layers in the same way, so they are not given back.
        let function_held = self
            .local_state
            .functions()
            .map(|stored| stored.iter().any(|record| record.lease_id == lease_id))
            .unwrap_or(true);
        let waiting = self
            .pending_ties
            .as_ref()
            .is_some_and(|ties| ties.holds(lease_id));
        if !held && !function_held && !waiting {
            prepare.abandoned(lease_id).await;
        }
    }
}

/// ADR-044 Amendment 10: a spec's composite tenant key is accepted when its Ed25519 half is the key in
/// force for the lease's consumer. A spec ordered before a key change still carries the account's own half and
/// is refused with its own reason: the customer orders again. The key bytes are returned for the record.
pub fn verify_tenant_key_in_force(
    key: &[u8],
    consumer: &[u8; 32],
    signer: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let set = agent_core::composite::ParamSet::of_public_key(key).map_err(|_| {
        format!(
            "tenant_public_key is {} bytes, not a composite public key",
            key.len()
        )
    })?;
    if set != agent_core::composite::ParamSet::Composite65 {
        return Err("tenant_public_key is not the Ed25519 + ML-DSA-65 composite key".into());
    }
    if key[..32] == signer[..] {
        return Ok(key.to_vec());
    }
    if key[..32] == consumer[..] {
        return Err(
            "the tenant key was replaced after this spec was ordered: the spec carries the account's \
             old key, so order again"
                .into(),
        );
    }
    Err("tenant_public_key's Ed25519 half is not the key in force for the lease's consumer".into())
}

/// ADR-057 Amendment 4, rule 5: the spec's tenant key must be the composite
/// Ed25519 + ML-DSA-65 key (Composite65), and its Ed25519 half (the first 32
/// bytes) must equal the lease's consumer account. Returns the key bytes to
/// store in the record.
pub fn verify_tenant_key(key: &[u8], consumer: &[u8; 32]) -> Result<Vec<u8>, String> {
    let set = agent_core::composite::ParamSet::of_public_key(key).map_err(|_| {
        format!(
            "tenant_public_key is {} bytes, not a composite public key",
            key.len()
        )
    })?;
    if set != agent_core::composite::ParamSet::Composite65 {
        return Err("tenant_public_key is not the Ed25519 + ML-DSA-65 composite key".into());
    }
    if key[..32] != consumer[..] {
        return Err(
            "the tenant key's Ed25519 half is not the lease consumer account: snapshots need an \
             Ed25519 tenant account (sr25519 or multisig tenants cannot use them yet)"
                .into(),
        );
    }
    Ok(key.to_vec())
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

/// The lease_end wall-clock estimate (module doc's named mirror): the
/// chain's own clock at the finalized head plus the remaining blocks times
/// the block-time mirror. Saturating in every direction: a lease whose term
/// already ran (the watcher's state guard should have caught it) estimates
/// "now", never a past or wrapped time.
pub(crate) fn estimates_lease_end(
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

    /// The shared vector the tenant builder (Go) produced for a function spec decodes
    /// here with its function block: the Rust decoder and the Go encoder agree on
    /// field 18, and the commitment is the one the chain will hold.
    #[test]
    fn a_tenant_built_function_spec_decodes_with_its_block() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../agent-chain/testdata/spec-commitment-vectors.json"
        ))
        .unwrap();
        let case = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| {
                c["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("v3: the tenant builder"))
            })
            .expect("the builder's function vector");
        let spec = hex::decode(case["spec_hex"].as_str().unwrap()).unwrap();
        let request = DeployRequest::decode(&spec[SPEC_SALT_LEN..]).expect("the payload decodes");
        let block = request.function.expect("the function block (field 18)");
        assert_eq!(
            block.image_digest,
            "registry.example/fn:1@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(block.memory_mb, 128);
        assert_eq!(block.max_duration_ms, 5000);
        assert_eq!(request.workload_id, "67e55044-10b1-426f-9247-bb680e5fe0c8");
        assert!(
            request.image.is_empty(),
            "a function carries no workload image"
        );
        assert_eq!(
            hex::encode(agent_chain::codec::spec_commitment(&spec).unwrap()),
            case["hash"].as_str().unwrap()
        );
    }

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

    /// Refuses every deploy; `for_good` says whether the refusal is the request's own.
    struct FailingExecutor {
        for_good: bool,
    }

    #[async_trait]
    impl Executor for FailingExecutor {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            anyhow::bail!("no capacity for this workload")
        }
        fn refused_for_good(&self, _error: &anyhow::Error) -> bool {
            self.for_good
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
        gpus: u8,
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
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, agent_chain::verifier::ChainError> {
            let gpu_key = agent_chain::codec::scheduled_gpus_storage_key(4294967303);
            Ok((key == gpu_key.as_slice() && self.gpus > 0).then(|| vec![self.gpus]))
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, agent_chain::verifier::ChainError> {
            Ok(Vec::new())
        }
        async fn signing_genesis_hash(
            &self,
        ) -> Result<[u8; 32], agent_chain::verifier::ChainError> {
            Ok([0x42; 32])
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
        verified_on(4294967303, spec)
    }

    fn verified_on(lease_id: u64, spec: Vec<u8>) -> VerifiedSpec {
        VerifiedSpec {
            lease_id,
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
                // FC2: a function's four slots must fit this commitment (4 x 256 MB = 1024 MB).
                ram: 4096,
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
                Arc::new(ConfirmationChain {
                    confirmation,
                    gpus: 0,
                }),
                state,
            ),
            dir,
        )
    }

    #[derive(Default)]
    struct RestartRecorder(std::sync::Mutex<Vec<String>>);

    #[async_trait]
    impl Executor for RestartRecorder {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            anyhow::bail!("a restart creates nothing")
        }
        async fn restart_kept(
            &self,
            workload_id: &str,
            _consumer: [u8; 32],
        ) -> anyhow::Result<bool> {
            self.0.lock().unwrap().push(workload_id.to_string());
            Ok(true)
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<crate::WorkloadStatus> {
            anyhow::bail!("not needed")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<crate::UsageSample> {
            anyhow::bail!("not needed")
        }
    }

    #[tokio::test]
    async fn a_restart_passes_the_same_payment_check_as_a_first_start() {
        let executor = Arc::new(RestartRecorder::default());
        let (unchecked, _dir) = handler(Arc::clone(&executor), 0);
        let state = Arc::clone(&unchecked.local_state);
        state
            .reserve_workload(
                &agent_core::local_state::WorkloadRecord {
                    tenant: Some([0x22; 32]),
                    tenant_network: false,
                    volume_uuid: None,
                    tenant_key: None,
                    gpu_devices: Vec::new(),
                    workload_id: "tenant-wl-1".to_string(),
                    lease_id: "7".to_string(),
                    image: "docker.io/library/nginx:latest".to_string(),
                    spec_hash: [0x42; 32],
                    container_id: Some("container-1".to_string()),
                    vm_handle: None,
                    runtime: agent_core::local_state::WorkloadRuntime::Container,
                    phase: agent_core::local_state::WorkloadPhase::Failed,
                    egress_mbps: 0,
                    rate_limited: false,
                    lease_end: Some(17_000_003_600),
                    first_lease_end: None,
                    volume_mounts: Vec::new(),
                    security_group_rules: None,
                    security_groups_applied: false,
                    verified_deploy: None,
                    chain: None,
                },
                8,
            )
            .expect("reserve");
        // Nothing was recorded by a verified deploy: nothing is restarted.
        assert!(!unchecked
            .restart_kept("tenant-wl-1", [0x22; 32])
            .await
            .expect("not restartable"));
        let mut record = state.workload("tenant-wl-1").expect("record");
        record.verified_deploy = Some(VerifiedDeploy {
            commitment: [0x33; 32],
            cpu_millicores: 1000,
            ram_mb: 256,
            storage_gb: 0,
            network_mb_per_second: 0,
        });
        state.store_workload(&record).expect("store");
        assert!(unchecked
            .restart_kept("tenant-wl-1", [0x22; 32])
            .await
            .expect("restart"));

        // With minimum terms set and no escrow that meets them, nothing starts.
        let checked = SpecDeliveryHandler::new(
            Arc::clone(&executor) as Arc<dyn Executor>,
            None,
            Arc::new(ConfirmationChain {
                confirmation: 0,
                gpus: 0,
            }),
            state,
        )
        .with_payment_terms(
            agent_core::PaymentSettings {
                min_price_cpu_core_second: 1,
                min_price_ram_mb_second: 0,
                min_price_storage_gb_second: 0,
                min_price_network_mb: 0,
                min_funded_secs: 3_600,
                metering_schema_version: 1,
            },
            [0x11; 32],
        );
        let refusal = checked
            .restart_kept("tenant-wl-1", [0x22; 32])
            .await
            .expect_err("refused");
        assert!(
            refusal.to_string().contains("its escrow is refused"),
            "{refusal}"
        );
        assert_eq!(executor.0.lock().unwrap().len(), 1);
    }

    /// With minimum terms set, a delivery whose escrow cannot be read starts
    /// nothing; the watcher tries it again later.
    #[tokio::test]
    async fn a_delivery_is_not_started_when_the_escrow_is_refused() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler.with_payment_terms(
            agent_core::PaymentSettings {
                min_price_cpu_core_second: 1,
                min_price_ram_mb_second: 0,
                min_price_storage_gb_second: 0,
                min_price_network_mb: 0,
                min_funded_secs: 3_600,
                metering_schema_version: 1,
            },
            [0x11; 32],
        );
        let refusal = handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.0, 256)))
            .await
            .expect_err("refused");
        assert!(
            refusal.to_string().contains("its escrow is refused"),
            "{refusal}"
        );
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    /// A successful delivery queues exactly one deploy confirmation; a refused delivery
    /// queues none. The on-chain confirmation is what marks a pulled deployment as done.
    #[tokio::test]
    async fn a_delivery_queues_one_confirmation_and_a_refused_one_queues_none() {
        use agent_chain::submit::SubmitTiming;
        let timing = SubmitTiming {
            finality_wait: std::time::Duration::from_secs(600),
            poll_interval: std::time::Duration::from_secs(600),
            max_attempts: 1,
            retry_backoff: std::time::Duration::from_secs(600),
        };
        let identity_dir = tempfile::tempdir().expect("identity dir");
        let identity: Arc<dyn agent_core::identity::IdentityManager> = Arc::new(
            agent_core::identity::Ed25519IdentityManager::generate(
                identity_dir.path().join("identity.key"),
            )
            .expect("identity"),
        );
        let submitter_for = |identity: Arc<dyn agent_core::identity::IdentityManager>| {
            Arc::new(ConfirmationSubmitter::with_timing(
                Arc::new(ConfirmationChain {
                    confirmation: 0,
                    gpus: 0,
                }),
                identity,
                [0u8; 32],
                timing.clone(),
            ))
        };

        // A valid delivery: one confirmation is queued.
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let submitter = submitter_for(identity.clone());
        let (state, _dir) = local_state();
        let handler = SpecDeliveryHandler::new(
            Arc::clone(&executor) as Arc<dyn Executor>,
            Some(Arc::clone(&submitter)),
            Arc::new(ConfirmationChain {
                confirmation: 0,
                gpus: 0,
            }),
            state,
        );
        let handler_ref: &dyn VerifiedSpecHandler = &handler;
        handler_ref
            .on_verified_spec(verified(spec_bytes("tenant-wl-confirm-1", 1.0, 256)))
            .await
            .expect("the valid delivery succeeds");
        assert_eq!(executor.deploys.lock().unwrap().len(), 1);
        assert_eq!(
            submitter.pending(),
            1,
            "a successful delivery queues one confirmation"
        );

        // A refused delivery (a tenant key that is not this lease's consumer): nothing is queued.
        let refused_executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let refused_submitter = submitter_for(identity.clone());
        let (refused_state, _refused_dir) = local_state();
        let refused_handler = SpecDeliveryHandler::new(
            Arc::clone(&refused_executor) as Arc<dyn Executor>,
            Some(Arc::clone(&refused_submitter)),
            Arc::new(ConfirmationChain {
                confirmation: 0,
                gpus: 0,
            }),
            refused_state,
        );
        let key = agent_core::composite::CompositeKeyPair::generate(
            agent_core::composite::ParamSet::Composite65,
        )
        .expect("key")
        .public_key();
        let mut payload = DeployRequest {
            workload_id: "tenant-wl-confirm-2".to_string(),
            image: "docker.io/library/nginx:latest".to_string(),
            tenant_public_key: key,
            ..Default::default()
        }
        .encode_to_vec();
        let mut spec = vec![0x5a; SPEC_SALT_LEN];
        spec.append(&mut payload);
        let refused_handler_ref: &dyn VerifiedSpecHandler = &refused_handler;
        refused_handler_ref
            .on_verified_spec(verified(spec))
            .await
            .expect_err("a key that is not the consumer's is refused");
        assert!(refused_executor.deploys.lock().unwrap().is_empty());
        assert_eq!(
            refused_submitter.pending(),
            0,
            "a refused delivery queues no confirmation"
        );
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

    /// ADR-058: an admission that is closed to new databases (a prerequisite is missing).
    struct ClosedAdmission {
        admitted: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl DatabaseAdmission for ClosedAdmission {
        async fn admit(
            &self,
            _block: &DatabaseBlock,
            _lease: &VerifiedDatabaseLease,
            _secrets: &[crate::proto::SecretFile],
        ) -> Result<AdmittedDatabase, String> {
            self.admitted
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(AdmittedDatabase {
                created_here: true,
                container_id: "managed-closed".to_string(),
            })
        }
        async fn withdraw(&self, _lease: &VerifiedDatabaseLease) -> Result<(), String> {
            Ok(())
        }
        fn serves_held(&self, _block: &DatabaseBlock, _lease: &VerifiedDatabaseLease) -> bool {
            false
        }
        fn accepting_new(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn dp_gate_a_closed_gate_refuses_a_new_database_before_anything_is_admitted() {
        let admission = ClosedAdmission {
            admitted: std::sync::atomic::AtomicBool::new(false),
        };
        let lease = VerifiedDatabaseLease {
            lease_id: "lease-closed".to_string(),
            workload_id: "closed-workload".to_string(),
            tenant: agent_core::TenantAccount::from_committed_lease([0x33; 32]),
            lease_end_unix: i64::MAX,
            lease_active: true,
            resource_hash: [0x44; 32],
        };
        let block = DatabaseBlock::default();
        let refused = decide_database_block(Some(&admission), Some(&block), &lease, &[])
            .await
            .expect_err("a closed gate must refuse");
        assert!(refused.contains("prerequisite is missing"), "{refused}");
        assert!(
            !admission.admitted.load(std::sync::atomic::Ordering::SeqCst),
            "nothing is admitted while the gate is closed"
        );
    }

    /// DP20: the lease of a first deploy is still Created, so that is what a retry after a failed first
    /// deploy reads. An ended, disputed or abandoned lease (its end moved back) is not live.
    #[test]
    fn dp20_a_lease_is_live_while_created_or_active_and_before_its_end() {
        let VerifiedSpec {
            mut lease,
            head_number,
            ..
        } = verified(Vec::new());
        assert_eq!(lease.state, LeaseState::Created);
        assert!(lease_is_active(&lease, head_number));
        for (state, live) in [
            (LeaseState::Active, true),
            (LeaseState::Completed, false),
            (LeaseState::Expired, false),
            (LeaseState::Disputed, false),
        ] {
            lease.state = state;
            assert_eq!(lease_is_active(&lease, head_number), live, "{state:?}");
        }
        lease.state = LeaseState::Created;
        lease.end = head_number as u32;
        assert!(!lease_is_active(&lease, head_number));
    }

    /// Records what the database decision asks the admission, and what it withdraws. `refusal` is the
    /// answer to an admit.
    struct DecisionAdmission {
        asked: std::sync::Mutex<Vec<(String, [u8; 32])>>,
        withdrawn: std::sync::Mutex<Vec<String>>,
        refusal: Option<String>,
    }

    #[async_trait]
    impl DatabaseAdmission for DecisionAdmission {
        async fn admit(
            &self,
            _block: &DatabaseBlock,
            lease: &VerifiedDatabaseLease,
            _secrets: &[crate::proto::SecretFile],
        ) -> Result<AdmittedDatabase, String> {
            self.asked
                .lock()
                .unwrap()
                .push((lease.lease_id.clone(), lease.tenant.account()));
            match &self.refusal {
                Some(text) => Err(text.clone()),
                None => Ok(AdmittedDatabase {
                    created_here: true,
                    container_id: "managed-decided".to_string(),
                }),
            }
        }
        async fn withdraw(&self, lease: &VerifiedDatabaseLease) -> Result<(), String> {
            self.withdrawn.lock().unwrap().push(lease.lease_id.clone());
            Ok(())
        }
        fn serves_held(&self, _block: &DatabaseBlock, _lease: &VerifiedDatabaseLease) -> bool {
            false
        }
    }

    impl DecisionAdmission {
        fn answering(refusal: Option<&str>) -> Self {
            Self {
                asked: std::sync::Mutex::new(Vec::new()),
                withdrawn: std::sync::Mutex::new(Vec::new()),
                refusal: refusal.map(str::to_string),
            }
        }
    }

    fn decision_lease(lease_id: &str) -> VerifiedDatabaseLease {
        VerifiedDatabaseLease {
            lease_id: lease_id.to_string(),
            workload_id: "decision-workload".to_string(),
            tenant: agent_core::TenantAccount::from_committed_lease([0x77; 32]),
            lease_end_unix: i64::MAX,
            lease_active: true,
            resource_hash: [0x88; 32],
        }
    }

    #[tokio::test]
    async fn a_spec_without_a_database_block_asks_no_admission() {
        let admission = DecisionAdmission::answering(None);
        let decided = decide_database_block(Some(&admission), None, &decision_lease("21"), &[])
            .await
            .expect("nothing to decide");
        assert!(decided.is_none());
        assert!(admission.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_database_block_is_refused_when_no_admission_is_wired() {
        let refused = decide_database_block(
            None,
            Some(&DatabaseBlock::default()),
            &decision_lease("22"),
            &[],
        )
        .await
        .expect_err("no admission, no database");
        assert!(refused.contains("not enabled on this Agent"), "{refused}");
        assert!(refused.contains("nothing was created"), "{refused}");
    }

    #[tokio::test]
    async fn a_wired_admission_gets_the_block_with_the_verified_lease_and_tenant() {
        let admission = DecisionAdmission::answering(None);
        let lease = decision_lease("23");
        let decided = decide_database_block(
            Some(&admission),
            Some(&DatabaseBlock::default()),
            &lease,
            &[],
        )
        .await
        .expect("admitted");
        assert_eq!(
            decided,
            Some(AdmittedDatabase {
                created_here: true,
                container_id: "managed-decided".to_string(),
            })
        );
        assert_eq!(
            *admission.asked.lock().unwrap(),
            vec![("23".to_string(), lease.tenant.account())]
        );
    }

    #[tokio::test]
    async fn an_admission_refusal_is_returned_unchanged() {
        let admission = DecisionAdmission::answering(Some("no network"));
        let refused = decide_database_block(
            Some(&admission),
            Some(&DatabaseBlock::default()),
            &decision_lease("24"),
            &[],
        )
        .await;
        assert_eq!(refused, Err("no network".to_string()));
    }

    #[tokio::test]
    async fn a_reuse_of_a_retained_volume_is_refused_before_the_admission_is_asked() {
        let admission = DecisionAdmission::answering(None);
        let block = DatabaseBlock {
            reuse_lease_id: "lease-old".to_string(),
            ..DatabaseBlock::default()
        };
        let refused =
            decide_database_block(Some(&admission), Some(&block), &decision_lease("25"), &[])
                .await
                .expect_err("reuse is refused");
        assert!(refused.contains("ADR-075 Amendment 1"), "{refused}");
        assert!(admission.asked.lock().unwrap().is_empty());
    }

    /// An executor that cannot record a managed container, so a database spec's deploy fails.
    struct NoManagedContainer;

    #[async_trait]
    impl Executor for NoManagedContainer {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            Ok("ordinary-unused".to_string())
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

    /// A database placed for a spec is withdrawn when the workload's deploy then fails.
    #[tokio::test]
    async fn a_database_is_withdrawn_when_its_workload_deploy_fails() {
        let admission = Arc::new(DecisionAdmission::answering(None));
        let (state, _dir) = local_state();
        let chain = Arc::new(ConfirmationChain {
            confirmation: 0,
            gpus: 0,
        });
        let handler =
            SpecDeliveryHandler::new(Arc::new(NoManagedContainer) as _, None, chain, state)
                .with_database_admission(admission.clone());
        let handler: &dyn VerifiedSpecHandler = &handler;
        let mut request =
            DeployRequest::decode(&spec_bytes("tenant-wl-withdraw", 1.0, 256)[SPEC_SALT_LEN..])
                .expect("decode");
        request.database = Some(DatabaseBlock {
            engine: "postgres".to_string(),
            version: 18,
            image: request.image.clone(),
            members: 1,
            username: "tenant".to_string(),
            database: "app".to_string(),
            server_key: vec![0x11; 32],
            group_id: vec![0x22; 32],
            ..DatabaseBlock::default()
        });
        let mut spec = vec![0xa5u8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());

        assert!(
            handler.on_verified_spec(verified(spec)).await.is_err(),
            "the record of the managed container cannot be written, so the deploy fails"
        );
        assert_eq!(
            *admission.withdrawn.lock().unwrap(),
            vec![4294967303u64.to_string()],
            "the withdrawal names the lease the database was admitted for"
        );
    }

    /// The database's CPU, memory and storage are each checked against the commitment, with the workload's.
    #[test]
    fn a_database_within_the_commitment_passes_and_each_figure_over_it_is_refused() {
        let committed = agent_chain::codec::SchedulingRecord {
            workload_id_hash: [0u8; 32],
            provider: [0u8; agent_chain::codec::ACCOUNT_ID_LEN],
            cpu: 2000,
            ram: 2048,
            storage: 10,
            scheduled_at: 1,
        };
        let block = |nano_cpus: i64, memory_bytes: i64, storage_bytes: u64| DatabaseBlock {
            nano_cpus,
            memory_bytes,
            storage_bytes,
            ..DatabaseBlock::default()
        };
        let workload = ResourceLimits {
            cpu_cores: 1.0,
            memory_mb: 1024,
            ..ResourceLimits::default()
        };
        assert!(check_database_within_commitment(
            &block(500_000_000, 512 << 20, 1 << 30),
            Some(&workload),
            &committed,
            7,
        )
        .is_ok());
        // 1.5 cores of database with 1.0 of workload is above the 2 cores committed.
        assert!(check_database_within_commitment(
            &block(1_500_000_000, 1 << 20, 1 << 30),
            Some(&workload),
            &committed,
            7,
        )
        .is_err());
        // 1 GiB of database with 1024 MB of workload is above the 2048 MB committed.
        assert!(check_database_within_commitment(
            &block(0, 1 << 30, 1 << 30),
            Some(&ResourceLimits {
                memory_mb: 1100,
                ..ResourceLimits::default()
            }),
            &committed,
            7,
        )
        .is_err());
        // 11 GiB of storage is above the 10 GB committed.
        assert!(
            check_database_within_commitment(&block(0, 0, 11 << 30), None, &committed, 7).is_err()
        );
    }

    /// Figures at the top of their range are refused rather than wrapping into the commitment.
    #[test]
    fn a_huge_database_figure_is_refused_and_never_wraps() {
        let committed = agent_chain::codec::SchedulingRecord {
            workload_id_hash: [0u8; 32],
            provider: [0u8; agent_chain::codec::ACCOUNT_ID_LEN],
            cpu: 2000,
            ram: 2048,
            storage: 10,
            scheduled_at: 1,
        };
        let huge = DatabaseBlock {
            nano_cpus: i64::MAX,
            memory_bytes: i64::MAX,
            storage_bytes: u64::MAX,
            ..DatabaseBlock::default()
        };
        assert!(check_database_within_commitment(&huge, None, &committed, 7).is_err());
    }

    /// ADR-058, switch off: the admission takes no new database, and serves a held one from its record.
    struct SwitchOffFake {
        admitted: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl DatabaseAdmission for SwitchOffFake {
        async fn admit(
            &self,
            _block: &DatabaseBlock,
            _lease: &VerifiedDatabaseLease,
            _secrets: &[crate::proto::SecretFile],
        ) -> Result<AdmittedDatabase, String> {
            self.admitted
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(AdmittedDatabase {
                created_here: false,
                container_id: "managed-held".to_string(),
            })
        }
        async fn withdraw(&self, _lease: &VerifiedDatabaseLease) -> Result<(), String> {
            Ok(())
        }
        fn accepting_new(&self) -> bool {
            false
        }
        fn serves_held(&self, _block: &DatabaseBlock, lease: &VerifiedDatabaseLease) -> bool {
            lease.lease_id == "lease-held"
        }
        fn closed_reason(&self) -> String {
            "managed databases are off on this Agent (ADR-058): nothing was created".into()
        }
    }

    fn switch_off_lease(lease_id: &str) -> VerifiedDatabaseLease {
        VerifiedDatabaseLease {
            lease_id: lease_id.to_string(),
            workload_id: "switch-off-workload".to_string(),
            tenant: agent_core::TenantAccount::from_committed_lease([0x55; 32]),
            lease_end_unix: i64::MAX,
            lease_active: true,
            resource_hash: [0x66; 32],
        }
    }

    #[tokio::test]
    async fn dp_switch_off_serves_a_held_database_and_refuses_a_new_one() {
        let admission = SwitchOffFake {
            admitted: std::sync::atomic::AtomicUsize::new(0),
        };
        let block = DatabaseBlock::default();

        // A held lease is answered from its record: the admission is asked, and its container comes back.
        let held = decide_database_block(
            Some(&admission),
            Some(&block),
            &switch_off_lease("lease-held"),
            &[],
        )
        .await
        .expect("a held database is served with the switch off")
        .expect("its container");
        assert_eq!(held.container_id, "managed-held");
        assert!(!held.created_here);
        assert_eq!(
            admission.admitted.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        // A lease that holds nothing is refused with the switch off, and nothing is admitted.
        let refused = decide_database_block(
            Some(&admission),
            Some(&block),
            &switch_off_lease("lease-new"),
            &[],
        )
        .await
        .expect_err("a new database is refused with the switch off");
        assert!(refused.contains("managed databases are off"), "{refused}");
        assert_eq!(
            admission.admitted.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// The managed database's admission in the delivery test: it names one container.
    struct FakeAdmission;

    #[async_trait]
    impl DatabaseAdmission for FakeAdmission {
        async fn admit(
            &self,
            _block: &DatabaseBlock,
            _lease: &VerifiedDatabaseLease,
            _secrets: &[crate::proto::SecretFile],
        ) -> Result<AdmittedDatabase, String> {
            Ok(AdmittedDatabase {
                created_here: true,
                container_id: "managed-1".to_string(),
            })
        }
        async fn withdraw(&self, _lease: &VerifiedDatabaseLease) -> Result<(), String> {
            Ok(())
        }
        fn serves_held(&self, _block: &DatabaseBlock, _lease: &VerifiedDatabaseLease) -> bool {
            false
        }
    }

    /// Records what a database spec does to the executor: an ordinary deploy, or a managed container.
    struct ManagedRecorder {
        deploys: std::sync::Mutex<Vec<String>>,
        attached: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Executor for ManagedRecorder {
        async fn deploy(&self, req: DeployRequest) -> anyhow::Result<String> {
            self.deploys.lock().unwrap().push(req.workload_id);
            Ok("ordinary-1".to_string())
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
        async fn attach_managed_container(
            &self,
            req: &DeployRequest,
            _tenant: agent_core::TenantAccount,
            container_id: &str,
        ) -> anyhow::Result<()> {
            self.attached
                .lock()
                .unwrap()
                .push(format!("{}={container_id}", req.workload_id));
            Ok(())
        }
    }

    /// ADR-058: with a database block the managed container is the lease's only container. The ordinary
    /// deploy is not run, and the managed container is recorded on the workload.
    #[tokio::test]
    async fn a_database_spec_runs_only_the_managed_container() {
        let executor = Arc::new(ManagedRecorder {
            deploys: std::sync::Mutex::new(Vec::new()),
            attached: std::sync::Mutex::new(Vec::new()),
        });
        let (state, _dir) = local_state();
        let chain = Arc::new(ConfirmationChain {
            confirmation: 0,
            gpus: 0,
        });
        let handler = SpecDeliveryHandler::new(Arc::clone(&executor) as _, None, chain, state)
            .with_database_admission(Arc::new(FakeAdmission));
        let handler: &dyn VerifiedSpecHandler = &handler;
        let mut request =
            DeployRequest::decode(&spec_bytes("tenant-wl-db", 1.0, 256)[SPEC_SALT_LEN..])
                .expect("decode");
        request.database = Some(DatabaseBlock {
            engine: "postgres".to_string(),
            version: 18,
            image: request.image.clone(),
            members: 1,
            storage_bytes: 0,
            memory_bytes: 0,
            nano_cpus: 0,
            pids_limit: 0,
            username: "tenant".to_string(),
            database: "app".to_string(),
            server_key: vec![0x11; 32],
            reuse_lease_id: String::new(),
            group_id: vec![0x22; 32],
        });
        let mut spec = vec![0xa5u8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());

        handler
            .on_verified_spec(verified(spec))
            .await
            .expect("the managed database is the deploy");

        assert!(
            executor.deploys.lock().unwrap().is_empty(),
            "the ordinary deploy must not run for a database spec"
        );
        assert_eq!(
            *executor.attached.lock().unwrap(),
            vec!["tenant-wl-db=managed-1".to_string()]
        );
    }

    /// ADR-058 Amendment 7: a managed database is confirmed at its first start, not at placement. Its placement
    /// queues no confirmation, so a database whose first start never succeeds never makes its lease Active.
    #[tokio::test]
    async fn a_database_placement_queues_no_confirmation() {
        use agent_chain::submit::SubmitTiming;
        let timing = SubmitTiming {
            finality_wait: std::time::Duration::from_secs(600),
            poll_interval: std::time::Duration::from_secs(600),
            max_attempts: 1,
            retry_backoff: std::time::Duration::from_secs(600),
        };
        let identity_dir = tempfile::tempdir().expect("identity dir");
        let identity: Arc<dyn agent_core::identity::IdentityManager> = Arc::new(
            agent_core::identity::Ed25519IdentityManager::generate(
                identity_dir.path().join("identity.key"),
            )
            .expect("identity"),
        );
        let submitter = Arc::new(ConfirmationSubmitter::with_timing(
            Arc::new(ConfirmationChain {
                confirmation: 0,
                gpus: 0,
            }),
            identity,
            [0u8; 32],
            timing,
        ));
        let executor = Arc::new(ManagedRecorder {
            deploys: std::sync::Mutex::new(Vec::new()),
            attached: std::sync::Mutex::new(Vec::new()),
        });
        let (state, _dir) = local_state();
        let handler = SpecDeliveryHandler::new(
            Arc::clone(&executor) as _,
            Some(Arc::clone(&submitter)),
            Arc::new(ConfirmationChain {
                confirmation: 0,
                gpus: 0,
            }),
            state,
        )
        .with_database_admission(Arc::new(FakeAdmission));
        let handler: &dyn VerifiedSpecHandler = &handler;
        let mut request =
            DeployRequest::decode(&spec_bytes("tenant-wl-db-confirm", 1.0, 256)[SPEC_SALT_LEN..])
                .expect("decode");
        request.database = Some(DatabaseBlock {
            engine: "postgres".to_string(),
            version: 18,
            image: request.image.clone(),
            members: 1,
            storage_bytes: 0,
            memory_bytes: 0,
            nano_cpus: 0,
            pids_limit: 0,
            username: "tenant".to_string(),
            database: "app".to_string(),
            server_key: vec![0x11; 32],
            reuse_lease_id: String::new(),
            group_id: vec![0x22; 32],
        });
        let mut spec = vec![0xa5u8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());

        handler
            .on_verified_spec(verified(spec))
            .await
            .expect("the managed database is placed");

        assert_eq!(
            submitter.pending(),
            0,
            "a database placement queues no confirmation: its first start confirms it"
        );
    }

    /// The no-block path is unchanged: an ordinary deploy, and no managed container is recorded.
    #[tokio::test]
    async fn a_spec_without_a_database_block_takes_the_ordinary_deploy() {
        let executor = Arc::new(ManagedRecorder {
            deploys: std::sync::Mutex::new(Vec::new()),
            attached: std::sync::Mutex::new(Vec::new()),
        });
        let (state, _dir) = local_state();
        let chain = Arc::new(ConfirmationChain {
            confirmation: 0,
            gpus: 0,
        });
        let handler = SpecDeliveryHandler::new(Arc::clone(&executor) as _, None, chain, state)
            .with_database_admission(Arc::new(FakeAdmission));
        let handler: &dyn VerifiedSpecHandler = &handler;
        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-plain", 1.0, 256)))
            .await
            .expect("the ordinary deploy");
        assert_eq!(
            *executor.deploys.lock().unwrap(),
            vec!["tenant-wl-plain".to_string()]
        );
        assert!(executor.attached.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_requested_gpu_count_reaches_the_executor() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (state, _dir) = local_state();
        let chain = Arc::new(ConfirmationChain {
            confirmation: 0,
            gpus: 2,
        });
        let handler = SpecDeliveryHandler::new(Arc::clone(&executor) as _, None, chain, state);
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
    async fn a_gpu_count_the_chain_did_not_reserve_is_refused() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let mut request =
            DeployRequest::decode(&spec_bytes("tenant-wl-gpu", 1.0, 256)[SPEC_SALT_LEN..])
                .expect("decode");
        request.limits.as_mut().expect("limits").gpu_count = 1;
        let mut spec = vec![0xa5u8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());

        assert!(handler.on_verified_spec(verified(spec)).await.is_err());
        assert!(executor.deploys.lock().unwrap().is_empty());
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

    /// Records each RUNNING state (`.0`) and each NOTICE (`.1`) the handler asks
    /// to write (ADR-039 Amendments 1 and 5).
    #[derive(Default)]
    struct RecordingAttestor(
        std::sync::Mutex<Vec<(String, u64, Vec<u8>)>>,
        std::sync::Mutex<Vec<(String, u64, Vec<u8>)>>,
    );

    impl super::RunningAttestor for RecordingAttestor {
        fn record_running(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
            self.0
                .lock()
                .unwrap()
                .push((workload_id.to_string(), lease_id, payload));
        }

        fn record_notice(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
            self.1
                .lock()
                .unwrap()
                .push((workload_id.to_string(), lease_id, payload));
        }
    }

    /// An executor whose every deploy fails.
    struct FailingDeploys;

    #[async_trait]
    impl Executor for FailingDeploys {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            anyhow::bail!("docker is down")
        }
        async fn restart_kept(
            &self,
            _workload_id: &str,
            _consumer: [u8; 32],
        ) -> anyhow::Result<bool> {
            Ok(false)
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<crate::WorkloadStatus> {
            anyhow::bail!("not needed")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<crate::UsageSample> {
            anyhow::bail!("not needed")
        }
    }

    #[tokio::test]
    async fn a_pull_deploy_records_running_once_with_the_verified_commitment() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let attestor = Arc::new(RecordingAttestor::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler.with_attestor(attestor.clone());
        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.5, 256)))
            .await
            .expect("deploy must succeed");

        let recorded = attestor.0.lock().unwrap();
        assert_eq!(recorded.len(), 1, "one RUNNING for one deploy");
        assert_eq!(recorded[0].0, "tenant-wl-1");
        assert_eq!(recorded[0].1, 4294967303);
        let payload = String::from_utf8(recorded[0].2.clone()).unwrap();
        assert!(
            payload.contains("\"state\":\"RUNNING\"")
                && payload.contains("\"commitment_status\":\"verified\""),
            "{payload}"
        );
        // ADR-039 Amendment 5: the same deploy also names its planned stop, the
        // lease's own end block, once.
        let notices = attestor.1.lock().unwrap();
        assert_eq!(notices.len(), 1, "one LEASE_END notice for one deploy");
        assert_eq!(notices[0].0, "tenant-wl-1");
        assert_eq!(notices[0].1, 4294967303);
        assert_eq!(
            String::from_utf8(notices[0].2.clone()).unwrap(),
            r#"{"cause":"LEASE_END","layout":2,"planned_stop_block":5000,"state":"NOTICE"}"#
        );
    }

    #[tokio::test]
    async fn a_failed_pull_deploy_records_nothing() {
        let attestor = Arc::new(RecordingAttestor::default());
        let (handler, _dir) = handler(Arc::new(FailingDeploys), 0);
        let handler = handler.with_attestor(attestor.clone());
        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.5, 256)))
            .await
            .expect_err("the executor refused the deploy");
        assert!(
            attestor.0.lock().unwrap().is_empty(),
            "no RUNNING for a deploy that failed"
        );
    }

    #[tokio::test]
    async fn a_redelivery_over_a_local_record_writes_no_second_running() {
        // The executor persists the record of a deployed lease; this one is
        // planted the same way, as a restarted Agent would find it.
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let attestor = Arc::new(RecordingAttestor::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        handler
            .local_state
            .reserve_workload(
                &agent_core::local_state::WorkloadRecord {
                    tenant: None,
                    tenant_network: false,
                    volume_uuid: None,
                    tenant_key: None,
                    gpu_devices: Vec::new(),
                    workload_id: "tenant-wl-1".to_string(),
                    lease_id: "4294967303".to_string(),
                    image: "docker.io/library/nginx:latest".to_string(),
                    spec_hash: [0x42; 32],
                    container_id: Some("container-pull-1".to_string()),
                    vm_handle: None,
                    runtime: agent_core::local_state::WorkloadRuntime::Container,
                    phase: agent_core::local_state::WorkloadPhase::Running,
                    egress_mbps: 0,
                    rate_limited: false,
                    lease_end: Some(17_000_003_600),
                    first_lease_end: None,
                    volume_mounts: Vec::new(),
                    security_group_rules: None,
                    security_groups_applied: false,
                    verified_deploy: None,
                    chain: None,
                },
                8,
            )
            .expect("plant the running record");
        let handler = handler.with_attestor(attestor.clone());
        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.5, 256)))
            .await
            .expect("a redelivery over the local record");
        assert!(
            attestor.0.lock().unwrap().is_empty(),
            "a deploy over an existing record writes no RUNNING"
        );

        // The customer's key was replaced since the workload started: it is not refused.
        let spec = spec_bytes("tenant-wl-1", 1.5, 256);
        let mut request = DeployRequest::decode(&spec[SPEC_SALT_LEN..]).expect("decode");
        request.tenant_public_key = agent_core::composite::CompositeKeyPair::generate(
            agent_core::composite::ParamSet::Composite65,
        )
        .expect("key")
        .public_key();
        let mut keyed = spec[..SPEC_SALT_LEN].to_vec();
        keyed.append(&mut request.encode_to_vec());
        handler
            .on_verified_spec(verified(keyed))
            .await
            .expect("a running workload keeps its key");
    }

    #[tokio::test]
    async fn a_retry_after_a_failed_first_deploy_still_records_running() {
        // The failed first deploy left a record with no container. The retry's
        // container is new to the record, so its RUNNING is written.
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let attestor = Arc::new(RecordingAttestor::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        handler
            .local_state
            .reserve_workload(
                &agent_core::local_state::WorkloadRecord {
                    tenant: None,
                    tenant_network: false,
                    volume_uuid: None,
                    tenant_key: None,
                    gpu_devices: Vec::new(),
                    workload_id: "tenant-wl-1".to_string(),
                    lease_id: "4294967303".to_string(),
                    image: "docker.io/library/nginx:latest".to_string(),
                    spec_hash: [0x42; 32],
                    container_id: None,
                    vm_handle: None,
                    runtime: agent_core::local_state::WorkloadRuntime::Container,
                    phase: agent_core::local_state::WorkloadPhase::Failed,
                    egress_mbps: 0,
                    rate_limited: false,
                    lease_end: Some(17_000_003_600),
                    first_lease_end: None,
                    volume_mounts: Vec::new(),
                    security_group_rules: None,
                    security_groups_applied: false,
                    verified_deploy: None,
                    chain: None,
                },
                8,
            )
            .expect("plant the failed record");
        let handler = handler.with_attestor(attestor.clone());
        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.5, 256)))
            .await
            .expect("the retry deploys");
        assert_eq!(
            attestor.0.lock().unwrap().len(),
            1,
            "the deploy that ran writes its RUNNING"
        );
    }

    #[tokio::test]
    async fn with_no_attestor_a_pull_deploy_succeeds_and_writes_nothing() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-1", 1.5, 256)))
            .await
            .expect("deploy must succeed with the switch off");
        assert_eq!(executor.deploys.lock().unwrap().len(), 1);
    }

    /// Records what the function branch registers.
    #[derive(Default)]
    struct RecordingRegistry {
        registered: std::sync::Mutex<
            Vec<(
                u64,
                agent_core::invocation_service::FunctionDeclaration,
                u64,
            )>,
        >,
    }

    impl agent_core::invocation_service::FunctionRegistry for RecordingRegistry {
        fn register(
            &self,
            lease_id: u64,
            declaration: &agent_core::invocation_service::FunctionDeclaration,
            lease_end_unix: u64,
        ) -> Result<(), String> {
            self.registered
                .lock()
                .unwrap()
                .push((lease_id, declaration.clone(), lease_end_unix));
            Ok(())
        }

        fn mark_live(&self, _lease_id: u64, _now_unix: u64) {}
    }

    fn function_spec(digest: &str, memory_mb: u32, max_duration_ms: u64) -> Vec<u8> {
        let request = DeployRequest {
            workload_id: "fn-1".to_string(),
            function: Some(crate::proto::FunctionSpec {
                image_digest: digest.to_string(),
                memory_mb,
                max_duration_ms,
            }),
            ..Default::default()
        };
        let mut out = vec![0xa5u8; SPEC_SALT_LEN];
        out.extend_from_slice(&request.encode_to_vec());
        out
    }

    fn pinned(digest_hex: char) -> String {
        format!(
            "registry.example/fn@sha256:{}",
            digest_hex.to_string().repeat(64)
        )
    }

    #[tokio::test]
    async fn a_function_spec_registers_and_is_never_deployed_as_a_workload() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler
            .with_functions(Arc::clone(&registry) as Arc<_>)
            .with_delivered_caps(DeliveredCaps {
                max_count: 4,
                max_memory_mb: 4096,
            });

        handler
            .on_verified_spec(verified(function_spec(&pinned('a'), 256, 0)))
            .await
            .expect("a valid function spec registers under both caps");

        assert!(
            executor.deploys.lock().unwrap().is_empty(),
            "no workload deploy"
        );
        let registered = registry.registered.lock().unwrap();
        assert_eq!(registered.len(), 1);
        assert_eq!(registered[0].0, 4294967303);
        assert_eq!(registered[0].1.memory_mb, 256);
        assert_eq!(registered[0].1.max_duration_ms, 0);
        // lease_end = chain_now + (5000 - 100) × 3000 ms, in whole seconds.
        assert_eq!(
            registered[0].2,
            1_700_000_000 + 4900 * BLOCK_TIME_MILLIS / 1000
        );
    }

    /// The delivered-function cap by count: a delivery past it is refused before it
    /// is stored or registered.
    #[tokio::test]
    async fn delivered_functions_are_capped_by_count() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler
            .with_functions(Arc::clone(&registry) as Arc<_>)
            .with_delivered_caps(DeliveredCaps {
                max_count: 1,
                max_memory_mb: 4096,
            });
        handler
            .on_verified_spec(verified_on(1, function_spec(&pinned('a'), 128, 0)))
            .await
            .expect("the first function fits the cap");
        let err = handler
            .on_verified_spec(verified_on(2, function_spec(&pinned('b'), 128, 0)))
            .await
            .expect_err("the second is over the count cap");
        assert!(err.to_string().contains("cap of 1"), "{err}");
        assert_eq!(
            registry.registered.lock().unwrap().len(),
            1,
            "nothing is registered past the cap"
        );
    }

    /// The delivered-function cap by total memory: a function that would take the
    /// total over the cap, or that is over it alone, is refused.
    #[tokio::test]
    async fn delivered_functions_are_capped_by_total_memory() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler
            .with_functions(Arc::clone(&registry) as Arc<_>)
            .with_delivered_caps(DeliveredCaps {
                max_count: 10,
                max_memory_mb: 1200,
            });
        // Each function counts 4 slots (PER_FUNCTION_CONCURRENCY): 256 MB is 1024 MB.
        handler
            .on_verified_spec(verified_on(1, function_spec(&pinned('a'), 256, 0)))
            .await
            .expect("256 MB x 4 slots fits 1200 MB");
        let err = handler
            .on_verified_spec(verified_on(2, function_spec(&pinned('b'), 128, 0)))
            .await
            .expect_err("1024 + 512 is over 1200 MB");
        assert!(err.to_string().contains("over its cap of 1200"), "{err}");
        let alone = handler
            .on_verified_spec(verified_on(3, function_spec(&pinned('c'), 400, 0)))
            .await
            .expect_err("one function over the total cap is refused by itself");
        assert!(
            alone.to_string().contains("over its cap of 1200"),
            "{alone}"
        );
        assert_eq!(registry.registered.lock().unwrap().len(), 1);
    }

    /// FC2, the lease half: a function's four slots must fit the memory the lease committed.
    /// 256 MB x 4 = 1024 MB is over a 512 MB commitment, so it is refused.
    #[tokio::test]
    async fn a_function_needs_all_its_slots_committed_on_chain() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler
            .with_functions(Arc::clone(&registry) as Arc<_>)
            .with_delivered_caps(DeliveredCaps {
                max_count: 4,
                max_memory_mb: 4096,
            });
        let mut short = verified_on(1, function_spec(&pinned('a'), 256, 0));
        short.scheduled.ram = 512;
        let err = handler
            .on_verified_spec(short)
            .await
            .expect_err("256 MB x 4 slots is over a 512 MB commitment");
        assert!(err.to_string().contains("x 4 slots"), "{err}");
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    /// FC1: a delivered function is refused when either cap is unset, even with no other
    /// function and a reserved function configured elsewhere.
    #[tokio::test]
    async fn a_delivered_function_is_refused_without_both_caps() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler.with_functions(Arc::clone(&registry) as Arc<_>);
        let err = handler
            .on_verified_spec(verified_on(1, function_spec(&pinned('a'), 128, 0)))
            .await
            .expect_err("no caps: refused");
        assert!(err.to_string().contains("need both"), "{err}");
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    /// A lease that ends frees its share: the sweep removes its stored record, and the
    /// next delivery then fits the cap.
    #[tokio::test]
    async fn the_share_of_an_ended_lease_is_free_again() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler = handler
            .with_functions(Arc::clone(&registry) as Arc<_>)
            .with_delivered_caps(DeliveredCaps {
                max_count: 1,
                max_memory_mb: 4096,
            });
        handler
            .on_verified_spec(verified_on(1, function_spec(&pinned('a'), 128, 0)))
            .await
            .expect("the first fits");
        assert!(handler
            .on_verified_spec(verified_on(2, function_spec(&pinned('b'), 128, 0)))
            .await
            .is_err());
        handler
            .local_state
            .remove_function(1)
            .expect("the sweep removes the ended lease's record");
        handler
            .on_verified_spec(verified_on(2, function_spec(&pinned('b'), 128, 0)))
            .await
            .expect("the freed share admits the next function");
    }

    #[tokio::test]
    async fn a_function_confirmed_on_chain_without_its_stored_record_is_refused() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        // Confirmation 7: the chain says this lease was already confirmed.
        let (handler, _dir) = handler(Arc::clone(&executor), 7);
        let handler = handler.with_functions(Arc::clone(&registry) as Arc<_>);
        let err = handler
            .on_verified_spec(verified(function_spec(&pinned('f'), 256, 0)))
            .await
            .expect_err("a confirmed lease with no stored function is refused");
        assert!(err.to_string().contains("no stored function"), "{err}");
        assert!(registry.registered.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_invalid_or_unsupported_function_block_is_refused_and_nothing_registers() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let registry = Arc::new(RecordingRegistry::default());
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let with = handler.with_functions(Arc::clone(&registry) as Arc<_>);

        // A tag is not an image pin (ADR-061 §3).
        assert!(with
            .on_verified_spec(verified(function_spec(
                "registry.example/fn:latest",
                256,
                0
            )))
            .await
            .is_err());
        // Memory above the on-chain commitment (512 MB in the fixture).
        assert!(with
            .on_verified_spec(verified(function_spec(&pinned('b'), 1024, 0)))
            .await
            .is_err());
        // Memory above the Agent's own cap.
        assert!(with
            .on_verified_spec(verified(function_spec(&pinned('c'), 513, 0)))
            .await
            .is_err());
        // A duration above the 300 s cap.
        assert!(with
            .on_verified_spec(verified(function_spec(&pinned('d'), 256, 300_001)))
            .await
            .is_err());

        assert!(registry.registered.lock().unwrap().is_empty());
        assert!(executor.deploys.lock().unwrap().is_empty());

        // Without functions enabled the block is refused, never run as a workload.
        let (plain, _dir2) = handler_plain(Arc::clone(&executor));
        assert!(plain
            .on_verified_spec(verified(function_spec(&pinned('e'), 256, 0)))
            .await
            .is_err());
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    /// ADR-077 field 17: a fixed answer from the layers, and the digests it was asked for.
    struct PrepareDouble {
        answer: Result<String, DeployRefusal>,
        asked: std::sync::Mutex<Vec<String>>,
        released: std::sync::Mutex<Vec<(u64, bool)>>,
        abandoned: std::sync::Mutex<Vec<u64>>,
    }

    #[async_trait]
    impl ImageLayersPrepare for PrepareDouble {
        async fn prepare(
            &self,
            _tenant: agent_core::TenantAccount,
            _lease_id: u64,
            manifest_digest: &str,
        ) -> Result<String, DeployRefusal> {
            self.asked.lock().unwrap().push(manifest_digest.to_string());
            self.answer.clone()
        }

        async fn deploy_refused(
            &self,
            _tenant: agent_core::TenantAccount,
            lease_id: u64,
            final_reason: Option<String>,
        ) {
            self.released
                .lock()
                .unwrap()
                .push((lease_id, final_reason.is_some()));
        }

        async fn abandoned(&self, lease_id: u64) {
            self.abandoned.lock().unwrap().push(lease_id);
        }
    }

    fn layers_spec(image: &str, manifest_digest: &str) -> Vec<u8> {
        let request = DeployRequest {
            workload_id: "tenant-wl-il".to_string(),
            image: image.to_string(),
            image_layers: Some(crate::proto::ImageLayers {
                manifest_digest: manifest_digest.to_string(),
            }),
            ..Default::default()
        };
        let mut out = vec![0x5au8; SPEC_SALT_LEN];
        out.extend_from_slice(&request.encode_to_vec());
        out
    }

    #[tokio::test]
    async fn an_ordinary_spec_with_layers_deploys_the_mirror_reference_it_was_given() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let image = format!("registry.example/app@{digest}");
        let mirror = format!("127.0.0.1:5055/app@{digest}");
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Ok(mirror.clone()),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare.clone());
        let handler: &dyn VerifiedSpecHandler = &handler;
        handler
            .on_verified_spec(verified(layers_spec(&image, &digest)))
            .await
            .expect("the layers are there");
        assert_eq!(*prepare.asked.lock().unwrap(), vec![digest.clone()]);
        // IL7: a deployed lease keeps its layers; the hook only forgets its prepared state.
        assert!(
            prepare.released.lock().unwrap().is_empty(),
            "a deployed lease gives nothing back"
        );
        let deploys = executor.deploys.lock().unwrap();
        assert_eq!(deploys.len(), 1);
        assert_eq!(deploys[0].image, mirror);
    }

    #[tokio::test]
    async fn an_ordinary_spec_with_layers_is_refused_while_the_source_is_off() {
        let digest = format!("sha256:{}", "b".repeat(64));
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let refused = handler
            .on_verified_spec(verified(layers_spec(
                &format!("registry.example/app@{digest}"),
                &digest,
            )))
            .await
            .expect_err("the source is off");
        assert!(refused.to_string().contains("source is off"), "{refused}");
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    fn mixed_layers_spec(digest: &str, function: bool, database: bool) -> Vec<u8> {
        let request = DeployRequest {
            workload_id: "tenant-wl-il31".to_string(),
            image: format!("registry.example/app@{digest}"),
            image_layers: Some(crate::proto::ImageLayers {
                manifest_digest: digest.to_string(),
            }),
            function: function.then(Default::default),
            database: database.then(Default::default),
            ..Default::default()
        };
        let mut spec = vec![0x5au8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());
        spec
    }

    /// DP18: a database block whose only sub-field is one the block does not define is refused
    /// by name, before the database gate reads the block. Raw wire bytes: the spec's payload is the
    /// request (workload id, image) then field 19 holding just field 14 = 1.
    #[tokio::test]
    async fn dp18_a_database_block_with_an_undefined_sub_field_is_refused_by_name() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let request = DeployRequest {
            workload_id: "tenant-wl-dp18".to_string(),
            image: format!("registry.example/app@sha256:{}", "e".repeat(64)),
            ..Default::default()
        };
        let mut payload = request.encode_to_vec();
        // tag 19 wire 2 (0x9a 0x01), length 2, then field 14 varint 1 (0x70 0x01).
        payload.extend_from_slice(&[0x9a, 0x01, 0x02, 0x70, 0x01]);
        let mut spec = vec![0x5au8; SPEC_SALT_LEN];
        spec.extend_from_slice(&payload);
        let refused = handler
            .on_verified_spec(verified(spec))
            .await
            .expect_err("an undefined sub-field is refused");
        assert!(refused.reason().contains("field 14"), "{refused}");
        assert!(refused.reason().contains("database block"), "{refused}");
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn il31_layers_with_a_function_block_are_refused_before_the_layers_are_read() {
        let digest = format!("sha256:{}", "e".repeat(64));
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Ok("127.0.0.1:5055/app@x".to_string()),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare.clone());
        let handler: &dyn VerifiedSpecHandler = &handler;
        let refused = handler
            .on_verified_spec(verified(mixed_layers_spec(&digest, true, false)))
            .await
            .expect_err("the mix is refused");
        assert!(
            refused.reason().contains("this mix is refused"),
            "{refused}"
        );
        assert!(refused.reason().contains("field 18"), "{refused}");
        assert!(
            prepare.asked.lock().unwrap().is_empty(),
            "the layers are not read"
        );
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn il31_layers_with_a_database_block_are_refused_before_the_layers_are_read() {
        let digest = format!("sha256:{}", "e".repeat(64));
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Ok("127.0.0.1:5055/app@x".to_string()),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare.clone());
        let handler: &dyn VerifiedSpecHandler = &handler;
        let refused = handler
            .on_verified_spec(verified(mixed_layers_spec(&digest, false, true)))
            .await
            .expect_err("the mix is refused");
        assert!(
            refused.reason().contains("this mix is refused"),
            "{refused}"
        );
        assert!(refused.reason().contains("field 19"), "{refused}");
        assert!(
            prepare.asked.lock().unwrap().is_empty(),
            "the layers are not read"
        );
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_spec_with_volumes_and_a_function_block_is_refused() {
        let request = DeployRequest {
            workload_id: "tenant-wl-vol".to_string(),
            image: "registry.example/app@sha256:abc".to_string(),
            function: Some(Default::default()),
            volumes: vec![crate::proto::VolumeAttachment {
                volume_id: "33333333-3333-3333-3333-333333333333".to_string(),
                mount_path: "/data".to_string(),
                read_only: false,
            }],
            ..Default::default()
        };
        let mut spec = vec![0x5au8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let refused = handler
            .on_verified_spec(verified(spec))
            .await
            .expect_err("the volumes would not be mounted");
        assert!(
            refused.reason().contains("not mounted in a function"),
            "{refused}"
        );
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn layers_for_a_different_digest_than_the_image_are_refused_before_any_fetch() {
        let digest = format!("sha256:{}", "c".repeat(64));
        let other = format!("sha256:{}", "d".repeat(64));
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Ok("127.0.0.1:5055/app@x".to_string()),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare.clone());
        let handler: &dyn VerifiedSpecHandler = &handler;
        let refused = handler
            .on_verified_spec(verified(layers_spec(
                &format!("registry.example/app@{digest}"),
                &other,
            )))
            .await
            .expect_err("the digests differ");
        assert!(refused.to_string().contains("not pinned"), "{refused}");
        assert!(prepare.asked.lock().unwrap().is_empty());
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn layers_not_here_yet_leave_the_deploy_for_a_later_try() {
        let digest = format!("sha256:{}", "e".repeat(64));
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Err(DeployRefusal::Later(
                "the image layers are not here yet, tried again".to_string(),
            )),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let refused = handler
            .on_verified_spec(verified(layers_spec(
                &format!("registry.example/app@{digest}"),
                &digest,
            )))
            .await
            .expect_err("not yet");
        assert!(refused.to_string().contains("not here yet"), "{refused}");
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    /// IL11: a deploy refused before any record leaves the prepared layers for the next try; a
    /// refusal of the request itself is final and gives them back.
    #[tokio::test]
    async fn il11_a_refused_deploy_keeps_the_layers_unless_the_request_is_refused_for_good() {
        let digest = format!("sha256:{}", "a".repeat(64));
        for (for_good, expected) in [(false, false), (true, true)] {
            let executor = Arc::new(FailingExecutor { for_good });
            let (handler, _dir) = handler(executor, 0);
            let prepare = Arc::new(PrepareDouble {
                answer: Ok("127.0.0.1:5055/app@x".to_string()),
                asked: std::sync::Mutex::new(Vec::new()),
                released: std::sync::Mutex::new(Vec::new()),
                abandoned: std::sync::Mutex::new(Vec::new()),
            });
            let handler = handler.with_image_layers(prepare.clone());
            let handler: &dyn VerifiedSpecHandler = &handler;
            let refused = handler
                .on_verified_spec(verified(layers_spec(
                    &format!("registry.example/app@{digest}"),
                    &digest,
                )))
                .await;
            assert!(refused.is_err());
            assert_eq!(
                *prepare.released.lock().unwrap(),
                vec![(4294967303, expected)]
            );
        }
    }

    #[tokio::test]
    async fn il7_an_abandoned_lease_with_no_record_gives_its_layers_back() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Ok("127.0.0.1:5055/app@x".to_string()),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare.clone());
        handler.on_abandoned(77).await;
        assert_eq!(*prepare.abandoned.lock().unwrap(), vec![77]);
        // Without the layers source there is nothing to give back.
        let (plain, _dir2) = self::handler(Arc::clone(&executor), 0);
        plain.on_abandoned(77).await;
    }

    #[tokio::test]
    async fn il13_an_abandoned_function_lease_keeps_its_layers() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Ok("127.0.0.1:5055/app@x".to_string()),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare.clone());
        handler
            .local_state
            .store_function(&agent_core::local_state::StoredFunction {
                lease_id: 78,
                image_digest: format!("sha256:{}", "a".repeat(64)),
                memory_mb: 128,
                max_duration_ms: 1000,
                lease_end_unix: u64::MAX,
            })
            .unwrap();
        handler.on_abandoned(78).await;
        assert!(prepare.abandoned.lock().unwrap().is_empty());
        handler.on_abandoned(79).await;
        assert_eq!(*prepare.abandoned.lock().unwrap(), vec![79]);
    }

    #[tokio::test]
    async fn il7_a_spec_refused_by_the_checks_never_reaches_the_layers() {
        let digest = format!("sha256:{}", "f".repeat(64));
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let prepare = Arc::new(PrepareDouble {
            answer: Ok("127.0.0.1:5055/app@x".to_string()),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
            abandoned: std::sync::Mutex::new(Vec::new()),
        });
        let handler = handler.with_image_layers(prepare.clone());
        let handler: &dyn VerifiedSpecHandler = &handler;
        // A memory limit above the on-chain commitment: refused by the check, before any fetch.
        let request = DeployRequest {
            workload_id: "tenant-wl-il7".to_string(),
            image: format!("registry.example/app@{digest}"),
            image_layers: Some(crate::proto::ImageLayers {
                manifest_digest: digest.clone(),
            }),
            limits: Some(crate::proto::ResourceLimits {
                cpu_cores: 1.0,
                memory_mb: 1 << 40,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut spec = vec![0x5au8; SPEC_SALT_LEN];
        spec.extend_from_slice(&request.encode_to_vec());
        assert!(handler.on_verified_spec(verified(spec)).await.is_err());
        assert!(
            prepare.asked.lock().unwrap().is_empty(),
            "no fetch before the checks pass"
        );
        assert!(prepare.released.lock().unwrap().is_empty());
        assert!(executor.deploys.lock().unwrap().is_empty());
    }

    fn handler_plain(executor: Arc<RecordingExecutor>) -> (SpecDeliveryHandler, tempfile::TempDir) {
        handler(executor, 0)
    }

    #[tokio::test]
    async fn a_spec_with_secrets_reaches_the_executor_and_a_bad_set_does_not() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let state = Arc::clone(&handler.local_state);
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
        assert!(
            error.to_string().contains("secrets are refused"),
            "got: {error}"
        );
        assert!(!error.to_string().contains("CANARY-VALUE-123"));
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
        // It cannot be restarted, but its record can be compared with its lease.
        let kept = state.kept_commitment("tenant-wl-s", "4294967303");
        assert_eq!(kept.expect("read"), Some([0x33; 32]));
    }

    #[tokio::test]
    async fn an_ordinary_workload_may_use_a_file_named_server_key() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        let request = DeployRequest {
            workload_id: "tenant-wl-server-key".to_string(),
            image: "docker.io/library/nginx:latest".to_string(),
            secrets: vec![SecretFile {
                name: "server.key".into(),
                value: b"tls".to_vec(),
            }],
            ..Default::default()
        };
        let mut out = vec![0xa5u8; SPEC_SALT_LEN];
        out.extend_from_slice(&request.encode_to_vec());
        handler
            .on_verified_spec(verified(out))
            .await
            .expect("an ordinary workload with server.key deploys");
        let deploys = executor.deploys.lock().unwrap();
        assert_eq!(deploys[0].secrets.len(), 1);
        assert_eq!(deploys[0].secrets[0].name, "server.key");
    }

    #[tokio::test]
    async fn limits_above_the_on_chain_commitment_are_refused() {
        let executor = Arc::new(RecordingExecutor {
            deploys: std::sync::Mutex::new(Vec::new()),
        });
        let (handler, _dir) = handler(Arc::clone(&executor), 0);
        let handler: &dyn VerifiedSpecHandler = &handler;
        // This test is about workload limits against a 512 MB commitment, not the function
        // slots: the shared helper commits 4096 MB for functions, so set 512 here.
        let verified = |spec: Vec<u8>| {
            let mut v = verified(spec);
            v.scheduled.ram = 512;
            v
        };

        // 3 cores = 3000 millicores > the committed 2000.
        let error = handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-2", 3.0, 256)))
            .await
            .expect_err("over-commitment must refuse");
        assert!(error.to_string().contains("millicores"), "got: {error}");
        // RAM over the committed record.
        let error = handler
            .on_verified_spec(verified(spec_bytes("tenant-wl-2", 1.0, 1024)))
            .await
            .expect_err("over-commitment must refuse");
        assert!(error.to_string().contains("memory_mb"), "got: {error}");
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
        assert!(
            error.to_string().contains("confirmed on chain"),
            "got: {error}"
        );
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
        assert!(error.to_string().contains("salt prefix"), "got: {error}");
        // Salt + garbage payload: not a DeployRequest.
        let mut bad = vec![0xa5u8; SPEC_SALT_LEN];
        bad.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        let error = handler
            .on_verified_spec(verified(bad))
            .await
            .expect_err("garbage payload must refuse");
        assert!(error.to_string().contains("DeployRequest"), "got: {error}");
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
        assert!(error.to_string().contains("workload_id"), "got: {error}");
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
mod tenant_key_tests {
    use super::{verify_tenant_key, verify_tenant_key_in_force};
    use agent_core::composite::{CompositeKeyPair, ParamSet};

    #[test]
    fn a_spec_under_the_key_in_force_is_accepted() {
        let pair = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let key = pair.public_key();
        let consumer = [0x22u8; 32];
        let signer: [u8; 32] = key[..32].try_into().unwrap();
        assert_eq!(
            verify_tenant_key_in_force(&key, &consumer, &signer).unwrap(),
            key
        );
    }

    #[test]
    fn a_spec_ordered_before_a_key_change_is_refused_with_its_own_reason() {
        // The account's own key carried the spec; the consumer has since rotated to another key.
        let pair = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let key = pair.public_key();
        let consumer: [u8; 32] = key[..32].try_into().unwrap();
        let new_key = [0x99u8; 32];
        let err = verify_tenant_key_in_force(&key, &consumer, &new_key).unwrap_err();
        assert!(
            err.contains("replaced after this spec was ordered"),
            "{err}"
        );
    }

    #[test]
    fn a_spec_under_neither_the_account_nor_the_key_in_force_is_refused() {
        let pair = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let err =
            verify_tenant_key_in_force(&pair.public_key(), &[1u8; 32], &[2u8; 32]).unwrap_err();
        assert!(err.contains("not the key in force"), "{err}");
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused_in_force_too() {
        let err = verify_tenant_key_in_force(&[1u8; 40], &[0u8; 32], &[0u8; 32]).unwrap_err();
        assert!(err.contains("not a composite public key"), "{err}");
    }

    #[test]
    fn a_composite_key_whose_ed25519_half_is_the_consumer_is_accepted() {
        let pair = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let key = pair.public_key();
        let consumer: [u8; 32] = key[..32].try_into().unwrap();
        assert_eq!(verify_tenant_key(&key, &consumer).unwrap(), key);
    }

    #[test]
    fn a_key_for_another_account_is_refused() {
        let pair = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let other = [9u8; 32];
        let err = verify_tenant_key(&pair.public_key(), &other).unwrap_err();
        assert!(
            err.to_string().contains("not the lease consumer account"),
            "{err}"
        );
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        let err = verify_tenant_key(&[1u8; 40], &[0u8; 32]).unwrap_err();
        assert!(
            err.to_string().contains("not a composite public key"),
            "{err}"
        );
    }
}

/// ADR-052 amendment 2, stage 1: report-only is off unless the provider sets it to "true".
fn image_signature_report_enabled() -> bool {
    std::env::var("OPENINFRA_AGENT_IMAGE_SIGNATURE_REPORT")
        .map(|value| value.trim() == "true")
        .unwrap_or(false)
}

/// The most signatures one spec's report checks. The rest are counted in the line, not checked.
const MAX_REPORTED_SIGNATURES: usize = 4;

/// The digest of a pinned reference and whether it has the only accepted form,
/// `name@sha256:<64 lowercase hex>` with one `@`. Nothing else of the reference is ever logged: it is the
/// tenant's text, and no check has read it yet.
fn report_digest(image: &str) -> Option<&str> {
    let (name, digest) = image.split_once('@')?;
    (!name.is_empty() && agent_core::image_signature::image_digest_bytes(digest).is_ok())
        .then_some(digest)
}

/// Logs one line on what the carried signatures say about the image's digest. Report only: nothing here
/// refuses the spec, and the work and the line are bounded whatever the spec carries.
fn report_carried_signatures(lease_id: u64, request: &DeployRequest) {
    let carried = request.image_signatures.len();
    let Some(digest) = report_digest(&request.image) else {
        info!(
            lease_id,
            carried, "image signatures (report only): the image is not pinned by one digest, nothing is checked"
        );
        return;
    };
    let checked: Vec<(&[u8], &[u8])> = request
        .image_signatures
        .iter()
        .take(MAX_REPORTED_SIGNATURES)
        .map(|sig| {
            (
                sig.publisher_public_key.as_slice(),
                sig.signature.as_slice(),
            )
        })
        .collect();
    let mut outcomes: Vec<String> =
        agent_core::image_signature::report_signatures(digest, &checked)
            .into_iter()
            .zip(&checked)
            .map(|(outcome, (key, _))| {
                let signer = agent_core::composite::short_id_of_bytes(key);
                format!("{} by {}", outcome.label(), hex::encode(&signer[..8]))
            })
            .collect();
    if outcomes.is_empty() {
        outcomes.push("unsigned (the spec carries none)".to_string());
    }
    info!(
        lease_id,
        digest,
        carried,
        outcomes = outcomes.join("; "),
        "image signatures (report only, ADR-052 amendment 2): this refuses nothing; \"valid\" means the signature matches the key attached to it, it is not a check of who signed"
    );
}

/// ADR-052 amendment 2, stage 2: enforcement is off unless the provider sets it to "true". Off, a
/// spec with a signer policy is refused before any pull, and report-only changes nothing about it.
fn image_signature_enforce_enabled() -> bool {
    std::env::var("OPENINFRA_AGENT_IMAGE_SIGNATURE_ENFORCE")
        .map(|value| value.trim() == "true")
        .unwrap_or(false)
}

/// The refusal of a policy where amendment 2 does not cover the image: databases, VMs and the push path.
pub(crate) const SIGNATURE_REASON_KIND: &str =
    "image signatures are not checked for this kind of workload";

/// The three refusal reasons of amendment 2, in the order an enforcing Agent tells them apart.
const SIGNATURE_REASON_NONE: &str = "the spec requires an image signature and carries none";
const SIGNATURE_REASON_NOT_NAMED: &str = "no signature is by a signer the spec names";
const SIGNATURE_REASON_NOT_VALID: &str =
    "the signature of a named signer is missing or does not verify for this digest";

/// ADR-052 amendment 2, stage 2: checks a spec's signer policy before any pull and before the
/// payment. A policy is never report-only: a provider that does not enforce refuses it. Without a
/// policy the spec runs as today.
fn enforce_signer_policy(request: &DeployRequest, enforcing: bool) -> Result<(), DeployRefusal> {
    use crate::proto::image_signer_policy::Mode;
    let refuse = |reason: &str| Err(DeployRefusal::from(reason.to_string()));
    let Some(policy) = request.image_signer_policy.as_ref() else {
        return Ok(());
    };
    // A VM boots its disk image, and `image` is ignored for it: a signature over `image` would say
    // nothing about what runs.
    if request.database.is_some()
        || request.vm.is_some()
        || request.runtime == crate::proto::Runtime::Vm as i32
    {
        return refuse(SIGNATURE_REASON_KIND);
    }
    if !enforcing {
        return refuse("this provider does not check image signatures");
    }
    let is_any = policy.mode == Mode::Any as i32;
    let is_all = policy.mode == Mode::All as i32;
    if !is_any && !is_all {
        return refuse("the signer policy's mode is not any or all");
    }
    let ids = &policy.signer_key_ids;
    if ids.is_empty() || ids.len() > MAX_REPORTED_SIGNATURES {
        return refuse("the signer policy must name one to four signers");
    }
    for (index, id) in ids.iter().enumerate() {
        if id.len() != 32 {
            return refuse("a signer key id in the policy is not 32 bytes");
        }
        if ids[..index].contains(id) {
            return refuse("the signer policy names a signer twice");
        }
    }
    if request.image_signatures.len() > MAX_REPORTED_SIGNATURES {
        return refuse("with a signer policy, a spec carries at most four signatures");
    }
    // The image that will run: a function runs its block's image, never `image`.
    let image = match request.function.as_ref() {
        Some(function) => &function.image_digest,
        None => &request.image,
    };
    let Some(digest) = report_digest(image) else {
        return refuse(
            "the image is not pinned by one digest, so its signatures cannot be checked",
        );
    };
    if request.image_signatures.is_empty() {
        return refuse(SIGNATURE_REASON_NONE);
    }
    // A signature by a key the policy does not name is ignored, in both modes.
    let named: Vec<(Vec<u8>, &[u8], &[u8])> = request
        .image_signatures
        .iter()
        .map(|sig| {
            let key_id = agent_core::composite::short_id_of_bytes(&sig.publisher_public_key);
            (
                key_id.to_vec(),
                sig.publisher_public_key.as_slice(),
                sig.signature.as_slice(),
            )
        })
        .filter(|(key_id, _, _)| ids.iter().any(|id| id.as_slice() == key_id.as_slice()))
        .collect();
    if named.is_empty() {
        return refuse(SIGNATURE_REASON_NOT_NAMED);
    }
    let verified_for = |id: &Vec<u8>| {
        named.iter().any(|(key_id, key, signature)| {
            key_id.as_slice() == id.as_slice()
                && agent_core::image_signature::verify_image_signature(key, digest, signature)
                    .is_ok()
        })
    };
    let satisfied = if is_any {
        ids.iter().any(verified_for)
    } else {
        ids.iter().all(verified_for)
    };
    if satisfied {
        Ok(())
    } else {
        refuse(SIGNATURE_REASON_NOT_VALID)
    }
}

#[cfg(test)]
mod signer_policy_tests {
    use super::*;
    use crate::proto::image_signer_policy::Mode;
    use crate::proto::{ImageSignature, ImageSignerPolicy};
    use agent_core::composite::{CompositeKeyPair, ParamSet};
    use agent_core::image_signature::sign_image_digest;

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER_DIGEST: &str =
        "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).expect("generate key")
    }

    fn signed_by(key: &CompositeKeyPair, digest: &str) -> ImageSignature {
        ImageSignature {
            publisher_public_key: key.public_key(),
            signature: sign_image_digest(key, digest).expect("sign"),
        }
    }

    fn key_id(key: &CompositeKeyPair) -> Vec<u8> {
        agent_core::composite::short_id_of_bytes(&key.public_key()).to_vec()
    }

    fn policy(mode: Mode, ids: Vec<Vec<u8>>) -> ImageSignerPolicy {
        ImageSignerPolicy {
            mode: mode as i32,
            signer_key_ids: ids,
        }
    }

    fn request(
        policy: Option<ImageSignerPolicy>,
        signatures: Vec<ImageSignature>,
    ) -> DeployRequest {
        DeployRequest {
            image: format!("registry.example/app@{DIGEST}"),
            image_signatures: signatures,
            image_signer_policy: policy,
            ..Default::default()
        }
    }

    fn refusal(request: &DeployRequest, enforcing: bool) -> Option<String> {
        enforce_signer_policy(request, enforcing)
            .err()
            .map(|refusal| refusal.to_string())
    }

    #[test]
    fn a_spec_without_a_policy_is_never_refused() {
        assert_eq!(refusal(&request(None, vec![]), true), None);
        assert_eq!(refusal(&request(None, vec![]), false), None);
    }

    #[test]
    fn a_provider_that_does_not_enforce_refuses_any_policy() {
        let signer = key();
        let req = request(
            Some(policy(Mode::Any, vec![key_id(&signer)])),
            vec![signed_by(&signer, DIGEST)],
        );
        assert!(refusal(&req, false)
            .expect("refused")
            .contains("this provider does not check image signatures"));
    }

    #[test]
    fn a_valid_signature_by_a_named_signer_passes_in_both_modes() {
        let (a, b) = (key(), key());
        let ids = vec![key_id(&a), key_id(&b)];
        let any = request(
            Some(policy(Mode::Any, ids.clone())),
            vec![signed_by(&a, DIGEST)],
        );
        assert_eq!(refusal(&any, true), None);
        let all = request(
            Some(policy(Mode::All, ids)),
            vec![signed_by(&a, DIGEST), signed_by(&b, DIGEST)],
        );
        assert_eq!(refusal(&all, true), None);
    }

    #[test]
    fn no_signature_is_the_first_reason() {
        let signer = key();
        let req = request(Some(policy(Mode::Any, vec![key_id(&signer)])), vec![]);
        assert_eq!(refusal(&req, true).as_deref(), Some(SIGNATURE_REASON_NONE));
    }

    #[test]
    fn only_another_key_is_the_second_reason() {
        let (named, other) = (key(), key());
        let req = request(
            Some(policy(Mode::Any, vec![key_id(&named)])),
            vec![signed_by(&other, DIGEST)],
        );
        assert_eq!(
            refusal(&req, true).as_deref(),
            Some(SIGNATURE_REASON_NOT_NAMED)
        );
    }

    #[test]
    fn a_signature_for_another_digest_is_the_third_reason_and_the_right_key_passes() {
        let signer = key();
        let bad = request(
            Some(policy(Mode::Any, vec![key_id(&signer)])),
            vec![signed_by(&signer, OTHER_DIGEST)],
        );
        assert_eq!(
            refusal(&bad, true).as_deref(),
            Some(SIGNATURE_REASON_NOT_VALID)
        );
        let good = request(
            Some(policy(Mode::Any, vec![key_id(&signer)])),
            vec![signed_by(&signer, DIGEST)],
        );
        assert_eq!(refusal(&good, true), None);
    }

    #[test]
    fn all_needs_every_named_signer() {
        let (a, b) = (key(), key());
        let req = request(
            Some(policy(Mode::All, vec![key_id(&a), key_id(&b)])),
            vec![signed_by(&a, DIGEST)],
        );
        assert_eq!(
            refusal(&req, true).as_deref(),
            Some(SIGNATURE_REASON_NOT_VALID)
        );
    }

    #[test]
    fn a_bad_signature_does_not_hide_a_good_one() {
        let (a, other) = (key(), key());
        let req = request(
            Some(policy(Mode::Any, vec![key_id(&a)])),
            vec![signed_by(&other, DIGEST), signed_by(&a, DIGEST)],
        );
        assert_eq!(refusal(&req, true), None);
    }

    #[test]
    fn malformed_policies_and_too_many_signatures_are_refused() {
        let signer = key();
        let unknown_mode = request(
            Some(ImageSignerPolicy {
                mode: 0,
                signer_key_ids: vec![key_id(&signer)],
            }),
            vec![signed_by(&signer, DIGEST)],
        );
        assert!(refusal(&unknown_mode, true)
            .expect("refused")
            .contains("not any or all"));
        let short_id = request(
            Some(policy(Mode::Any, vec![vec![1, 2, 3]])),
            vec![signed_by(&signer, DIGEST)],
        );
        assert!(refusal(&short_id, true)
            .expect("refused")
            .contains("not 32 bytes"));
        let empty = request(
            Some(policy(Mode::Any, vec![])),
            vec![signed_by(&signer, DIGEST)],
        );
        assert!(refusal(&empty, true)
            .expect("refused")
            .contains("one to four"));
        let five: Vec<ImageSignature> = (0..5).map(|_| signed_by(&signer, DIGEST)).collect();
        let many = request(Some(policy(Mode::Any, vec![key_id(&signer)])), five);
        assert!(refusal(&many, true)
            .expect("refused")
            .contains("at most four"));
    }

    #[test]
    fn a_database_spec_with_a_policy_is_refused_as_an_unchecked_kind() {
        let signer = key();
        let mut req = request(
            Some(policy(Mode::Any, vec![key_id(&signer)])),
            vec![signed_by(&signer, DIGEST)],
        );
        req.database = Some(Default::default());
        assert!(refusal(&req, true)
            .expect("refused")
            .contains("not checked for this kind of workload"));
    }

    #[test]
    fn a_vm_spec_with_a_policy_is_refused_even_when_its_ignored_image_is_signed() {
        let signer = key();
        let signed = request(
            Some(policy(Mode::Any, vec![key_id(&signer)])),
            vec![signed_by(&signer, DIGEST)],
        );
        let mut by_runtime = signed.clone();
        by_runtime.runtime = crate::proto::Runtime::Vm as i32;
        let mut by_block = signed;
        by_block.vm = Some(Default::default());
        for req in [by_runtime, by_block] {
            assert_eq!(refusal(&req, true).as_deref(), Some(SIGNATURE_REASON_KIND));
        }
    }

    #[test]
    fn a_function_is_checked_on_the_image_it_runs() {
        let signer = key();
        let mut req = request(
            Some(policy(Mode::Any, vec![key_id(&signer)])),
            vec![signed_by(&signer, DIGEST)],
        );
        req.function = Some(crate::proto::FunctionSpec {
            image_digest: format!("registry.example/fn@{OTHER_DIGEST}"),
            ..Default::default()
        });
        assert_eq!(
            refusal(&req, true).as_deref(),
            Some(SIGNATURE_REASON_NOT_VALID),
            "a signature over `image` says nothing about the function's image"
        );
        req.image_signatures = vec![signed_by(&signer, OTHER_DIGEST)];
        assert_eq!(refusal(&req, true), None);
    }

    #[test]
    fn a_spec_with_a_policy_passes_the_field_check_and_reaches_the_policy() {
        use prost::Message;
        let signer = key();
        let req = request(
            Some(policy(Mode::Any, vec![key_id(&signer)])),
            vec![signed_by(&signer, DIGEST)],
        );
        let mut spec = vec![0u8; SPEC_SALT_LEN];
        spec.extend_from_slice(&req.encode_to_vec());
        assert_eq!(
            agent_chain::codec::admit_spec_fields(
                &spec,
                agent_chain::delivery::SUPPORTED_DEPLOY_FIELDS
            ),
            Ok(())
        );
    }
}

#[cfg(test)]
mod image_signature_report_tests {
    use super::*;
    use crate::proto::ImageSignature;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn logged(image: String, image_signatures: Vec<ImageSignature>) -> String {
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let request = DeployRequest {
            image,
            image_signatures,
            ..Default::default()
        };
        tracing::subscriber::with_default(subscriber, || report_carried_signatures(7, &request));
        let out = lines.0.lock().unwrap().clone();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_report_is_one_short_line_whatever_the_spec_carries() {
        let pin = format!("sha256:{}", "a".repeat(64));
        for image in [
            format!("{}@{pin}", "a".repeat(100_000)),
            format!("x\n2026-01-01T00:00:00Z  INFO a forged line\x1b[2J@{pin}"),
            format!("a@{pin}@{pin}"),
            format!("a@sha256:{}", "A".repeat(64)),
            format!("a@{pin}\nforged"),
            "nginx:1".to_string(),
            String::new(),
        ] {
            let out = logged(image, vec![ImageSignature::default(); 50_000]);
            assert_eq!(out.lines().count(), 1, "{out}");
            assert!(out.len() < 1_200, "{} bytes", out.len());
            assert!(!out.contains("forged"), "{out}");
            assert!(out.contains("carried=50000"), "{out}");
        }
    }
}
