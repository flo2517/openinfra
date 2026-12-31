// clippy::result_large_err fires against tonic::include_proto!'s generated
// trait method signatures below (every RPC handler returns
// Result<Response<T>, tonic::Status>) -- tonic::Status is a dependency
// type this crate has no control over, not something in this codebase to
// shrink or box; the lint newly started firing here on a clippy 1.98
// toolchain bump (CI floats `stable`, see .github/workflows/ci.yml) with
// no code change on our side. Crate-level, not per-function, since every
// RPC handler trips it identically for the same external-type reason.
#![allow(clippy::result_large_err)]

pub mod openinfra {
    pub mod shared {
        pub mod v1 {
            tonic::include_proto!("openinfra.shared.v1");
        }
    }
    pub mod agent {
        pub mod v1 {
            tonic::include_proto!("openinfra.agent.v1");
        }
    }
    pub mod functions {
        pub mod v1 {
            tonic::include_proto!("openinfra.functions.v1");
        }
    }
    pub mod controlplane {
        pub mod v1 {
            tonic::include_proto!("openinfra.controlplane.v1");
        }
    }
}

pub mod attestation_payload;
pub mod escrowwatch;
pub mod functions;
pub mod functionsweep;
pub mod leaseclock;
pub mod providerevents;
pub mod secrets;
pub mod specdelivery;
pub mod tenant_call;
pub mod tenant_envelope;
pub mod termend;

pub use openinfra::agent::v1 as proto;

use crate::openinfra::shared::v1::MeteringSummary;
use crate::proto::*;
use agent_chain::metering::{Statement, MAX_METERING_PERIOD_SECONDS, METERING_SCHEMA_VERSION};
use agent_chain::payout::read_metering_floor;
use agent_chain::submit::ConfirmationSubmitter;
use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::UsageTotals;
use agent_core::{
    disconnect::DisconnectState,
    identity::IdentityManager,
    local_state::{docker_volume_name, LocalState, LocalStateError},
    AgentConfig, ChainMode, PortalKeys, PortalRight,
};
use agent_inventory::InventoryManager;
use async_trait::async_trait;
use prost::Message as _;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{error, info, warn};

/// The Control Plane takes "not found" for a workload that is stopped, so only a
/// record that does not exist is answered that way.
fn not_pinned() -> Status {
    Status::permission_denied("this caller is not a pinned Portal")
}

fn record_read_error(error: LocalStateError) -> Status {
    match error {
        LocalStateError::WorkloadNotFound(_) => Status::not_found("workload not found"),
        error => Status::internal(error.to_string()),
    }
}

/// A deployment the Agent cannot start now (its image pull limits are full). Nothing was reserved,
/// written or sent to Docker, so the same request can be sent again as it is.
#[derive(Debug)]
pub struct BusyRefusal(pub String);

impl std::fmt::Display for BusyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BusyRefusal {}

/// A counted end of an image pull on this provider: the place is given up here (CP28 (c)). The answer carries
/// `gave_up`, so the Control Plane ends the attempt without another try here.
#[derive(Debug)]
pub struct GaveUpRefusal(pub String);

impl std::fmt::Display for GaveUpRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GaveUpRefusal {}

/// The answer to a deployment that the Agent refused for a reason other than busy. CP28 (c): a counted end sets
/// `gave_up` (by its type, never by its text), so the Control Plane ends the attempt here; any other refusal keeps
/// the retry it had.
fn refusal_response(error: &anyhow::Error) -> DeployResponse {
    DeployResponse {
        success: false,
        container_id: "".to_string(),
        error: error.to_string(),
        gave_up: error.is::<GaveUpRefusal>(),
    }
}

fn executor_status_error(error: anyhow::Error) -> Status {
    if matches!(
        error.downcast_ref::<LocalStateError>(),
        Some(LocalStateError::WorkloadNotFound(_))
    ) {
        return Status::not_found(error.to_string());
    }
    // A deployment the Agent cannot start now is sent as ResourceExhausted, so the Control Plane
    // can wait for it without counting an attempt.
    if let Some(BusyRefusal(reason)) = error.downcast_ref::<BusyRefusal>() {
        return Status::resource_exhausted(reason.clone());
    }
    Status::internal(format!("Executor error: {error:?}"))
}

const CHALLENGE_DOMAIN: &[u8] = b"openinfra-availability-proof-v1\0";
const MAX_CHALLENGE_ID: usize = 128;
const MAX_CHALLENGE_PAYLOAD: usize = 4096;

// ADR-015 §1/§3: MeasureBandwidth's domain-separated signing constant and
// its payload-size bound. Reuses MAX_CHALLENGE_ID's convention for
// probe_id (same shape of field, same reasoning) but gets its own, much
// larger, payload bound -- MAX_CHALLENGE_PAYLOAD (4096 bytes) exists to
// bound a liveness/correctness proof-of-work input, not to produce a
// meaningful throughput timing signal. 8 MiB is large enough to time
// meaningfully even on a fast link (~7ms at 10 Gbps) and long enough to
// resolve realistic slower tiers (~640ms at 100 Mbps) without either
// flooding a slow link for an unreasonable duration or bounding the
// Agent's per-request memory/CPU cost any more loosely than every other
// Agent RPC already is bounded.
const BANDWIDTH_PROBE_DOMAIN: &[u8] = b"openinfra-bandwidth-probe-v1\0";
// pub: agent-cli's server setup needs this value too, to raise tonic's
// default 4 MiB gRPC message-size limit (which would otherwise reject
// this RPC's whole premise) -- see main.rs's ProviderAgentServiceServer
// construction. Keeping one definition, referenced from both places,
// instead of a second hard-coded number that could silently drift from
// this one.
pub const MAX_BANDWIDTH_PROBE_BYTES: usize = 8 * 1024 * 1024;

// ADR-015 §3: a per-caller rate limit scoped to just this RPC, so a
// validator (malicious or buggy) cannot use repeated MAX_BANDWIDTH_
// PROBE_BYTES-sized probes as a bandwidth-exhaustion vector against a
// provider it does not like. A plain fixed-window counter (see
// BandwidthRateLimiter below), not a token bucket -- this is an MVP abuse
// bound, not a QoS system, and the codebase's other MVP-shortcut rate
// limiters (e.g. control-plane/internal/ratelimit) are similarly simple.
// 10 calls/minute per caller is generous enough that the Network
// Validator's tick-driven retry loop (control-plane/internal/
// networkvalidator/run.go, ~3s poll interval, retries a failed submit_
// evidence on the next tick) is not throttled under ordinary transient
// chain-RPC failures, while still tightly bounding one caller's
// worst-case sustained traffic to a provider.
const BANDWIDTH_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const BANDWIDTH_RATE_LIMIT_MAX_CALLS: u32 = 10;

/// ADR-050 stage 1: composite signature context of metering evidence; must
/// equal the Control Plane's metering.CompositeContext.
const METERING_COMPOSITE_CONTEXT: &str = "openinfra/metering/v1";

// ADR-044 §3 / issue #228: the two additive `bytes` fields on the
// proto-generated DeployRequest (+48 bytes) push CmdDeploy's size
// difference over the second-largest variant past clippy's default
// 200-byte large_enum_variant threshold. The size is imposed by the
// generated prost struct: the two byte fields cannot be boxed there
// without touching generated code, and boxing the whole request in the
// variant instead would change every construction and read site -- an
// invasive restructure deliberately out of scope for that slice. The
// payload is bounded by the Control Plane's own gRPC message limits and
// these events are short-lived, in-process values, so the enum's memory
// overhead is acceptable.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum AgentEvent {
    CmdDeploy {
        request: DeployRequest,
        // The typed error is kept (not a string) so a busy refusal reaches the RPC as its own status.
        responder: oneshot::Sender<anyhow::Result<String>>,
    },
    CmdStop {
        workload_id: String,
        responder: oneshot::Sender<Result<(), String>>,
    },
    CmdChallenge(SolveChallengeRequest),
    StateChanged {
        workload_id: String,
        state: String,
    },
}

pub struct WorkloadStatus {
    pub state: i32,
    pub details: String,
}

/// One workload's bounded usage sample for a single metering period,
/// returned by `Executor::usage_summary` (ADR-029 §6 / issue #20).
///
/// `lease_id`/`sequence`/`period_start`/`period_end` are real, sourced
/// from the Agent's own durable local state
/// (`agent_core::local_state::LocalState::next_metering_period`) -- not
/// stubs.
///
/// The six counters are totals since the lease began (ADR-029 Amendment 1),
/// kept beside the cursor. CPU and RAM of containers grow with the metered
/// usage (ADR-078); nothing adds to the others yet, so they stay at zero
/// unless recovered from the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageSample {
    pub lease_id: String,
    pub sequence: u64,
    pub period_start: u64,
    pub period_end: u64,
    pub cpu_core_seconds: u64,
    pub ram_mb_seconds: u64,
    pub storage_gb_seconds: u64,
    pub network_egress_mb: u64,
    pub network_ingress_mb: u64,
    pub gpu_seconds: u64,
    /// True on the last statement of a stopped workload (ADR-029 Amendment
    /// 1): the chain accepts it only on the closing settlement call.
    pub final_statement: bool,
}

/// The rest of a deployment whose place has been taken (see `Executor::begin_deploy`).
pub type DeployFinish =
    std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<String>> + Send>>;

#[async_trait]
pub trait Executor: Send + Sync {
    /// Takes the deployment's place, then returns the rest of it, so the caller can take its next
    /// event before a slow step (an image pull) finishes. A caller that waits for this before it
    /// handles the next event keeps the order of one workload's events. The default takes no place
    /// early: the whole deploy is the returned future.
    async fn begin_deploy(self: Arc<Self>, req: DeployRequest) -> DeployFinish
    where
        Self: 'static,
    {
        Box::pin(async move { self.deploy(req).await })
    }
    async fn deploy(&self, req: DeployRequest) -> anyhow::Result<String>;
    /// `deploy` for a request whose tenant the Agent verified itself
    /// (`VerifiedSpec::tenant`). The default ignores the tenant, so the
    /// workload is treated like any other.
    async fn deploy_for_tenant(
        &self,
        req: DeployRequest,
        _tenant: agent_core::TenantAccount,
    ) -> anyhow::Result<String> {
        self.deploy(req).await
    }
    /// ADR-058: records the managed database's container as the tenant workload's own container, so the
    /// lease's consumers find the one that runs. The default refuses: an executor that cannot record it
    /// cannot take a database spec.
    async fn attach_managed_container(
        &self,
        _req: &DeployRequest,
        _tenant: agent_core::TenantAccount,
        _container_id: &str,
    ) -> anyhow::Result<()> {
        anyhow::bail!("this executor cannot record a managed database container")
    }
    /// The executor's own request checks, run before any layer is fetched for the request (IL11).
    /// The default accepts it.
    async fn check_deploy(&self, _req: &DeployRequest) -> anyhow::Result<()> {
        Ok(())
    }
    /// Whether a deploy error is a refusal of the request itself, which another try will not
    /// change (IL11). The default says no.
    fn refused_for_good(&self, _error: &anyhow::Error) -> bool {
        false
    }
    /// Starts again the kept container of a failed workload whose tenant is
    /// `consumer`. The caller has checked the finalized lease. Returns whether
    /// it started one.
    async fn restart_kept(&self, _workload_id: &str, _consumer: [u8; 32]) -> anyhow::Result<bool> {
        Ok(false)
    }
    async fn stop(&self, workload_id: &str) -> anyhow::Result<()>;
    /// The lease of a workload that has no record here, as its container says.
    /// The default knows none.
    async fn unrecorded_lease(&self, _workload_id: &str) -> anyhow::Result<Option<String>> {
        Ok(None)
    }
    /// Whether a container of this workload exists, with or without a record.
    async fn has_container(&self, _workload_id: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
    /// Whether the volume of this `volume_id` exists on the host.
    async fn has_volume(&self, _volume_id: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
    /// `stop` for a lease whose term is over. A workload that runs is first
    /// marked, so that its signed STOPPED entry is written once the finalized
    /// chain shows the end (ADR-039 Amendment 7). The default marks nothing.
    async fn stop_at_term(&self, workload_id: &str) -> anyhow::Result<()> {
        self.stop(workload_id).await
    }
    async fn get_status(&self, workload_id: &str) -> anyhow::Result<WorkloadStatus>;
    /// `now`/`max_period_seconds` are passed down rather than read
    /// internally so the caller (agent-api's `get_usage_summary` RPC
    /// handler) owns the wall-clock read and the governed bound,
    /// keeping this trait's implementors (real or test doubles)
    /// deterministic given their inputs.
    async fn usage_summary(
        &self,
        workload_id: &str,
        now: u64,
        max_period_seconds: u64,
    ) -> anyhow::Result<UsageSample>;
    /// ADR-034 §6/§7 / issue #171: securely deletes the Docker named
    /// volume backing a Cinder block volume identified by `volume_id`
    /// (the Control Plane's `cinder_volumes.volume_id`, not any
    /// container/workload id). Idempotent: deleting a volume this Agent
    /// never actually created is success, not an error (see
    /// `agent.proto`'s `DeleteVolumeRequest` doc comment). Default
    /// implementation errs unsupported, so a test double or a
    /// VM-execution-only `Executor` is not forced to implement Cinder
    /// support it never exercises (ADR-034 §5: VM boot disks and Cinder
    /// volumes are deliberately separate mechanisms) -- `DockerExecutor`
    /// overrides this for real.
    async fn delete_volume(&self, _volume_id: &str) -> anyhow::Result<()> {
        anyhow::bail!("this executor does not support Cinder volumes")
    }
    /// Stops a workload for good and keeps its container and its volumes: they
    /// go at the lease's end or the tenant's stop. For a disputed lease, and
    /// for a deployment the Control Plane gave up on. Returns whether it was
    /// stopped now: not when it was over already, nor when a stop is under way.
    async fn stop_keeping_volumes(&self, _workload_id: &str) -> anyhow::Result<bool> {
        anyhow::bail!("this executor cannot stop a workload and keep its data")
    }
    /// Makes a stopped, failed or lost workload final, before its lease is
    /// closed (ADR-029 Amendment 1): nothing may run it again. `true` once it
    /// is final, `false` when it still runs.
    async fn retire(&self, _workload_id: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
    /// Removes what a retired workload left, once its escrow is closed on
    /// chain.
    async fn remove_retired(&self, _workload_id: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

pub struct AgentGrpcServer {
    pub config: AgentConfig,
    pub event_bus: mpsc::Sender<AgentEvent>,
    pub identity_manager: Arc<dyn IdentityManager>,
    pub inventory_manager: Arc<InventoryManager>,
    pub executor: Arc<dyn Executor>,
    pub bandwidth_rate_limiter: BandwidthRateLimiter,
    /// ADR-028 §1/§2: shared with agent-cli's background heartbeat task.
    /// `deploy()` below consults this before enqueueing any new work; the
    /// heartbeat task is the only writer (`record_success`/
    /// `record_failure`).
    pub disconnect_state: DisconnectState,
    /// Issue #228 Phase A slice 2 (design §3.1): the chain verifier
    /// `deploy` consults between the disconnect gate and the event bus when
    /// `chain_mode = verify` -- the four pre-deploy checks (ADR-044 §3) run
    /// strictly before the executor. `None` when `chain_mode = off`:
    /// today's behaviour exactly (ADR-044 §8's release-N posture, required
    /// test 9).
    pub chain: Option<Arc<dyn ChainVerifier>>,
    /// The provider-signed confirmation queue (design §4.1): enqueued on
    /// deploy success when `chain_mode = verify`; `None` when off. Paired
    /// with `chain` by agent-cli (both built from the same verifier).
    pub confirmations: Option<Arc<ConfirmationSubmitter>>,
    /// ADR-028's durable `lease_id -> container` mapping (agent-core's
    /// LocalState): check 4 (no_foreign_confirmation, design §3.3) reads it
    /// to tell this Agent's own deployments from foreign ones. The executor
    /// writes it (before `deploy` returns); the server only reads.
    pub local_state: Arc<LocalState>,
    /// ADR-039 Amendment 1 (issue #339): signs and submits this Agent's deploy and stop
    /// attestations. `None` when the Agent has not joined (no provider id), so
    /// nothing is attested.
    pub provider_events: Option<Arc<providerevents::ProviderEventEmitter>>,
    /// How many Portal keys are pinned now. With several, a stop names its
    /// lease. `None` counts as one.
    pub pinned_portals: Option<Arc<dyn Fn() -> PortalKeys + Send + Sync>>,
}

/// Sentinel key for a MeasureBandwidth caller this handler could not
/// identify via its mTLS certificate (peer_certs() returned nothing, or
/// its leaf certificate isn't a parseable Ed25519 certificate). Every
/// unidentifiable caller shares this one bucket, so it still gets rate
/// limited rather than bypassing the limiter entirely -- not a claim that
/// this is any real caller's identity (an all-zero byte string is not a
/// valid Ed25519 public key any real handshake would present).
const UNKNOWN_CALLER: [u8; 32] = [0u8; 32];

/// Per-caller rate limiter for MeasureBandwidth (ADR-015 §3), keyed by
/// the caller's raw 32-byte Ed25519 public key extracted from its mTLS
/// leaf certificate (`caller_public_key`) -- the same identity agent-cli's
/// `mtls.rs` allowlist verifier already establishes trust on (ADR-013
/// §3), reused here purely as a rate-limiting key, not as a second trust
/// decision. A plain fixed window per caller: bounded, simple, and
/// sufficient for this MVP's "cap one caller's worst-case sustained
/// traffic" goal -- see the constants' doc comments for the exact
/// numbers and reasoning.
#[derive(Default)]
pub struct BandwidthRateLimiter {
    windows: Mutex<HashMap<[u8; 32], (u32, Instant)>>,
}

impl BandwidthRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true and records one call if `key` is still under budget
    /// for the current window; false (and records nothing) once the
    /// window's budget is exhausted. A stale window (its start is older
    /// than BANDWIDTH_RATE_LIMIT_WINDOW) resets rather than accumulating
    /// forever.
    fn allow(&self, key: [u8; 32]) -> bool {
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let entry = windows.entry(key).or_insert((0, now));
        if now.duration_since(entry.1) >= BANDWIDTH_RATE_LIMIT_WINDOW {
            *entry = (0, now);
        }
        if entry.0 >= BANDWIDTH_RATE_LIMIT_MAX_CALLS {
            return false;
        }
        entry.0 += 1;
        true
    }
}

/// Extracts the calling client's raw 32-byte Ed25519 public key from the
/// leaf certificate of its mTLS connection, for use as
/// `BandwidthRateLimiter`'s per-caller key. `None` when no peer
/// certificate is available at all -- e.g. this crate exercised outside
/// a real TLS connection (a unit test), or (defense in depth) built
/// without tonic's "tls" feature active in this compilation unit; the
/// caller falls back to the shared `UNKNOWN_CALLER` bucket rather than
/// skipping rate limiting entirely. This does not perform authorization:
/// by the time any Agent RPC handler runs, the mTLS layer (ADR-013 §3)
/// has already decided whether to accept the connection at all.
fn caller_public_key<T>(request: &Request<T>) -> [u8; 32] {
    request
        .peer_certs()
        .and_then(|certs| certs.first().map(|cert| cert.as_ref().to_vec()))
        .and_then(|der| extract_ed25519_raw_public_key(&der))
        .unwrap_or(UNKNOWN_CALLER)
}

/// Parses `der` as an X.509 certificate and returns its raw 32-byte
/// Ed25519 SubjectPublicKeyInfo, or `None` if it isn't a parseable
/// Ed25519 certificate. Byte-for-byte the same approach as agent-cli's
/// `mtls::extract_ed25519_raw_public_key` (duplicated rather than
/// shared -- agent-api cannot depend on agent-cli).
fn extract_ed25519_raw_public_key(der: &[u8]) -> Option<[u8; 32]> {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).ok()?;
    let spki = certificate.public_key();
    if spki.algorithm.algorithm != x509_parser::oid_registry::OID_SIG_ED25519 {
        return None;
    }
    <[u8; 32]>::try_from(spki.subject_public_key.data.as_ref()).ok()
}

/// Builds the exact byte sequence signed for a MeasureBandwidth response
/// (ADR-015 §4), deliberately mirroring `solve_challenge`'s existing
/// signing convention -- a domain constant, then fields in a documented,
/// unambiguous order -- rather than inventing a second, differently
/// shaped construction:
///
/// ```text
/// BANDWIDTH_PROBE_DOMAIN
///   ++ be_u32(len(probe_id)) ++ probe_id
///   ++ upload_payload_hash                       (32 bytes, fixed width: SHA256 output)
///   ++ be_u32(len(download_payload)) ++ download_payload
///   ++ be_u32(server_processing_ms)               (4 bytes, fixed width)
/// ```
///
/// `probe_id` and `download_payload` are variable-length and each get an
/// explicit big-endian u32 length prefix (matching how `solve_challenge`
/// frames `challenge_id`); `upload_payload_hash` is always exactly 32
/// bytes (SHA256's fixed output size) so it needs no length prefix to
/// stay unambiguous; `server_processing_ms` is already a fixed-width u32.
fn bandwidth_signed_bytes(
    probe_id: &str,
    upload_payload_hash: &[u8],
    download_payload: &[u8],
    server_processing_ms: u32,
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        BANDWIDTH_PROBE_DOMAIN.len()
            + 4
            + probe_id.len()
            + upload_payload_hash.len()
            + 4
            + download_payload.len()
            + 4,
    );
    signed.extend_from_slice(BANDWIDTH_PROBE_DOMAIN);
    signed.extend_from_slice(&(probe_id.len() as u32).to_be_bytes());
    signed.extend_from_slice(probe_id.as_bytes());
    signed.extend_from_slice(upload_payload_hash);
    signed.extend_from_slice(&(download_payload.len() as u32).to_be_bytes());
    signed.extend_from_slice(download_payload);
    signed.extend_from_slice(&server_processing_ms.to_be_bytes());
    signed
}

/// The bytes signed (and hashed into `evidence_hash`) for a
/// `GetUsageSummary` response (ADR-029 §6, issue #20). The layout is
/// [`agent_chain::metering`]'s, shared with the Agent's own closing call.
fn metering_signed_bytes(genesis_hash: &[u8; 32], summary: &MeteringSummary) -> Vec<u8> {
    Statement {
        genesis_hash,
        workload_id: &summary.workload_id,
        lease_id: &summary.lease_id,
        sequence: summary.sequence,
        period_start: summary.period_start,
        period_end: summary.period_end,
        schema_version: summary.metering_schema_version,
        totals: UsageTotals {
            cpu_core_seconds: summary.cpu_core_seconds,
            ram_mb_seconds: summary.ram_mb_seconds,
            storage_gb_seconds: summary.storage_gb_seconds,
            network_egress_mb: summary.network_egress_mb,
            network_ingress_mb: summary.network_ingress_mb,
            gpu_seconds: summary.gpu_seconds,
        },
        final_statement: summary.final_statement,
    }
    .signed_bytes()
}

/// The genesis hash an Agent that follows no chain (`chain_mode: off`) signs
/// its statements with. No chain takes them.
const NO_CHAIN: [u8; 32] = [0; 32];

/// Bound on the chain read of one usage summary; the Control Plane gives the
/// whole call 10 s.
const METERING_FLOOR_TIMEOUT: Duration = Duration::from_secs(3);

/// This Agent's gRPC service implementation.
impl AgentGrpcServer {
    /// ADR-064 Amendment 2: what the caller's pinned key may act on.
    fn portal_right<T>(&self, request: &Request<T>) -> PortalRight {
        match self.pinned_portals.as_ref() {
            Some(keys) => keys().right_of(&caller_public_key(request)),
            None => PortalRight::Any,
        }
    }

    /// The consumer account of a lease of this Agent. It never changes, so a
    /// kept one is used before the chain is read.
    async fn consumer_of_lease(&self, lease_id: &str) -> Result<[u8; 32], Status> {
        let failed =
            |error: LocalStateError| Status::internal(format!("local state failed: {error}"));
        if let Some(consumer) = self.local_state.lease_consumer(lease_id).map_err(failed)? {
            return Ok(consumer);
        }
        let not_ours = || Status::permission_denied("the chain has no such lease for this Agent");
        let id: u64 = lease_id.parse().map_err(|_| not_ours())?;
        let chain = self.chain.as_ref().ok_or_else(|| {
            Status::failed_precondition("this Agent has no chain to read the lease from")
        })?;
        let account = self.chain_account().await?;
        let timeout = Duration::from_secs(self.config.chain.verification_timeout_secs);
        let lease = tokio::time::timeout(timeout, chain.read_lease(id))
            .await
            .map_err(|_| Status::unavailable("reading the chain timed out"))?
            .map_err(|error| Status::unavailable(format!("could not read lease {id}: {error}")))?
            .filter(|lease| lease.provider == account)
            .ok_or_else(not_ours)?;
        self.local_state
            .note_lease_consumer(lease_id, lease.consumer)
            .map_err(failed)?;
        Ok(lease.consumer)
    }

    /// Refuses a workload held for another account, or with nothing that says
    /// whose it is. Returns whether anything of it is held here.
    async fn check_held_by(&self, account: [u8; 32], workload_id: &str) -> Result<bool, Status> {
        let internal = |error: String| Status::internal(error);
        let lease = match self.local_state.workload(workload_id) {
            Ok(record) if self.local_state.is_named(&record) => record.lease_id,
            Ok(_) => {
                return Err(Status::permission_denied(
                    "the workload is of another chain, and no Portal may act on it",
                ))
            }
            Err(LocalStateError::WorkloadNotFound(_)) => {
                if !self
                    .executor
                    .has_container(workload_id)
                    .await
                    .map_err(|error| internal(error.to_string()))?
                {
                    return Ok(false);
                }
                self.executor
                    .unrecorded_lease(workload_id)
                    .await
                    .map_err(|error| internal(error.to_string()))?
                    .unwrap_or_default()
            }
            Err(error) => return Err(internal(error.to_string())),
        };
        if self.consumer_of_lease(&lease).await? != account {
            return Err(Status::permission_denied(
                "the workload is held for another account",
            ));
        }
        Ok(true)
    }

    /// ADR-064 Amendment 2: a Portal reads only its account's workloads.
    async fn check_portal_read(&self, right: PortalRight, workload_id: &str) -> Result<(), Status> {
        match right {
            PortalRight::Any => Ok(()),
            PortalRight::Nobody => Err(not_pinned()),
            PortalRight::Account(account) => {
                if self.check_held_by(account, workload_id).await? {
                    Ok(())
                } else {
                    Err(Status::not_found("no such workload"))
                }
            }
        }
    }

    /// Whether this caller may stop the workload. `false`: nothing of it is
    /// held, and there is nothing to stop.
    async fn check_portal_stop(
        &self,
        right: PortalRight,
        workload_id: &str,
        lease_id: &str,
    ) -> Result<bool, Status> {
        let account = match right {
            PortalRight::Any => {
                self.check_stop_lease(workload_id, lease_id).await?;
                return Ok(true);
            }
            PortalRight::Account(account) => account,
            PortalRight::Nobody => return Err(not_pinned()),
        };
        if lease_id.is_empty() {
            return Err(Status::failed_precondition(
                "name the workload's lease: this Agent serves several Portals",
            ));
        }
        self.check_stop_lease(workload_id, lease_id).await?;
        if self.consumer_of_lease(lease_id).await? != account {
            return Err(Status::permission_denied(
                "the lease is not one of this Portal's account",
            ));
        }
        // Marked before what is held is read: from here on no deployment under
        // this lease takes the workload.
        self.local_state
            .give_up_lease_workload(lease_id, workload_id)
            .map_err(|error| Status::internal(error.to_string()))?;
        self.check_held_by(account, workload_id).await
    }

    /// The executor mounts a volume only for the account it was made for.
    /// Keeps the account of this lease, and reads it for the records that
    /// mounted a volume of this request before it was kept. A chain that
    /// cannot be read asks the caller to try again.
    async fn note_consumers(
        &self,
        chain: &dyn ChainVerifier,
        req: &DeployRequest,
        consumer: [u8; 32],
        account: &[u8; 32],
    ) -> Result<(), Status> {
        let failed =
            |error: LocalStateError| Status::internal(format!("local state failed: {error}"));
        self.local_state
            .note_lease_consumer(&req.lease_id, consumer)
            .map_err(failed)?;
        let asked: Vec<String> = req
            .volumes
            .iter()
            .map(|volume| docker_volume_name(&volume.volume_id))
            .collect();
        if asked.is_empty() {
            return Ok(());
        }
        for record in self.local_state.workloads().map_err(failed)? {
            if record.tenant.is_some()
                || !self.local_state.is_named(&record)
                || !record
                    .volume_mounts
                    .iter()
                    .any(|used| asked.contains(&used.volume_name))
                || self
                    .local_state
                    .lease_consumer(&record.lease_id)
                    .map_err(failed)?
                    .is_some()
            {
                continue;
            }
            let Ok(lease_id) = record.lease_id.parse::<u64>() else {
                continue;
            };
            let lease = chain.read_lease(lease_id).await.map_err(|error| {
                Status::unavailable(format!("could not read lease {lease_id}: {error}"))
            })?;
            if let Some(lease) = lease.filter(|lease| lease.provider == *account) {
                self.local_state
                    .note_lease_consumer(&record.lease_id, lease.consumer)
                    .map_err(failed)?;
            }
        }
        Ok(())
    }

    /// A stop is made under the workload's lease (ADR-064: several Portals may
    /// serve one Agent). Another lease is refused, and so is none when several
    /// Portal keys are pinned. Checked before anything is given up.
    async fn check_stop_lease(&self, workload_id: &str, lease_id: &str) -> Result<(), Status> {
        if lease_id.is_empty() {
            if self
                .pinned_portals
                .as_ref()
                .is_some_and(|keys| keys().len() > 1)
            {
                return Err(Status::failed_precondition(
                    "name the workload's lease: this Agent serves several Portals",
                ));
            }
            return Ok(());
        }
        let held = match self.local_state.workload(workload_id) {
            Ok(record) => Some(record.lease_id),
            Err(LocalStateError::WorkloadNotFound(_)) => self
                .executor
                .unrecorded_lease(workload_id)
                .await
                .map_err(|error| Status::internal(error.to_string()))?,
            Err(error) => return Err(Status::internal(error.to_string())),
        };
        if held.is_some_and(|held| !held.is_empty() && held != lease_id) {
            return Err(Status::failed_precondition(
                "the workload is held under another lease",
            ));
        }
        Ok(())
    }

    /// The chain this Agent's metering statements are for.
    async fn metering_genesis_hash(&self) -> Result<[u8; 32], Status> {
        let Some(chain) = self.chain.as_ref() else {
            return Ok(NO_CHAIN);
        };
        tokio::time::timeout(METERING_FLOOR_TIMEOUT, chain.signing_genesis_hash())
            .await
            .map_err(|_| Status::unavailable("reading the chain's genesis hash timed out"))?
            .map_err(|error| {
                Status::unavailable(format!("could not read the chain's genesis hash: {error}"))
            })
    }

    /// ADR-029 Amendment 1: an Agent that lost its state starts the lease's
    /// totals from what the chain has settled. Without the read the statement
    /// goes out as it is: the chain refuses a lower total, and the next call
    /// reads again.
    async fn recover_metering_floor(&self, workload_id: &str) {
        let Some(chain) = self.chain.as_ref() else {
            return;
        };
        let Ok(record) = self.local_state.workload(workload_id) else {
            return;
        };
        let Ok(lease_id) = record.lease_id.parse::<u64>() else {
            return;
        };
        let read = async {
            let account = self
                .chain_account()
                .await
                .map_err(|status| status.message().to_string())?;
            read_metering_floor(&**chain, &account, lease_id)
                .await
                .map_err(|error| error.to_string())
        };
        let floor = match tokio::time::timeout(METERING_FLOOR_TIMEOUT, read).await {
            Ok(Ok(Some(floor))) => floor,
            Ok(Ok(None)) => return,
            Ok(Err(error)) => {
                warn!(workload_id, %error, "could not read the settled usage totals");
                return;
            }
            Err(_) => {
                warn!(workload_id, "reading the settled usage totals timed out");
                return;
            }
        };
        if let Err(error) =
            self.local_state
                .raise_metering_floor(workload_id, &record.lease_id, floor)
        {
            warn!(workload_id, %error, "could not store the settled usage totals");
        }
    }

    /// ADR-044 Amendment 8: with `chain_mode: off` no new workload starts here.
    /// Only the provider's own Agent activates a lease, and one in `off` never
    /// does. A workload this Agent already runs is not new: its deployment may be
    /// sent again, and gets the same answer as before the switch to `off`.
    fn check_takes_new_work(&self, req: &DeployRequest) -> Result<(), Status> {
        if self.config.chain.chain_mode != ChainMode::Off {
            return Ok(());
        }
        let records = self
            .local_state
            .workloads_for_lease(&req.lease_id)
            .map_err(|error| Status::internal(format!("local state read failed: {error}")))?;
        if records
            .iter()
            .any(|record| record.workload_id == req.workload_id && record.phase.consumes_capacity())
        {
            return Ok(());
        }
        warn!(
            lease_id = %req.lease_id,
            workload_id = %req.workload_id,
            "deploy refused: chain_mode is off, so this Agent would never activate the lease; set \
             chain.chain_mode to pull and chain.chain_spec_path in config.yaml, then restart it"
        );
        Err(Status::failed_precondition(format!(
            "chain_mode_off (lease_id={}, workload_id={}): this Agent runs with chain_mode off and \
             takes no new workload, because it could not activate the lease. Its operator sets \
             chain.chain_mode to pull and chain.chain_spec_path in config.yaml, then restarts it",
            req.lease_id, req.workload_id
        )))
    }

    /// The provider's minimum terms (`[chain.payment]`), for a workload not
    /// yet started. Unset lets every verified deploy through.
    async fn check_payment(&self, req: &DeployRequest) -> Result<(), Status> {
        let payment = self.config.chain.payment.as_ref();
        if payment.is_none() && self.config.chain.exhausted_stop_secs == 0 {
            return Ok(());
        }
        let refused = |reason: String| {
            warn!(
                lease_id = %req.lease_id,
                workload_id = %req.workload_id,
                %reason,
                "deploy refused: escrow terms"
            );
            Status::failed_precondition(format!(
                "escrow_terms (lease_id={}, workload_id={}): {reason}",
                req.lease_id, req.workload_id
            ))
        };
        let Some(chain) = self.chain.as_ref() else {
            return match payment {
                Some(_) => Err(refused("no chain to read the escrow from".into())),
                None => Ok(()),
            };
        };
        let records = self
            .local_state
            .workloads_for_lease(&req.lease_id)
            .map_err(|error| Status::internal(format!("local state read failed: {error}")))?;
        if records
            .iter()
            .any(|record| record.workload_id == req.workload_id && record.phase.consumes_capacity())
        {
            return Ok(());
        }
        let lease_id: u64 = match req.lease_id.parse() {
            Ok(lease_id) => lease_id,
            Err(_) if payment.is_none() => return Ok(()),
            Err(_) => return Err(refused("the lease id is not a chain lease id".into())),
        };
        let account = self.chain_account().await?;
        let budget = Duration::from_secs(self.config.chain.verification_timeout_secs);
        // A lease whose money ran out is not started again, also without terms.
        // What this Agent already measured counts. A chain that cannot be read
        // refuses nothing here.
        if self.config.chain.exhausted_stop_secs > 0 {
            let measured = self
                .local_state
                .metering_totals(&req.workload_id, &req.lease_id)
                .map_err(|error| Status::internal(format!("local state read failed: {error}")))?;
            let exhausted = agent_chain::terms::exhausted(&**chain, lease_id, &account, &measured);
            if matches!(tokio::time::timeout(budget, exhausted).await, Ok(Ok(true))) {
                return Err(refused("its escrow can pay nothing more".into()));
            }
        }
        let Some(settings) = payment else {
            return Ok(());
        };
        match tokio::time::timeout(
            budget,
            agent_chain::terms::check(&**chain, settings, lease_id, &account, &asked_limits(req)),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(refusal)) => Err(refused(refusal.to_string())),
            Err(_elapsed) => Err(refused("the chain did not answer in time".into())),
        }
    }

    /// This Agent's on-chain account: its Ed25519 identity public key
    /// (ADR-044 §1.2 -- the same 32-byte key the Control Plane bridge
    /// registered the provider under, so check 1 compares the lease's
    /// `provider` against the Agent's own identity).
    /// Whether nothing can run on this lease again: the workload is closed for
    /// good here, or the lease's term is over in finalized state. A chain that
    /// cannot be read says no. With `chain_mode = off` there is no chain to
    /// ask: only another running workload of the lease says no.
    async fn may_sign_final(&self, workload_id: &str, lease_id: &str) -> bool {
        // A final statement ends the lease under anything else running on it.
        let others_run = self
            .local_state
            .workloads_for_lease(lease_id)
            .map_or(true, |records| {
                records.iter().any(|record| {
                    record.workload_id != workload_id && record.phase.consumes_capacity()
                })
            });
        if others_run {
            return false;
        }
        let Some(chain) = self.chain.as_ref() else {
            return true;
        };
        if matches!(self.local_state.is_retired(workload_id), Ok(true)) {
            return true;
        }
        let Ok(lease_id) = lease_id.parse::<u64>() else {
            return false;
        };
        let read = async {
            let head = chain.finalized_head().await?;
            let lease = chain.read_lease(lease_id).await?;
            Ok::<_, agent_chain::verifier::ChainError>(lease.is_some_and(|lease| {
                use agent_chain::codec::LeaseState;
                matches!(lease.state, LeaseState::Completed | LeaseState::Expired)
                    || head.number >= u64::from(lease.end)
            }))
        };
        match tokio::time::timeout(METERING_FLOOR_TIMEOUT, read).await {
            Ok(Ok(over)) => over,
            _ => {
                warn!(
                    workload_id,
                    "could not read the lease; signing a partial statement"
                );
                false
            }
        }
    }

    async fn chain_account(&self) -> Result<[u8; 32], Status> {
        self.identity_manager
            .account()
            .await
            .map_err(|e| Status::internal(format!("Identity error: {:?}", e)))
    }
}

#[tonic::async_trait]
impl provider_agent_service_server::ProviderAgentService for AgentGrpcServer {
    async fn get_agent_info(
        &self,
        _: Request<GetAgentInfoRequest>,
    ) -> Result<Response<GetAgentInfoResponse>, Status> {
        info!("gRPC: GetAgentInfo requested");

        let public_key = self
            .identity_manager
            .get_public_key()
            .await
            .map_err(|e| Status::internal(format!("Identity error: {:?}", e)))?;

        Ok(Response::new(GetAgentInfoResponse {
            version: self.config.agent.agent_version.clone(),
            node_id: self.config.agent.id.clone().unwrap_or_default(),
            public_key,
            protocol_version: self.config.agent.protocol_version.clone(),
            capabilities: vec!["docker".to_string()],
            uptime_seconds: 0, // Uptime calculation could be added here
        }))
    }

    async fn health_check(
        &self,
        _: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        Ok(Response::new(HealthCheckResponse {
            healthy: true,
            status: "OK".to_string(),
        }))
    }

    async fn deploy(
        &self,
        request: Request<DeployRequest>,
    ) -> Result<Response<DeployResponse>, Status> {
        // ADR-077 F17-3: the push path skips the spec admission, so an image-layers
        // block is refused here outright until the mirror is wired.
        if request.get_ref().image_layers.is_some() {
            return Err(Status::failed_precondition(
                "image layers (field 17) are not supported by this Agent yet",
            ));
        }
        // ADR-052 amendment 2: the push path does not check image signatures, so it refuses a policy
        // rather than run the image unchecked.
        if request.get_ref().image_signer_policy.is_some() {
            return Err(Status::failed_precondition(
                specdelivery::SIGNATURE_REASON_KIND,
            ));
        }
        // ADR-057 Amendment 4: a tenant key arrives only through a verified spec (field 20),
        // so the push path refuses it, as it refuses field 19.
        if !request.get_ref().tenant_public_key.is_empty() {
            return Err(Status::failed_precondition(
                "a tenant public key (field 20) is accepted only in a verified spec, not on the push path",
            ));
        }
        if let Err(message) = refuse_unmounted_volumes(request.get_ref()) {
            return Err(Status::failed_precondition(message));
        }
        // ADR-058 (tenant side, amendment 3): the database block is refused on the push path too.
        if let Err(message) = secrets::refuse_database_block(request.get_ref().database.as_ref()) {
            return Err(Status::failed_precondition(message));
        }
        // ADR-028 §2: refuse all new work while disconnected -- checked
        // before touching the event bus or the request body at all, so
        // this never depends on the executor/Docker being reachable
        // either. This is a one-way gate for *new* commitments only;
        // `stop` below is deliberately exempt (see its own doc comment on
        // why refusing it would make disconnection strictly more
        // dangerous, not less). Never a silent timeout, never a
        // fabricated success -- an explicit, immediate refusal.
        //
        // ADR-044 §5 (Phase B, issue #228) AMENDS ADR-028 §2 here: in
        // `chain_mode = pull` the Control Plane gate is DROPPED for new
        // work -- the condition that matters is whether the Agent has a
        // fresh, finalized view of the CHAIN (the readiness gate below,
        // check 0), not whether the Control Plane is reachable. Losing
        // the Control Plane no longer stops a provider from taking work;
        // that is the point of pull dispatch. `off`/`verify` keep
        // ADR-028's gate exactly (the push still comes from the Control
        // Plane in both).
        //
        // F3 (PR #280 review): the gate keys on the CONFIGURED mode, not on
        // the verifier's presence -- `pull` + `chain: None` would bypass both
        // gates, but is unreachable through agent-cli (`build_verifier`
        // returns `Some` for `Pull` or its error fails startup); the unit
        // test below builds that combination deliberately as a seam isolating
        // THIS gate, not as a production shape.
        let right = self.portal_right(&request);
        // With several Portals, the caller's own heartbeat decides.
        let link = match right {
            PortalRight::Account(account) => self.disconnect_state.portal(account),
            PortalRight::Any | PortalRight::Nobody => self.disconnect_state.clone(),
        };
        if self.config.chain.chain_mode != ChainMode::Pull && link.is_disconnected() {
            return Err(Status::failed_precondition(
                "agent is disconnected from the Control Plane, refusing new work",
            ));
        }

        match right {
            PortalRight::Nobody => return Err(not_pinned()),
            PortalRight::Account(_) if self.chain.is_none() => {
                return Err(Status::failed_precondition(
                    "this Agent serves several Portals and has no chain to tell their leases apart",
                ))
            }
            _ => {}
        }
        let req = request.into_inner();
        info!(
            "gRPC: DeployRequest received for workload {}",
            req.workload_id
        );

        // ADR-051 P2 / §3: the Control Plane's push path never carries secret
        // material. Refused before any chain check or event, and the value is
        // neither logged nor stored.
        if let Err(message) = secrets::refuse_custodial_secrets(&req.secrets) {
            warn!(
                workload_id = %req.workload_id,
                secret_count = req.secrets.len(),
                "deploy refused: secrets on the push path"
            );
            return Err(Status::invalid_argument(message));
        }

        // ADR-051 §3: the TSI public key decides who may rotate a tenant's
        // secrets, so it is honoured only from the consumer-signed sealed spec.
        // A push-path DeployRequest that names one is refused, never stored.
        if let Err(message) = secrets::refuse_custodial_tsi(&req.tsi_public_key) {
            warn!(
                workload_id = %req.workload_id,
                "deploy refused: TSI key on the push path"
            );
            return Err(Status::invalid_argument(message));
        }

        self.check_takes_new_work(&req)?;

        // Issue #228 Phase A slice 2 (ADR-044 §3, design §3.1): the chain
        // verification runs strictly AFTER the disconnect gate above and
        // BEFORE the CmdDeploy event -- before the executor is called, for
        // both runtimes. `chain_mode = off` (chain/confirmations None) has no
        // chain to ask, and let only a workload it already runs pass above; in
        // `verify` mode a
        // push executes only if it matches a finalized lease naming this
        // Agent, and every failure is an explicit named refusal -- never a
        // silent fallback to trusting the push (design §3.4).
        if let Some(chain) = self.chain.as_ref() {
            let account = self.chain_account().await?;
            // One bounded sub-budget for the whole verification (checks 0-4,
            // design §3.4): well inside the handler's 60 s deploy budget;
            // expiry is a refusal, never a hang and never a pass.
            let timeout = Duration::from_secs(self.config.chain.verification_timeout_secs);
            match tokio::time::timeout(
                timeout,
                // `&**chain`: the &Arc<dyn ChainVerifier> -> &dyn ChainVerifier
                // deref coercion does not fire for an unsized target (rustc
                // tries the unsize path instead); the double deref is explicit.
                run_predeploy_verification(&**chain, &self.local_state, &req, &account),
            )
            .await
            {
                Err(_elapsed) => {
                    let status = Status::failed_precondition(format!(
                        "chain_readiness (lease_id={}, workload_id={}): verification_timeout \
                         after {}s -- a verification that cannot complete is a refusal, \
                         never a pass",
                        req.lease_id,
                        req.workload_id,
                        timeout.as_secs()
                    ));
                    warn!(
                        lease_id = %req.lease_id,
                        workload_id = %req.workload_id,
                        timeout_secs = timeout.as_secs(),
                        "deploy refused: chain verification timed out"
                    );
                    return Err(status);
                }
                Ok(Err(refusal)) => {
                    // Audit trail (design §3.4): check name, ids, refusal
                    // class -- nothing secret in the log or the response.
                    warn!(
                        check = refusal.check_name(),
                        lease_id = %req.lease_id,
                        workload_id = %req.workload_id,
                        reason = %refusal.detail(),
                        "deploy refused by chain verification"
                    );
                    return Err(refusal.into_status(&req));
                }
                Ok(Ok(consumer)) => {
                    info!(
                        lease_id = %req.lease_id,
                        workload_id = %req.workload_id,
                        "deploy passed chain verification (check 0 readiness + checks 1-4)"
                    );
                    if let PortalRight::Account(own) = right {
                        if consumer != own {
                            return Err(Status::permission_denied(
                                "the lease is not one of this Portal's account",
                            ));
                        }
                        self.check_held_by(own, &req.workload_id).await?;
                    }
                    let noted = self.note_consumers(&**chain, &req, consumer, &account);
                    tokio::time::timeout(timeout, noted)
                        .await
                        .map_err(|_| Status::unavailable("reading the chain timed out"))??;
                }
            }
        }
        self.check_payment(&req).await?;

        let (tx, rx) = oneshot::channel();

        let event = AgentEvent::CmdDeploy {
            request: req.clone(),
            responder: tx,
        };

        if let Err(e) = self.event_bus.send(event).await {
            error!("Failed to send deploy event to bus: {}", e);
            return Err(Status::internal("Internal event bus error"));
        }

        match tokio::time::timeout(Duration::from_secs(60), rx).await {
            Ok(Ok(Ok(container_id))) => {
                // design §4.1 (ADR-044 §3/§6): enqueue the provider-signed
                // confirmation ASYNCHRONOUSLY -- the gRPC response goes back
                // to the Control Plane immediately (the push path's latency
                // and success semantics are unchanged, "keeps reporting as
                // today"), and the executor persisted the lease_id ->
                // container record BEFORE returning, so the submission can
                // never precede the durable mapping.
                if let Some(submitter) = self.confirmations.as_ref() {
                    match req.lease_id.parse::<u64>() {
                        Ok(lease_id) => {
                            let queued = submitter.enqueue(lease_id);
                            info!(
                                lease_id,
                                queued, "deploy confirmation enqueued (single-flight queue)"
                            );
                        }
                        Err(_) => {
                            // Unreachable in verify mode: check 1 refused an
                            // unparseable lease_id before the executor ran.
                            // Logged, never silently dropped.
                            error!(
                                lease_id = %req.lease_id,
                                "deploy succeeded but lease_id is not a u64: \
                                 the confirmation cannot be queued"
                            );
                        }
                    }
                }
                // ADR-039 Amendment 1 (issue #339): attest the running state on the Agent's own
                // chain. Awaited inline so attestations for one workload keep the
                // order they were produced in. A failed submission is logged and
                // does not fail the deploy, which has already happened.
                if let Some(emitter) = self.provider_events.as_ref() {
                    // Layout 2 (ADR-039 Amendment 3). The commitment is
                    // "not verified" until the verified-delivery path supplies
                    // one (#712's VerifiedDeploy); no value is passed by the
                    // Control Plane.
                    // The commitment is verified only on the pull path, which
                    // stores it with the deploy (#712's VerifiedDeploy). A push
                    // deploy with no verified record is "not verified".
                    let commitment = match self.local_state.workload(&req.workload_id) {
                        Ok(record) => match record.verified_deploy {
                            Some(deploy) => {
                                crate::attestation_payload::Commitment::Verified(deploy.commitment)
                            }
                            None => crate::attestation_payload::Commitment::NotVerified,
                        },
                        Err(_) => crate::attestation_payload::Commitment::NotVerified,
                    };
                    let payload = crate::attestation_payload::running(&container_id, commitment);
                    match (req.lease_id.parse::<u64>(), payload) {
                        (Ok(lease_id), Ok(payload)) => {
                            emitter.record(&req.workload_id, lease_id, "RUNNING", payload)
                        }
                        (_, Err(reason)) => error!(
                            workload_id = %req.workload_id,
                            "deploy succeeded but the attestation was refused ({reason}): not attested"
                        ),
                        (Err(_), _) => error!(
                            workload_id = %req.workload_id,
                            "deploy succeeded but lease_id is not a u64: not attested"
                        ),
                    }
                }
                Ok(Response::new(DeployResponse {
                    success: true,
                    container_id,
                    error: "".to_string(),
                    gave_up: false,
                }))
            }
            // PQ6: a busy refusal is a gRPC ResourceExhausted, so the Control Plane waits for it
            // without counting an attempt. Any other refusal stays a response, as before.
            Ok(Ok(Err(e))) => {
                if let Some(BusyRefusal(reason)) = e.downcast_ref::<BusyRefusal>() {
                    return Err(Status::resource_exhausted(reason.clone()));
                }
                Ok(Response::new(refusal_response(&e)))
            }
            Ok(Err(_)) => Err(Status::internal(
                "Responder dropped without sending response",
            )),
            Err(_) => Err(Status::deadline_exceeded(
                "Deployment timed out after 60 seconds",
            )),
        }
    }

    async fn get_inventory(
        &self,
        _: Request<GetInventoryRequest>,
    ) -> Result<Response<GetInventoryResponse>, Status> {
        info!("gRPC: GetInventory requested");

        let resources = self
            .inventory_manager
            .get_inventory(&self.config.executor.state_path)
            .map_err(|e| Status::internal(format!("Inventory error: {:?}", e)))?;

        Ok(Response::new(GetInventoryResponse {
            cpu_cores: resources.cpu_cores,
            total_memory_mb: resources.total_memory_mb,
            available_memory_mb: resources.available_memory_mb,
        }))
    }

    async fn solve_challenge(
        &self,
        request: Request<SolveChallengeRequest>,
    ) -> Result<Response<SolveChallengeResponse>, Status> {
        let request = request.into_inner();
        if request.challenge_id.is_empty() || request.challenge_id.len() > MAX_CHALLENGE_ID {
            return Err(Status::invalid_argument(
                "challenge_id is empty or too long",
            ));
        }
        if request.payload.len() > MAX_CHALLENGE_PAYLOAD {
            return Err(Status::resource_exhausted("challenge payload is too large"));
        }
        let challenge_type = solve_challenge_request::Type::try_from(request.r#type)
            .map_err(|_| Status::invalid_argument("unknown challenge type"))?;
        if challenge_type == solve_challenge_request::Type::Unspecified {
            return Err(Status::invalid_argument("challenge type is required"));
        }
        let started = Instant::now();
        // The validator supplies a bounded nonce/payload. Hashing it gives a
        // deterministic proof of work without executing provider-controlled
        // code in the Agent process.
        let mut hasher = Sha256::new();
        hasher.update(&request.payload);
        let result = hasher.finalize().to_vec();
        let mut signed = Vec::with_capacity(
            CHALLENGE_DOMAIN.len() + request.challenge_id.len() + result.len() + 8,
        );
        signed.extend_from_slice(CHALLENGE_DOMAIN);
        signed.extend_from_slice(&(request.challenge_id.len() as u32).to_be_bytes());
        signed.extend_from_slice(request.challenge_id.as_bytes());
        signed.extend_from_slice(&request.r#type.to_be_bytes());
        signed.extend_from_slice(&result);
        let signature = self
            .identity_manager
            .sign(&signed)
            .await
            .map_err(|error| Status::internal(format!("identity signing failed: {error}")))?;
        let resource_type = match challenge_type {
            solve_challenge_request::Type::Compute => "compute",
            solve_challenge_request::Type::Storage => "storage",
            solve_challenge_request::Type::Availability => "availability",
            // ADR-013 slice 4 (issue #78): a Network Validator's challenge
            // loop also scores these two dimensions. Identical logic to
            // the three above -- this handler is generic over challenge
            // type, only the label differs.
            solve_challenge_request::Type::Network => "network",
            solve_challenge_request::Type::Reliability => "reliability",
            solve_challenge_request::Type::Unspecified => unreachable!(),
        };
        Ok(Response::new(SolveChallengeResponse {
            challenge_id: request.challenge_id,
            resource_type: resource_type.to_string(),
            result,
            duration_ms: started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32,
            signature,
        }))
    }

    async fn measure_bandwidth(
        &self,
        request: Request<MeasureBandwidthRequest>,
    ) -> Result<Response<MeasureBandwidthResponse>, Status> {
        // Rate-limit before doing any real work, keyed off the caller
        // identity extracted from the still-intact request (peer_certs()
        // reads connection metadata that into_inner() below discards).
        let caller = caller_public_key(&request);
        if !self.bandwidth_rate_limiter.allow(caller) {
            return Err(Status::resource_exhausted(
                "MeasureBandwidth rate limit exceeded for this caller",
            ));
        }

        let request = request.into_inner();
        if request.probe_id.is_empty() || request.probe_id.len() > MAX_CHALLENGE_ID {
            return Err(Status::invalid_argument("probe_id is empty or too long"));
        }
        if request.upload_payload.len() > MAX_BANDWIDTH_PROBE_BYTES {
            return Err(Status::resource_exhausted("upload_payload is too large"));
        }
        if request.requested_download_bytes as usize > MAX_BANDWIDTH_PROBE_BYTES {
            return Err(Status::resource_exhausted(
                "requested_download_bytes exceeds the maximum probe size",
            ));
        }

        // ADR-015 §1: server_processing_ms measures processing only, not
        // request deserialization/queueing -- the clock starts here, right
        // after into_inner(), and stops just before the response is built.
        let started = Instant::now();

        let mut hasher = Sha256::new();
        hasher.update(&request.upload_payload);
        let upload_payload_hash = hasher.finalize().to_vec();

        // Random, not zeroed: an all-zero download_payload would let a
        // lazy/malicious Agent implementation skip real work (and real
        // bytes-on-the-wire) while still satisfying a naive length check.
        let mut download_payload = vec![0u8; request.requested_download_bytes as usize];
        rand::thread_rng().fill_bytes(&mut download_payload);

        let server_processing_ms = started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;

        let signed = bandwidth_signed_bytes(
            &request.probe_id,
            &upload_payload_hash,
            &download_payload,
            server_processing_ms,
        );
        let signature = self
            .identity_manager
            .sign(&signed)
            .await
            .map_err(|error| Status::internal(format!("identity signing failed: {error}")))?;

        Ok(Response::new(MeasureBandwidthResponse {
            probe_id: request.probe_id,
            upload_payload_hash,
            download_payload,
            server_processing_ms,
            signature,
        }))
    }

    async fn get_usage_summary(
        &self,
        request: Request<GetUsageSummaryRequest>,
    ) -> Result<Response<GetUsageSummaryResponse>, Status> {
        let right = self.portal_right(&request);
        let req = request.into_inner();
        if req.workload_id.is_empty() || req.workload_id.len() > MAX_CHALLENGE_ID {
            return Err(Status::invalid_argument("workload_id is empty or too long"));
        }
        // Before anything moves: a sample advances the sequence and the period.
        self.check_portal_read(right, &req.workload_id).await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        // Before the sample, which moves the sequence and the period.
        let genesis_hash = self.metering_genesis_hash().await?;
        self.recover_metering_floor(&req.workload_id).await;
        let sample = self
            .executor
            .usage_summary(&req.workload_id, now, MAX_METERING_PERIOD_SECONDS)
            .await
            .map_err(executor_status_error)?;

        // A final statement ends the lease on chain (ADR-029 Amendment 2): a
        // stopped workload that may still be started again gets a partial one.
        let final_statement = sample.final_statement
            && self
                .may_sign_final(&req.workload_id, &sample.lease_id)
                .await;
        let summary = MeteringSummary {
            workload_id: req.workload_id,
            lease_id: sample.lease_id,
            sequence: sample.sequence,
            period_start: sample.period_start,
            period_end: sample.period_end,
            metering_schema_version: METERING_SCHEMA_VERSION,
            cpu_core_seconds: sample.cpu_core_seconds,
            ram_mb_seconds: sample.ram_mb_seconds,
            storage_gb_seconds: sample.storage_gb_seconds,
            network_egress_mb: sample.network_egress_mb,
            network_ingress_mb: sample.network_ingress_mb,
            gpu_seconds: sample.gpu_seconds,
            final_statement,
        };
        let signed = metering_signed_bytes(&genesis_hash, &summary);
        let signature = self
            .identity_manager
            .sign(&signed)
            .await
            .map_err(|error| Status::internal(format!("identity signing failed: {error}")))?;
        // ADR-050 stage 1 dual-accept: attach the composite signature over the
        // same bytes. If it cannot be produced the legacy signature is still
        // sent (the Control Plane accepts either until stage 4), but never
        // silently: the failure is logged.
        let composite_signature = match self
            .identity_manager
            .sign_composite(METERING_COMPOSITE_CONTEXT, &signed)
            .await
        {
            Ok(signature) => signature.unwrap_or_default(),
            Err(error) => {
                warn!(%error, "composite metering signature unavailable; sending the Ed25519 signature only");
                Vec::new()
            }
        };
        let mut hasher = Sha256::new();
        hasher.update(&signed);
        let evidence_hash = hex::encode(hasher.finalize());

        Ok(Response::new(GetUsageSummaryResponse {
            summary: Some(summary),
            signature,
            evidence_hash,
            composite_signature,
        }))
    }

    /// ADR-034 §6/§7 / issue #171: unlike deploy/stop, this does not go
    /// through the `AgentEvent` command bus -- it is not a workload
    /// lifecycle transition (a volume being deleted has, by construction
    /// of the Control Plane's own `internal/openstackapi/cinder`, no
    /// currently-running workload attached to it), so there is no
    /// existing single-writer command-processing task this needs to
    /// serialize against. The same direct executor-call shape
    /// `get_usage_summary` above already uses for an identical reason
    /// (a read/side-effecting-but-not-workload-lifecycle operation).
    async fn delete_volume(
        &self,
        request: Request<DeleteVolumeRequest>,
    ) -> Result<Response<DeleteVolumeResponse>, Status> {
        let right = self.portal_right(&request);
        let req = request.into_inner();
        if req.volume_id.is_empty() || req.volume_id.len() > MAX_CHALLENGE_ID {
            return Err(Status::invalid_argument("volume_id is empty or too long"));
        }
        if right == PortalRight::Nobody {
            return Err(not_pinned());
        }
        if let PortalRight::Account(own) = right {
            let name = docker_volume_name(&req.volume_id);
            let owner = self
                .local_state
                .volume_consumer(&name)
                .map_err(|error| Status::internal(error.to_string()))?;
            if owner != Some(own) {
                let exists = self
                    .executor
                    .has_volume(&req.volume_id)
                    .await
                    .map_err(|error| Status::internal(error.to_string()))?;
                if owner.is_some() || exists {
                    return Err(Status::permission_denied(
                        "the volume is not one of this Portal's account",
                    ));
                }
                return Ok(Response::new(DeleteVolumeResponse {
                    success: true,
                    error: String::new(),
                }));
            }
        }
        match self.executor.delete_volume(&req.volume_id).await {
            Ok(()) => Ok(Response::new(DeleteVolumeResponse {
                success: true,
                error: String::new(),
            })),
            Err(error) => Ok(Response::new(DeleteVolumeResponse {
                success: false,
                error: error.to_string(),
            })),
        }
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<StopResponse>, Status> {
        // ADR-028 §2: deliberately no disconnected-mode check here, unlike
        // deploy() above -- Stop is always accepted regardless of
        // connection state. Winding a workload down is never less safe
        // than continuing it, including in the one-directional-partition
        // case (the Agent cannot reach the Control Plane outbound, but the
        // Control Plane can still open an inbound connection to this
        // server). agent-executor::DockerExecutor::stop is idempotent for
        // an already-Stopped/Failed/unknown workload_id (ADR-028 §4).
        let right = self.portal_right(&request);
        let req = request.into_inner();
        info!(
            "gRPC: StopRequest received for workload {}",
            req.workload_id
        );

        if req.workload_id.is_empty() || req.workload_id.len() > 64 {
            return Err(Status::invalid_argument("invalid workload id"));
        }
        if !self
            .check_portal_stop(right, &req.workload_id, &req.lease_id)
            .await?
        {
            return Ok(Response::new(StopResponse {
                success: true,
                error: "".to_string(),
            }));
        }
        // As for `stop_keeping_data`: no deployment that comes later, or that
        // was still waiting, starts it.
        self.local_state
            .give_up_workload(&req.workload_id)
            .map_err(|error| Status::internal(error.to_string()))?;

        let (tx, rx) = oneshot::channel();

        let attested_workload_id = req.workload_id.clone();
        // Read before the stop runs: the attestation needs the lease the
        // workload was deployed under.
        let attested_lease: Option<u64> = self
            .local_state
            .workload(&attested_workload_id)
            .ok()
            .and_then(|record| record.lease_id.parse::<u64>().ok());
        let event = AgentEvent::CmdStop {
            workload_id: req.workload_id,
            responder: tx,
        };

        if let Err(e) = self.event_bus.send(event).await {
            error!("Failed to send stop event to bus: {}", e);
            return Err(Status::internal("Internal event bus error"));
        }

        match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(Ok(_))) => {
                // ADR-039 Amendment 1 (issue #339): attest the stop on the Agent's own chain.
                // See the deploy hook for why this is awaited and non-fatal.
                if let (Some(emitter), Some(lease_id)) =
                    (self.provider_events.as_ref(), attested_lease)
                {
                    // Layout 2. A stop through this RPC is asked by the Control
                    // Plane: it has no tenant call to point to on chain.
                    let payload = crate::attestation_payload::stopped(
                        crate::attestation_payload::StopReason::ControlPlaneRequested,
                    );
                    emitter.record(&attested_workload_id, lease_id, "STOPPED", payload);
                }
                Ok(Response::new(StopResponse {
                    success: true,
                    error: "".to_string(),
                }))
            }
            Ok(Ok(Err(e))) => Ok(Response::new(StopResponse {
                success: false,
                error: e,
            })),
            Ok(Err(_)) => Err(Status::internal(
                "Responder dropped without sending response",
            )),
            Err(_) => Err(Status::deadline_exceeded("Stop operation timed out")),
        }
    }

    /// A workload that no longer runs is left as it is. No deployment that
    /// comes later, or that was still waiting, starts it.
    async fn stop_keeping_data(
        &self,
        request: Request<StopKeepingDataRequest>,
    ) -> Result<Response<StopKeepingDataResponse>, Status> {
        let right = self.portal_right(&request);
        let StopKeepingDataRequest {
            workload_id,
            lease_id,
        } = request.into_inner();
        if workload_id.is_empty() || workload_id.len() > 64 {
            return Err(Status::invalid_argument("invalid workload id"));
        }
        if !self
            .check_portal_stop(right, &workload_id, &lease_id)
            .await?
        {
            return Err(record_read_error(LocalStateError::WorkloadNotFound(
                workload_id,
            )));
        }
        // Before the record is read: from here on, one that is missing stays so.
        self.local_state
            .give_up_workload(&workload_id)
            .map_err(|error| Status::internal(error.to_string()))?;
        let before = self
            .local_state
            .workload(&workload_id)
            .map_err(record_read_error)?;
        info!("gRPC: StopKeepingData received for workload {workload_id}");
        let refused = |error: String| {
            Ok(Response::new(StopKeepingDataResponse {
                success: false,
                error,
            }))
        };
        let stopped_now = match self.executor.stop_keeping_volumes(&workload_id).await {
            Ok(stopped_now) => stopped_now,
            Err(error) => return refused(error.to_string()),
        };
        // An earlier stop has not finished, so the container may still run: the
        // caller has to ask again.
        if self
            .local_state
            .workload(&workload_id)
            .is_ok_and(|record| record.phase == agent_core::local_state::WorkloadPhase::Stopping)
        {
            return refused("an earlier stop of this workload has not finished".to_string());
        }
        if let (Some(emitter), Ok(lease_id), true) = (
            self.provider_events.as_ref(),
            before.lease_id.parse::<u64>(),
            stopped_now,
        ) {
            // As for `stop`: the container stopped because the Control Plane asked.
            let payload = crate::attestation_payload::stopped(
                crate::attestation_payload::StopReason::ControlPlaneRequested,
            );
            emitter.record(&workload_id, lease_id, "STOPPED", payload);
        }
        Ok(Response::new(StopKeepingDataResponse {
            success: true,
            error: String::new(),
        }))
    }

    async fn get_workload_status(
        &self,
        request: Request<GetWorkloadStatusRequest>,
    ) -> Result<Response<GetWorkloadStatusResponse>, Status> {
        let right = self.portal_right(&request);
        let req = request.into_inner();
        info!("gRPC: GetWorkloadStatus requested for {}", req.workload_id);
        self.check_portal_read(right, &req.workload_id).await?;

        let status = self
            .executor
            .get_status(&req.workload_id)
            .await
            .map_err(executor_status_error)?;

        Ok(Response::new(GetWorkloadStatusResponse {
            workload_id: req.workload_id,
            state: status.state,
            details: status.details,
        }))
    }

    type StreamMetricsStream = ReceiverStream<Result<StreamMetricsResponse, Status>>;
    async fn stream_metrics(
        &self,
        _: Request<StreamMetricsRequest>,
    ) -> Result<Response<Self::StreamMetricsStream>, Status> {
        Err(Status::unimplemented("StreamMetrics not yet implemented"))
    }
}

// ---------------------------------------------------------------------------
// Issue #228 Phase A slice 2: the four pre-deploy checks (ADR-044 §3,
// design §3). Check 0 (readiness) + checks 1-4 run in `deploy` between the
// ADR-028 disconnect gate and the CmdDeploy event -- strictly before the
// executor is called, for both runtimes (design §3.1).
//
// The refusal contract (design §3.4):
//   - gRPC FAILED_PRECONDITION -- the same code the disconnect gate uses --
//     with the message carrying the CHECK NAME and the lease_id/workload_id
//     only. Nothing secret: no key material, no definition bytes, no peer
//     addresses in the response.
//   - Every refusal is logged (check name, ids, refusal class) -- the audit
//     trail "refused X against finalized head H".
//   - No silent fallback: a verification that cannot complete (chain
//     unreachable, timeout, decode error, version mismatch) is a refusal,
//     never a pass.
//   - The whole verification runs under one bounded timeout
//     (verification_timeout_secs, default 10 s); expiry = refusal, never a
//     hang and never a pass.
// ---------------------------------------------------------------------------

/// Volumes are mounted in a container only. With a VM, a function or a database they would be
/// signed and then not mounted, and what the tenant meant to keep would be lost, so such a request
/// is refused.
pub(crate) fn refuse_unmounted_volumes(req: &DeployRequest) -> Result<(), String> {
    if req.volumes.is_empty() {
        return Ok(());
    }
    let what = if req.runtime == proto::Runtime::Vm as i32 {
        "a VM"
    } else if req.function.is_some() {
        "a function"
    } else if req.database.is_some() {
        "a database"
    } else {
        return Ok(());
    };
    Err(format!(
        "volumes are not mounted in {what}, so this DeployRequest is refused and nothing was created"
    ))
}

/// What a deploy asks for, in the units of the escrow's usage limits: the
/// committed definition's requirements, or the pushed limits where higher.
/// Egress is in megabits there and bills as megabytes, rounded up.
pub(crate) fn asked_limits(req: &DeployRequest) -> agent_chain::payout::Limits {
    let requirements = crate::openinfra::shared::v1::WorkloadDefinition::decode(
        req.workload_definition.as_slice(),
    )
    .ok()
    .and_then(|definition| definition.requirements)
    .unwrap_or_default();
    let limits = req.limits.unwrap_or_default();
    let cpu = f64::from(requirements.cpu.max(limits.cpu_cores));
    let egress_mbps = requirements
        .bandwidth
        .map_or(0, |bandwidth| bandwidth.egress_mbps)
        .max(limits.egress_mbps);
    agent_chain::payout::Limits {
        cpu_millicores: (cpu * 1000.0).round() as u32,
        ram_mb: requirements.ram_mb.max(limits.memory_mb).max(0) as u64,
        storage_gb: requirements.storage_gb.max(0) as u64,
        network_mb_per_second: (egress_mbps.max(0) as u64).div_ceil(8),
    }
}

/// The canonical commitment formula, byte-identical to the Control Plane's
/// `canonicalResourceHash` (control-plane/internal/orchestrator/worker.go:
/// 807-816): `sha256("openinfra-resource-v1\0" || definition || 0x00 ||
/// image)`, where `definition` is the protobuf-encoded `WorkloadDefinition`
/// and `image` the runtime-appropriate image field (design §3.3 check 2).
///
/// Commitment versioning (ADR-045, design §3.3): Phase A verifies the
/// `openinfra-resource-v1` hash -- the only commitment the current runtime
/// carries. When ADR-045 lands, leases will commit the salted
/// `openinfra-spec-v2` hash instead; this function is the v1 branch of the
/// dispatch that check 2 grows with that implementation (the seam: an
/// unknown commitment version is refused, never guessed -- there is no
/// version field to dispatch on yet, so v1 is unconditional today).
fn canonical_resource_hash_v1(definition: &[u8], image: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"openinfra-resource-v1\0");
    hasher.update(definition);
    hasher.update([0u8]);
    hasher.update(image);
    hasher.finalize().into()
}

/// The named, distinct refusals of the four pre-deploy checks (design
/// §3.3/§3.4). Every variant maps 1:1 to a check name in the gRPC message --
/// the tenant/operator must know WHICH check refused and WHY.
#[derive(Debug)]
enum PreDeployRefusal {
    /// Check 0 (design §3.2): the readiness gate -- no finalized head,
    /// runtime-version mismatch, or the ADR-044 §5 lag gate. The
    /// whole-verification timeout carries this name too (design §3.4:
    /// "chain_readiness/verification_timeout"), via the deploy handler's
    /// own timeout branch.
    ChainReadiness(String),
    /// A verification step that could not complete: a chain read or decode
    /// failed, or a request field could not be processed against the chain.
    /// Design §3.4's no-silent-fallback class -- a refusal, never a pass.
    VerificationError(String),
    /// Check 1: no lease at the finalized head (includes a lease_id that is
    /// not the decimal u64 of an on-chain lease -- it can never match one).
    LeaseAbsent(String),
    /// Check 1: the lease names a different provider (the compromised-
    /// Control-Plane-pushes-another-provider's-lease case, ADR-044's threat
    /// table).
    LeaseProviderMismatch,
    /// Check 1: the lease state is neither `Created` nor `Active` -- a
    /// `Completed`, `Expired` or `Disputed` lease authorizes nothing. Since
    /// ADR-045 Amendment 2 the lease is still `Created` when the push
    /// arrives (the Control Plane no longer activates it with a root key;
    /// the Agent's own provider-signed `activate_lease` follows the local
    /// RUNNING), so `Created | Active` both pass, exactly as the pull path
    /// already accepts them.
    LeaseNotLive(String),
    /// Check 1: the finalized block number is at or past the lease's `end`.
    LeaseExpired { finalized: u64, end: u32 },
    /// Check 2: `workload_definition` is empty -- the field is the hashed
    /// bytes; an empty value can never match a real lease (fail closed per
    /// PR #238's field doc).
    WorkloadDefinitionMissing,
    /// Check 2: the recomputed canonical hash of (workload_definition,
    /// hashed image) does not equal the finalized lease's `resource_hash` --
    /// the image or the definition was altered in transit (ADR-044's threat
    /// table row 3). The detail names which input was hashed, never the
    /// bytes or hashes themselves (design §3.4: nothing secret in the
    /// response).
    ResourceHashMismatch(&'static str),
    /// Check 2: the VM-flavored request's image fields are inconsistent --
    /// a non-empty `image` on a RUNTIME_VM request, or a missing/empty qcow2
    /// reference: the field the lease hashed (`vm.vm_image_url`, design
    /// §3.3's verified subtlety) and the field that would execute are
    /// desynchronized -- exactly what a compromised pusher would use to
    /// trick the Agent.
    VmImageFieldInconsistent(String),
    /// Check 3: the limits the Agent will enforce exceed what was committed
    /// -- the definition's requirements or, for on-chain-scheduled leases,
    /// the ScheduledLeases record's committed capacity. The detail names
    /// which bound and carries the values (not secret).
    LimitsExceedCommitment(String),
    /// Check 4: the lease is confirmed on chain but this Agent holds no
    /// capacity-consuming local record for it -- the confirmation belongs to
    /// a deployment this Agent process cannot see (lost state, or another
    /// deployment). Fail closed; the named recovery is the lease's natural
    /// end + rescheduling, never a forced redeploy (design §3.3).
    ConfirmationWithoutLocalRecord,
    /// Check 4: the lease is already bound to a DIFFERENT workload_id on
    /// this Agent -- one lease <-> one workload; a violation is forgery or
    /// state corruption (design §3.3).
    LeaseAlreadyDeployed(String),
    /// ADR-044 Amendment 11: the account can't pay the fees of a new order and
    /// still end the open ones.
    NotEnoughForFees(String),
}

impl PreDeployRefusal {
    /// The check name the gRPC message carries (design §3.4).
    fn check_name(&self) -> &'static str {
        match self {
            Self::ChainReadiness(_) => "chain_readiness",
            Self::VerificationError(_) => "verification_error",
            Self::LeaseAbsent(_) => "lease_absent",
            Self::LeaseProviderMismatch => "lease_provider_mismatch",
            Self::LeaseNotLive(_) => "lease_not_live",
            Self::LeaseExpired { .. } => "lease_expired",
            Self::WorkloadDefinitionMissing => "workload_definition_missing",
            Self::ResourceHashMismatch(_) => "resource_hash_mismatch",
            Self::VmImageFieldInconsistent(_) => "vm_image_field_inconsistent",
            Self::LimitsExceedCommitment(_) => "limits_exceed_commitment",
            Self::ConfirmationWithoutLocalRecord => "confirmation_without_local_record",
            Self::LeaseAlreadyDeployed(_) => "lease_already_deployed",
            Self::NotEnoughForFees(_) => "not_enough_for_fees",
        }
    }

    /// The refusal's reason (logged and carried in the message; no secrets).
    fn detail(&self) -> String {
        match self {
            Self::ChainReadiness(reason) => reason.clone(),
            Self::VerificationError(reason) => reason.clone(),
            Self::LeaseAbsent(reason) => reason.clone(),
            Self::LeaseProviderMismatch => {
                "the finalized lease names a different provider than this Agent".to_string()
            }
            Self::LeaseNotLive(reason) => reason.clone(),
            Self::LeaseExpired { finalized, end } => {
                format!("finalized block {finalized} is at or past the lease's end ({end})")
            }
            Self::WorkloadDefinitionMissing => {
                "workload_definition is empty: the Agent cannot re-derive the \
                 lease's resource_hash commitment"
                    .to_string()
            }
            Self::ResourceHashMismatch(hashed) => format!(
                "the recomputed openinfra-resource-v1 hash over ({hashed}) does not match the \
                 finalized lease's resource_hash: the image or the definition was altered"
            ),
            Self::VmImageFieldInconsistent(reason) => reason.clone(),
            Self::LimitsExceedCommitment(reason) => reason.clone(),
            Self::ConfirmationWithoutLocalRecord => {
                "the lease is confirmed on chain but no capacity-consuming local record \
                 exists: the confirmation belongs to a deployment this Agent cannot see"
                    .to_string()
            }
            Self::LeaseAlreadyDeployed(reason) => reason.clone(),
            Self::NotEnoughForFees(reason) => reason.clone(),
        }
    }

    /// The gRPC refusal (design §3.4): FAILED_PRECONDITION -- the same code
    /// the disconnect gate uses -- carrying the check name and the
    /// lease_id/workload_id only.
    fn into_status(self, req: &DeployRequest) -> Status {
        Status::failed_precondition(format!(
            "{} (lease_id={}, workload_id={}): {}",
            self.check_name(),
            req.lease_id,
            req.workload_id,
            self.detail()
        ))
    }
}

fn verification_error(error: impl std::fmt::Display) -> PreDeployRefusal {
    PreDeployRefusal::VerificationError(error.to_string())
}

/// Check 0 + checks 1-4 (design §3.2/§3.3), in ADR-044 §3's order, against
/// the verifier's VERIFIED FINALIZED state (ADR-044 §2's finalized-only
/// rule: every read targets the source's finalized head, so a reorg can
/// never invalidate a decision already made). `account` is this Agent's
/// on-chain account (its identity public key). Returns `Ok(())` only when
/// every check passed; every failure is a named [`PreDeployRefusal`].
/// DP14: a managed database shares its lease with the workload that placed it, under its own record id. That
/// record is not a workload of the lease, so it does not count as a deployment of the lease here.
fn workloads_of_lease_without_databases(
    records: Vec<agent_core::local_state::WorkloadRecord>,
) -> Vec<agent_core::local_state::WorkloadRecord> {
    records
        .into_iter()
        .filter(|record| !agent_core::local_state::is_database_record_id(&record.workload_id))
        .collect()
}

async fn run_predeploy_verification(
    chain: &dyn ChainVerifier,
    local_state: &LocalState,
    req: &DeployRequest,
    account: &[u8; 32],
) -> Result<[u8; 32], PreDeployRefusal> {
    // -- Check 0: chain readiness (design §3.2) ----------------------------
    // Synced (a source without a finalized head refuses), runtime-version
    // exact-match, and the ADR-044 §5 lag gate. This is also what makes
    // "lease not yet finalized" (ADR-044's required test 2) a refusal rather
    // than a hang: every read below targets the verified finalized head.
    chain
        .readiness()
        .await
        .map_err(|error| PreDeployRefusal::ChainReadiness(error.to_string()))?;

    // The on-chain lease id: DeployRequest.lease_id carries the decimal
    // string of the u64 the Control Plane's bridge registered (the
    // orchestrator itself parses it with strconv.ParseUint before
    // dispatching). An unparseable id can never match a finalized
    // lease: folded into lease_absent with the reason named.
    let lease_id: u64 = req.lease_id.parse().map_err(|_| {
        PreDeployRefusal::LeaseAbsent(format!(
            "lease_id {:?} is not the decimal u64 of an on-chain lease",
            req.lease_id
        ))
    })?;
    // One spelling only: the local records are looked up by this text.
    if lease_id.to_string() != req.lease_id {
        return Err(PreDeployRefusal::LeaseAbsent(format!(
            "lease_id {:?} is not written as the plain number {lease_id}",
            req.lease_id
        )));
    }

    let head = chain.finalized_head().await.map_err(verification_error)?;

    // -- Check 1: lease_authorized (design §3.3) ----------------------------
    let lease = chain
        .read_lease(lease_id)
        .await
        .map_err(verification_error)?
        .ok_or_else(|| {
            PreDeployRefusal::LeaseAbsent(format!(
                "no lease {lease_id} at finalized head {}",
                head.number
            ))
        })?;
    if lease.provider != *account {
        return Err(PreDeployRefusal::LeaseProviderMismatch);
    }
    // ADR-045 Amendment 2: `Created` is live too -- the provider activates
    // the lease itself after the workload is RUNNING (submit.rs), so the
    // Control Plane's push finds it `Created`. Only terminal/disputed
    // states are refused.
    if !matches!(
        lease.state,
        agent_chain::codec::LeaseState::Created | agent_chain::codec::LeaseState::Active
    ) {
        return Err(PreDeployRefusal::LeaseNotLive(format!(
            "lease state is {:?}: only a Created or Active lease authorizes deployment",
            lease.state
        )));
    }
    // The closing statement of this lease is signed: nothing runs on it again,
    // also before the chain has taken the statement.
    let genesis = chain
        .signing_genesis_hash()
        .await
        .map_err(verification_error)?;
    if local_state
        .closing_attempt(&genesis, lease_id)
        .map_err(verification_error)?
        .is_some_and(|attempt| attempt.attempts > 0)
    {
        return Err(PreDeployRefusal::LeaseNotLive(
            "this Agent has signed the closing statement of this lease".to_string(),
        ));
    }
    if head.number >= u64::from(lease.end) {
        return Err(PreDeployRefusal::LeaseExpired {
            finalized: head.number,
            end: lease.end,
        });
    }
    // J9 (design §8): lease.start is logged, not enforced -- a legitimate
    // lease is always started before activation; enforcing it would only add
    // a clock-skew refusal axis.
    tracing::debug!(
        lease_id,
        start = lease.start,
        end = lease.end,
        finalized = head.number,
        "lease term verified against the finalized head"
    );

    // -- Check 2: resource_hash_bound (design §3.3) -------------------------
    if req.workload_definition.is_empty() {
        return Err(PreDeployRefusal::WorkloadDefinitionMissing);
    }
    // The hashed image is runtime-dependent (design §3.3's verified
    // subtlety): for VM-flavored workloads the orchestrator moves the qcow2
    // reference to vm.vm_image_url and empties request.image, while the
    // lease's resource_hash was computed over that same qcow2 reference.
    let hashed_image: &[u8] = match Runtime::try_from(req.runtime) {
        Ok(Runtime::Vm) => {
            if !req.image.is_empty() {
                return Err(PreDeployRefusal::VmImageFieldInconsistent(
                    "image must be empty on a RUNTIME_VM request: the hashed field is \
                     vm.vm_image_url"
                        .to_string(),
                ));
            }
            let vm = req.vm.as_ref().ok_or_else(|| {
                PreDeployRefusal::VmImageFieldInconsistent(
                    "RUNTIME_VM request carries no vm spec: the hashed qcow2 reference is \
                     absent"
                        .to_string(),
                )
            })?;
            if vm.vm_image_url.is_empty() {
                return Err(PreDeployRefusal::VmImageFieldInconsistent(
                    "RUNTIME_VM request carries an empty vm.vm_image_url".to_string(),
                ));
            }
            vm.vm_image_url.as_bytes()
        }
        // RUNTIME_CONTAINER and RUNTIME_UNSPECIFIED (which the Agent treats
        // as container, design §3.3) hash request.image.
        Ok(Runtime::Container | Runtime::Unspecified) => req.image.as_bytes(),
        Err(_) => {
            return Err(PreDeployRefusal::VerificationError(format!(
                "runtime value {} is not a valid Runtime",
                req.runtime
            )));
        }
    };
    let recomputed = canonical_resource_hash_v1(&req.workload_definition, hashed_image);
    if recomputed != lease.resource_hash {
        return Err(PreDeployRefusal::ResourceHashMismatch(
            if hashed_image == req.image.as_bytes() {
                "workload_definition, image"
            } else {
                "workload_definition, vm.vm_image_url"
            },
        ));
    }
    // scheduling_block_hash (field 11): audit correlation only in Phase A
    // (design J6, OQ4 resolved): length-checked and logged, never a refusal
    // criterion. Absent = the off-chain-path lease (allowed).
    if !req.scheduling_block_hash.is_empty() && req.scheduling_block_hash.len() != 32 {
        warn!(
            lease_id,
            len = req.scheduling_block_hash.len(),
            "scheduling_block_hash is not 32 bytes: audit correlation only in Phase A, \
             logged not refused (design J6)"
        );
    } else if !req.scheduling_block_hash.is_empty() {
        tracing::debug!(
            lease_id,
            scheduling_block_hash = %hex::encode(&req.scheduling_block_hash),
            "lease came from the on-chain scheduling path (audit correlation)"
        );
    }

    // -- Check 3: limits_within_commitment (design §3.3) --------------------
    // A push without limits has nothing for this check to bound; the
    // executor's deployment() refuses it explicitly ("resource limits are
    // required") -- existing behaviour, unchanged.
    if let Some(limits) = req.limits.as_ref() {
        // (a) against the DEFINITION: the limits the Agent will enforce must
        // not exceed what the committed definition's requirements declare.
        let definition: crate::openinfra::shared::v1::WorkloadDefinition =
            crate::openinfra::shared::v1::WorkloadDefinition::decode(
                req.workload_definition.as_slice(),
            )
            .map_err(|error| {
                PreDeployRefusal::VerificationError(format!(
                    "workload_definition does not decode as a WorkloadDefinition: {error}"
                ))
            })?;
        let requirements = definition.requirements.as_ref().ok_or_else(|| {
            PreDeployRefusal::VerificationError(
                "the committed WorkloadDefinition carries no requirements: the limits cannot \
                 be verified against the commitment"
                    .to_string(),
            )
        })?;
        if limits.cpu_cores > requirements.cpu {
            return Err(PreDeployRefusal::LimitsExceedCommitment(format!(
                "limits.cpu_cores {} exceeds the definition's requirements.cpu {}",
                limits.cpu_cores, requirements.cpu
            )));
        }
        if limits.memory_mb > requirements.ram_mb {
            return Err(PreDeployRefusal::LimitsExceedCommitment(format!(
                "limits.memory_mb {} exceeds the definition's requirements.ram_mb {}",
                limits.memory_mb, requirements.ram_mb
            )));
        }
        if limits.gpu_count > requirements.gpu_count {
            return Err(PreDeployRefusal::LimitsExceedCommitment(format!(
                "limits.gpu_count {} exceeds the definition's requirements.gpu_count {}",
                limits.gpu_count, requirements.gpu_count
            )));
        }
        // Bandwidth: a declared requirement bounds the egress limit; an
        // UNDECLARED requirement bounds it at 0 (the Control Plane's own
        // workloadEgressMbps convention -- no Bandwidth means 0 -- so a
        // legitimate push never carries egress the definition didn't ask
        // for, and a tampered one is caught fail-closed).
        let egress_bound = requirements
            .bandwidth
            .as_ref()
            .map(|bandwidth| bandwidth.egress_mbps)
            .unwrap_or(0);
        if limits.egress_mbps > egress_bound {
            return Err(PreDeployRefusal::LimitsExceedCommitment(format!(
                "limits.egress_mbps {} exceeds the definition's committed egress ({}: \
                 no declared bandwidth requirement means 0)",
                limits.egress_mbps, egress_bound
            )));
        }

        // (b) against the ON-CHAIN commitment, for leases that have a
        // ScheduledLeases record (the on-chain-scheduled path). A lease with
        // no record (off-chain path) is bounded by the definition alone.
        if let Some(record) = chain
            .read_scheduled(lease_id)
            .await
            .map_err(verification_error)?
        {
            if record.provider != *account {
                return Err(PreDeployRefusal::VerificationError(format!(
                    "ScheduledLeases[{lease_id}] names a different provider than the lease: \
                     inconsistent on-chain state"
                )));
            }
            // J7 (design §8): the record stores cpu in MILLOCORES (u32)
            // while limits.cpu_cores is a float core count -- compare
            // round(cpu_cores × 1000) ≤ record.cpu with round-half-away-
            // from-zero, the same rule the Control Plane's
            // CPUCoresToMillicores applies (math.Round). Tested both ways
            // (exact and off-boundary): a boundary that refused legitimate
            // deploys would be a liveness bug, one that accepted
            // over-commitment a security bug.
            let millicores = (f64::from(limits.cpu_cores) * 1000.0).round() as u64;
            if millicores > u64::from(record.cpu) {
                return Err(PreDeployRefusal::LimitsExceedCommitment(format!(
                    "limits.cpu_cores {} (~{millicores} millicores) exceeds the on-chain \
                     commitment of {} millicores",
                    limits.cpu_cores, record.cpu
                )));
            }
            if limits.memory_mb > 0 && (limits.memory_mb as u128) > record.ram as u128 {
                return Err(PreDeployRefusal::LimitsExceedCommitment(format!(
                    "limits.memory_mb {} exceeds the on-chain commitment of {} MB",
                    limits.memory_mb, record.ram
                )));
            }
            // The record's storage commitment has no push-side counterpart:
            // ResourceLimits carries cpu/memory/egress only (storage is
            // committed and enforced at scheduling time, not at deploy).
        }
    }

    // ADR-054: a GPU is passed only when the chain reserved it for this
    // lease. A lease with no reservation (including every off-chain one)
    // gets none.
    let gpus = req.limits.as_ref().map_or(0, |limits| limits.gpu_count);
    if gpus > 0 {
        let reserved = chain
            .read_scheduled_gpus(lease_id)
            .await
            .map_err(verification_error)?;
        if gpus > i32::from(reserved) {
            return Err(PreDeployRefusal::LimitsExceedCommitment(format!(
                "limits.gpu_count {gpus} exceeds the on-chain reservation of {reserved} GPU(s)"
            )));
        }
    }

    // -- Check 4: no_foreign_confirmation (design §3.3) ---------------------
    // Restart safety (ADR-044 §3 check 4 + §6): the lease must have no
    // recorded confirmation for a DIFFERENT deployment of this Agent.
    let confirmation = chain
        .read_confirmation(lease_id)
        .await
        .map_err(verification_error)?;
    agent_chain::chain_records::compare_with_lease(local_state, account, lease_id, &lease)
        .map_err(|error| {
            PreDeployRefusal::VerificationError(format!("local state read failed: {error}"))
        })?;
    let records = workloads_of_lease_without_databases(
        local_state
            .workloads_for_lease(&req.lease_id)
            .map_err(|error| {
                PreDeployRefusal::VerificationError(format!("local state read failed: {error}"))
            })?,
    );
    if confirmation != 0
        && !records
            .iter()
            .any(|record| record.phase.consumes_capacity())
    {
        // A confirmed lease was deployed by this Agent already: the local
        // record that was confirmed must still be visible. Missing = lost
        // state or a foreign confirmation -- fail closed; never deploy a
        // second time for an already-confirmed lease. The named recovery is
        // the lease's natural end + ADR-038's reselection path, not a forced
        // redeploy.
        return Err(PreDeployRefusal::ConfirmationWithoutLocalRecord);
    }
    if !records
        .iter()
        .any(|record| record.workload_id == req.workload_id)
    {
        local_state
            .check_new_order(&req.lease_id)
            .map_err(|error| match error {
                LocalStateError::NotEnoughForFees(_) => {
                    PreDeployRefusal::NotEnoughForFees(error.to_string())
                }
                error => PreDeployRefusal::ChainReadiness(error.to_string()),
            })?;
    }
    // Local uniqueness: at most one workload per lease. A push whose
    // workload_id differs from the record already bound to this lease_id is
    // forgery or state corruption; a push with the SAME workload_id is the
    // legitimate retry case (the executor's reserve_workload → Existing →
    // inspect/reconcile idempotency makes it a no-or-reconcile, never a
    // second container).
    for record in &records {
        if record.workload_id != req.workload_id {
            return Err(PreDeployRefusal::LeaseAlreadyDeployed(format!(
                "lease {lease_id} is already bound to workload {} on this Agent: one lease \
                 <-> one workload",
                record.workload_id
            )));
        }
    }
    local_state
        .expect_workload(&req.workload_id, &req.lease_id, lease.resource_hash)
        .map_err(|error| {
            PreDeployRefusal::VerificationError(format!("local state write failed: {error}"))
        })?;
    Ok(lease.consumer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::identity::Ed25519IdentityManager;
    use proto::provider_agent_service_server::ProviderAgentService;

    #[test]
    fn missing_workload_maps_to_grpc_not_found() {
        let status = executor_status_error(
            LocalStateError::WorkloadNotFound("missing-workload".to_string()).into(),
        );

        assert_eq!(status.code(), tonic::Code::NotFound);
        assert!(status.message().contains("missing-workload"));
    }

    #[test]
    fn a_counted_give_up_sets_gave_up_and_other_refusals_do_not() {
        let counted = anyhow::Error::new(GaveUpRefusal(
            "the image pull of workload w made no progress for 30s; the place is given up"
                .to_string(),
        ));
        let response = refusal_response(&counted);
        assert!(!response.success && response.gave_up);
        assert_eq!(response.error, counted.to_string());
        // The text alone does not make a counted end: only the type does.
        let text_only = anyhow::anyhow!("the place is given up");
        assert!(!refusal_response(&text_only).gave_up);
        let other = anyhow::anyhow!("lease 7 is not open");
        assert!(!refusal_response(&other).gave_up);
    }

    #[test]
    fn a_record_that_cannot_be_read_is_not_an_unknown_workload() {
        let unknown = record_read_error(LocalStateError::WorkloadNotFound("w1".to_string()));
        assert_eq!(unknown.code(), tonic::Code::NotFound);
        let unreadable = record_read_error(LocalStateError::LockPoisoned);
        assert_eq!(unreadable.code(), tonic::Code::Internal);
    }

    #[test]
    fn other_executor_errors_remain_internal() {
        let status = executor_status_error(anyhow::anyhow!("Docker unavailable"));

        assert_eq!(status.code(), tonic::Code::Internal);
    }

    struct NoopExecutor;

    #[async_trait]
    impl Executor for NoopExecutor {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            unimplemented!("not exercised by MeasureBandwidth tests")
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            unimplemented!("not exercised by MeasureBandwidth tests")
        }
        async fn stop_keeping_volumes(&self, workload_id: &str) -> anyhow::Result<bool> {
            anyhow::ensure!(workload_id != "refused", "refused by the test executor");
            Ok(workload_id == "w1")
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<WorkloadStatus> {
            unimplemented!("not exercised by MeasureBandwidth tests")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<UsageSample> {
            unimplemented!("not exercised by MeasureBandwidth tests")
        }
    }

    /// A minimal Executor double for GetUsageSummary tests: always
    /// returns a fixed UsageSample regardless of input, so the RPC
    /// handler's own signing/hashing/response-shaping logic can be
    /// exercised without a real DockerExecutor/LocalState.
    struct FixedUsageExecutor(UsageSample);

    #[async_trait]
    impl Executor for FixedUsageExecutor {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            unimplemented!("not exercised by GetUsageSummary tests")
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            unimplemented!("not exercised by GetUsageSummary tests")
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<WorkloadStatus> {
            unimplemented!("not exercised by GetUsageSummary tests")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<UsageSample> {
            Ok(self.0.clone())
        }
    }

    /// A real generated Ed25519 identity, backed by a temp key file --
    /// exercising the same production `IdentityManager` implementation
    /// `solve_challenge`/`measure_bandwidth` sign through, not a fake.
    /// The returned `TempDir` must outlive its use (the key file is read
    /// once at generation and then held in memory, but keeping the
    /// directory alive avoids relying on that implementation detail).
    fn test_identity() -> (Arc<dyn IdentityManager>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let identity = Ed25519IdentityManager::generate(dir.path().join("identity.key"))
            .expect("generate identity");
        (Arc::new(identity), dir)
    }

    fn test_server(
        identity_manager: Arc<dyn IdentityManager>,
    ) -> (AgentGrpcServer, tempfile::TempDir) {
        test_server_with_executor(identity_manager, Arc::new(NoopExecutor))
    }

    fn test_server_with_executor(
        identity_manager: Arc<dyn IdentityManager>,
        executor: Arc<dyn Executor>,
    ) -> (AgentGrpcServer, tempfile::TempDir) {
        let (event_bus, _receiver) = mpsc::channel(1);
        // Issue #228 Phase A slice 2: check 4 reads the durable
        // lease_id -> container mapping, so every test server carries a real
        // LocalState. The TempDir must outlive the server (sled holds the
        // directory open), hence the tuple return.
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        let server = AgentGrpcServer {
            config: AgentConfig::default(),
            event_bus,
            identity_manager,
            inventory_manager: Arc::new(InventoryManager::new()),
            executor,
            bandwidth_rate_limiter: BandwidthRateLimiter::new(),
            disconnect_state: DisconnectState::new(),
            // chain_mode = off: the default posture -- no chain, no
            // confirmation queue (required test 9's wiring).
            chain: None,
            confirmations: None,
            local_state,
            provider_events: None,
            pinned_portals: None,
        };
        (server, dir)
    }

    // --- ADR-028: disconnected-mode Deploy refusal ---

    /// "partition" acceptance test, boundary case: exactly
    /// agent_core::disconnect::DISCONNECT_THRESHOLD (3) consecutive
    /// heartbeat failures must trip refusal; two must not -- proven here
    /// by observing the request actually reach the event bus (not
    /// short-circuited by the disconnected-mode check), not merely by
    /// inspecting DisconnectState directly.
    /// Records every envelope the Agent submits, as the Control Plane would see it.
    #[derive(Default)]
    struct RecordingEvents(std::sync::Mutex<Vec<crate::openinfra::shared::v1::EventEnvelope>>);

    #[async_trait::async_trait]
    impl crate::providerevents::EventSubmitter for RecordingEvents {
        async fn submit(
            &self,
            envelope: crate::openinfra::shared::v1::EventEnvelope,
        ) -> anyhow::Result<()> {
            self.0.lock().unwrap().push(envelope);
            Ok(())
        }
    }

    /// Anchors every lease at one fixed block; the chain is not under test here.
    struct FixedLeaseAnchors;

    #[async_trait::async_trait]
    impl crate::providerevents::LeaseAnchorSource for FixedLeaseAnchors {
        async fn anchor_for_lease(
            &self,
            lease_id: u64,
        ) -> anyhow::Result<agent_core::eventlog::ChainAnchor> {
            Ok(agent_core::eventlog::ChainAnchor {
                lease_id,
                block_hash: [1u8; 32],
            })
        }
    }

    /// Waits until `expected` envelopes have arrived, or a short deadline passes.
    /// Attestations are queued, so the RPC can return before they are sent.
    async fn settle(events: &RecordingEvents, expected: usize) {
        for _ in 0..200 {
            if events.0.lock().unwrap().len() >= expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // A short extra pause so an unexpected extra envelope would show up.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    /// The default mode is `off`, which takes no new workload.
    fn verify_config() -> AgentConfig {
        let mut config = AgentConfig::default();
        config.chain.chain_mode = ChainMode::Verify;
        config
    }

    fn attesting_server(
        executor: Arc<dyn Executor>,
        event_bus: mpsc::Sender<AgentEvent>,
        events: Arc<RecordingEvents>,
    ) -> (AgentGrpcServer, tempfile::TempDir) {
        attesting_server_with(executor, event_bus, events, Arc::new(FixedLeaseAnchors))
    }

    fn attesting_server_with(
        executor: Arc<dyn Executor>,
        event_bus: mpsc::Sender<AgentEvent>,
        events: Arc<RecordingEvents>,
        anchors: Arc<dyn crate::providerevents::LeaseAnchorSource>,
    ) -> (AgentGrpcServer, tempfile::TempDir) {
        let (identity, identity_dir) = test_identity();
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state = Arc::new(
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state"),
        );
        struct NoStoredHead;
        #[async_trait::async_trait]
        impl crate::providerevents::ProviderHeadSource for NoStoredHead {
            async fn stored_head(
                &self,
                _subject_id: &[u8],
            ) -> anyhow::Result<Option<crate::openinfra::shared::v1::EventEnvelope>> {
                Ok(None)
            }
        }
        let emitter = Arc::new(crate::providerevents::ProviderEventEmitter::new(
            identity.clone(),
            "provider-a".to_string(),
            events,
            local_state.clone(),
            anchors,
            Arc::new(NoStoredHead),
        ));
        let server = AgentGrpcServer {
            config: verify_config(),
            event_bus,
            identity_manager: identity,
            inventory_manager: Arc::new(InventoryManager::new()),
            executor,
            bandwidth_rate_limiter: BandwidthRateLimiter::new(),
            disconnect_state: DisconnectState::new(),
            chain: None,
            confirmations: None,
            local_state,
            provider_events: Some(emitter),
            pinned_portals: None,
        };
        (server, identity_dir)
    }

    /// PQ6: a busy refusal from the executor reaches the Control Plane as ResourceExhausted on the
    /// Deploy RPC, not as a response with success false, which the Control Plane would count.
    #[tokio::test]
    async fn a_busy_refusal_is_sent_as_resource_exhausted_on_the_rpc() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server(Arc::new(NoopExecutor), event_bus, events.clone());
        tokio::spawn(async move {
            if let Some(AgentEvent::CmdDeploy { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Err(anyhow::Error::new(BusyRefusal(
                    "this Agent has as many image pulls in progress as it allows; retry later"
                        .to_string(),
                ))));
            }
        });
        let status = provider_agent_service_server::ProviderAgentService::deploy(
            &server,
            Request::new(deploy_request(
                "workload-busy",
                "b",
                "busybox:1.36",
                Vec::new(),
                None,
            )),
        )
        .await
        .expect_err("a busy refusal is an RPC error, not a response");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }

    /// Any other refusal stays a response with success false, as before.
    #[tokio::test]
    async fn another_refusal_stays_a_response_not_an_rpc_error() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server(Arc::new(NoopExecutor), event_bus, events.clone());
        tokio::spawn(async move {
            if let Some(AgentEvent::CmdDeploy { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Err(anyhow::anyhow!("image is not pinned")));
            }
        });
        let response = provider_agent_service_server::ProviderAgentService::deploy(
            &server,
            Request::new(deploy_request(
                "workload-refused",
                "c",
                "busybox:1.36",
                Vec::new(),
                None,
            )),
        )
        .await
        .expect("a refusal is a response")
        .into_inner();
        assert!(!response.success);
        assert!(response.error.contains("not pinned"));
    }

    #[tokio::test]
    async fn a_successful_deploy_is_attested_as_running() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server(Arc::new(NoopExecutor), event_bus, events.clone());
        tokio::spawn(async move {
            if let Some(AgentEvent::CmdDeploy { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Ok("container-1".to_string()));
            }
        });
        let response = provider_agent_service_server::ProviderAgentService::deploy(
            &server,
            Request::new(deploy_request(
                "workload-9",
                "9",
                "busybox:1.36",
                Vec::new(),
                None,
            )),
        )
        .await
        .expect("deploy")
        .into_inner();
        assert!(response.success);
        assert_eq!(response.container_id, "container-1");

        settle(&events, 1).await;
        let sent = events.0.lock().unwrap();
        assert_eq!(sent.len(), 1, "one attestation for one successful deploy");
        assert_eq!(sent[0].event_type, "RUNNING");
        assert_eq!(sent[0].subject_id, b"provider-a:workload-9".to_vec());
        assert_eq!(sent[0].sequence, 1);
        let payload: serde_json::Value =
            serde_json::from_slice(&sent[0].payload).expect("payload is JSON");
        assert_eq!(payload["state"], "RUNNING");
        assert_eq!(payload["container_id"], "container-1");
    }

    /// Refuses every anchor, as a lease that is not finalized yet would be.
    struct RefusingAnchors;

    #[async_trait::async_trait]
    impl crate::providerevents::LeaseAnchorSource for RefusingAnchors {
        async fn anchor_for_lease(
            &self,
            _lease_id: u64,
        ) -> anyhow::Result<agent_core::eventlog::ChainAnchor> {
            anyhow::bail!("lease is not finalized on chain")
        }
    }

    /// Never answers, as a stalled RPC would not.
    struct StalledAnchors;

    #[async_trait::async_trait]
    impl crate::providerevents::LeaseAnchorSource for StalledAnchors {
        async fn anchor_for_lease(
            &self,
            _lease_id: u64,
        ) -> anyhow::Result<agent_core::eventlog::ChainAnchor> {
            tokio::time::sleep(Duration::from_secs(60)).await;
            anyhow::bail!("unreachable in the test")
        }
    }

    #[tokio::test]
    async fn a_refused_anchor_does_not_fail_the_deploy() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server_with(
            Arc::new(NoopExecutor),
            event_bus,
            events.clone(),
            Arc::new(RefusingAnchors),
        );
        tokio::spawn(async move {
            if let Some(AgentEvent::CmdDeploy { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Ok("container-1".to_string()));
            }
        });
        let response = provider_agent_service_server::ProviderAgentService::deploy(
            &server,
            Request::new(deploy_request(
                "workload-9",
                "9",
                "busybox:1.36",
                Vec::new(),
                None,
            )),
        )
        .await
        .expect("deploy")
        .into_inner();
        assert!(response.success);
        settle(&events, 0).await;
        assert!(events.0.lock().unwrap().is_empty(), "nothing attested");
    }

    #[tokio::test]
    async fn a_stalled_anchor_does_not_delay_the_stop() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server_with(
            Arc::new(NoopExecutor),
            event_bus,
            events.clone(),
            Arc::new(StalledAnchors),
        );
        server
            .local_state
            .reserve_workload(&workload_record("w1", "9", WorkloadPhase::Running), 8)
            .expect("reserve workload");
        tokio::spawn(async move {
            if let Some(AgentEvent::CmdStop { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Ok(()));
            }
        });
        let started = std::time::Instant::now();
        let response = provider_agent_service_server::ProviderAgentService::stop(
            &server,
            Request::new(StopRequest {
                workload_id: "w1".to_string(),
                ..Default::default()
            }),
        )
        .await
        .expect("stop")
        .into_inner();
        assert!(response.success);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the stop must not wait on the anchor read"
        );
    }

    #[tokio::test]
    async fn a_successful_stop_is_attested_on_the_agents_own_chain() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server(Arc::new(NoopExecutor), event_bus, events.clone());
        server
            .local_state
            .reserve_workload(&workload_record("w1", "9", WorkloadPhase::Running), 8)
            .expect("reserve workload");
        tokio::spawn(async move {
            if let Some(AgentEvent::CmdStop { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Ok(()));
            }
        });
        let response = provider_agent_service_server::ProviderAgentService::stop(
            &server,
            Request::new(StopRequest {
                workload_id: "w1".to_string(),
                ..Default::default()
            }),
        )
        .await
        .expect("stop")
        .into_inner();
        assert!(response.success);

        settle(&events, 1).await;
        let sent = events.0.lock().unwrap();
        assert_eq!(sent.len(), 1, "one attestation for one successful stop");
        assert_eq!(sent[0].event_type, "STOPPED");
        assert_eq!(sent[0].subject_type, "PROVIDER_ATTESTED");
        assert_eq!(sent[0].subject_id, b"provider-a:w1".to_vec());
        assert_eq!(sent[0].sequence, 1);
    }

    /// Knows a container of lease 5 for any workload that has no record.
    struct ForgottenContainer;

    #[async_trait]
    impl Executor for ForgottenContainer {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            anyhow::bail!("not used")
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn unrecorded_lease(&self, _workload_id: &str) -> anyhow::Result<Option<String>> {
            Ok(Some("5".to_string()))
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<WorkloadStatus> {
            anyhow::bail!("not used")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<UsageSample> {
            anyhow::bail!("not used")
        }
    }

    #[tokio::test]
    async fn a_stop_under_another_lease_is_refused_and_nothing_is_given_up() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (mut server, _dir) = attesting_server(Arc::new(ForgottenContainer), event_bus, events);
        server
            .local_state
            .reserve_workload(&workload_record("w1", "9", WorkloadPhase::Running), 8)
            .expect("reserve workload");
        tokio::spawn(async move {
            while let Some(AgentEvent::CmdStop { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Ok(()));
            }
        });
        async fn stop(server: &AgentGrpcServer, workload_id: &str, lease_id: &str) -> tonic::Code {
            provider_agent_service_server::ProviderAgentService::stop(
                server,
                Request::new(StopRequest {
                    workload_id: workload_id.to_string(),
                    lease_id: lease_id.to_string(),
                }),
            )
            .await
            .map_or_else(|status| status.code(), |_| tonic::Code::Ok)
        }
        let refused = tonic::Code::FailedPrecondition;

        // A recorded workload, then one known only by its container.
        for (workload_id, lease_id) in [("w1", "8"), ("forgotten", "6")] {
            assert_eq!(stop(&server, workload_id, lease_id).await, refused);
            let kept = provider_agent_service_server::ProviderAgentService::stop_keeping_data(
                &server,
                Request::new(StopKeepingDataRequest {
                    workload_id: workload_id.to_string(),
                    lease_id: lease_id.to_string(),
                }),
            )
            .await;
            assert_eq!(kept.expect_err("refused").code(), refused);
            assert!(!server.local_state.is_given_up(workload_id).expect("read"));
        }
        // With one Portal key, a Control Plane that names no lease is still obeyed.
        server.pinned_portals = Some(flat_keys(&[1, 2]));
        assert_eq!(stop(&server, "w1", "").await, refused);
        assert!(!server.local_state.is_given_up("w1").expect("read"));
        assert_eq!(stop(&server, "w1", "9").await, tonic::Code::Ok);
        assert_eq!(stop(&server, "forgotten", "5").await, tonic::Code::Ok);
        server.pinned_portals = Some(flat_keys(&[1]));
        assert_eq!(stop(&server, "w1", "").await, tonic::Code::Ok);
    }

    type KeysView = Arc<dyn Fn() -> PortalKeys + Send + Sync>;

    fn flat_keys(keys: &[u8]) -> KeysView {
        let keys: PortalKeys = keys.iter().map(|byte| [*byte; 32]).collect();
        Arc::new(move || keys.clone())
    }

    /// Two Portals. A request with no certificate, as here, is the first one's.
    fn two_portals(first: [u8; 32], second: [u8; 32]) -> KeysView {
        let group = |account: [u8; 32], key: [u8; 32]| agent_core::PortalGroup {
            account: hex::encode(account),
            keys: vec![hex::encode(key)],
            endpoints: Vec::new(),
            server_name: None,
            ca_file: None,
        };
        let keys = PortalKeys::load_with_groups(
            &[],
            None,
            &[group(first, UNKNOWN_CALLER), group(second, [9; 32])],
        )
        .expect("groups");
        Arc::new(move || keys.clone())
    }

    #[tokio::test]
    async fn a_portal_acts_only_on_its_accounts_workloads_and_volumes() {
        use provider_agent_service_server::ProviderAgentService as Service;
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (mut server, _dir) = attesting_server(Arc::new(NoopExecutor), event_bus, events);
        let (own, other) = ([1u8; 32], [2u8; 32]);
        server.pinned_portals = Some(two_portals(own, other));
        for (workload_id, lease_id) in [("mine", "8"), ("theirs", "9")] {
            server
                .local_state
                .reserve_workload(
                    &workload_record(workload_id, lease_id, WorkloadPhase::Running),
                    8,
                )
                .expect("reserve workload");
        }
        for (lease_id, consumer) in [("8", own), ("9", other), ("10", own)] {
            server
                .local_state
                .note_lease_consumer(lease_id, consumer)
                .expect("note");
        }
        tokio::spawn(async move {
            while let Some(AgentEvent::CmdStop { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Ok(()));
            }
        });
        let stop = |workload_id: &str, lease_id: &str| {
            Service::stop(
                &server,
                Request::new(StopRequest {
                    workload_id: workload_id.to_string(),
                    lease_id: lease_id.to_string(),
                }),
            )
        };
        let code = |result: Result<Response<StopResponse>, Status>| {
            result.map_or_else(|status| status.code(), |_| tonic::Code::Ok)
        };

        // Another account's workload, under its lease or under one of one's own.
        assert_eq!(
            code(stop("theirs", "9").await),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            code(stop("theirs", "10").await),
            tonic::Code::FailedPrecondition
        );
        let kept = Service::stop_keeping_data(
            &server,
            Request::new(StopKeepingDataRequest {
                workload_id: "theirs".to_string(),
                lease_id: "9".to_string(),
            }),
        )
        .await;
        assert_eq!(
            kept.expect_err("refused").code(),
            tonic::Code::PermissionDenied
        );
        assert!(!server.local_state.is_given_up("theirs").expect("read"));
        assert_eq!(
            code(stop("mine", "").await),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(code(stop("mine", "8").await), tonic::Code::Ok);

        // Giving up a workload not held yet closes it under that lease only.
        assert_eq!(code(stop("later", "10").await), tonic::Code::Ok);
        assert!(!server.local_state.is_given_up("later").expect("read"));
        let under = |lease_id: &str| {
            server.local_state.reserve_workload(
                &workload_record("later", lease_id, WorkloadPhase::Provisioning),
                8,
            )
        };
        assert!(under("10").is_err());
        under("9").expect("another lease takes the workload id");

        let delete = |volume_id: &str| {
            Service::delete_volume(
                &server,
                Request::new(DeleteVolumeRequest {
                    volume_id: volume_id.to_string(),
                }),
            )
        };
        let volume = "33333333-3333-3333-3333-333333333333";
        server
            .local_state
            .claim_volume(&docker_volume_name(volume), other)
            .expect("claim");
        assert_eq!(
            delete(volume).await.expect_err("refused").code(),
            tonic::Code::PermissionDenied
        );
        // One that is nowhere is deleted already.
        let gone = delete("44444444-4444-4444-4444-444444444444")
            .await
            .expect("answered");
        assert!(gone.into_inner().success);

        // Status and usage are read by the workload's own Portal only.
        for (workload_id, refusal) in [
            ("theirs", tonic::Code::PermissionDenied),
            ("absent", tonic::Code::NotFound),
        ] {
            let status = Service::get_workload_status(
                &server,
                Request::new(GetWorkloadStatusRequest {
                    workload_id: workload_id.to_string(),
                }),
            )
            .await;
            assert_eq!(status.expect_err("refused").code(), refusal);
            let usage = Service::get_usage_summary(
                &server,
                Request::new(GetUsageSummaryRequest {
                    workload_id: workload_id.to_string(),
                }),
            )
            .await;
            assert_eq!(usage.expect_err("refused").code(), refusal);
        }
        server
            .check_portal_read(PortalRight::Account(own), "mine")
            .await
            .expect("its own workload");
    }

    #[tokio::test]
    async fn a_portal_deploys_only_under_its_accounts_leases() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let image =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        let lease = lease_for(account, &definition, image);
        chain.with_lease(7, &lease);
        let (mut server, mut receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let request = || {
            Request::new(deploy_request(
                "workload-7",
                "7",
                image,
                definition.clone(),
                None,
            ))
        };

        server.pinned_portals = Some(two_portals([0x55; 32], lease.consumer));
        let status = server.deploy(request()).await.expect_err("refused");
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");
        assert!(receiver.try_recv().is_err());

        server.pinned_portals = Some(two_portals(lease.consumer, [0x55; 32]));
        let response = drive_deploy(server, receiver, request())
            .await
            .expect("its own lease");
        assert!(response.success);
    }

    #[tokio::test]
    async fn a_stop_that_keeps_the_data_is_attested_once() {
        let events = Arc::new(RecordingEvents::default());
        // Nothing reads the event bus: it never becomes a `Stop`.
        let (event_bus, _receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server(Arc::new(NoopExecutor), event_bus, events.clone());
        for (workload_id, lease_id, phase) in [
            ("w1", "9", WorkloadPhase::Running),
            ("refused", "10", WorkloadPhase::Running),
            ("w2", "11", WorkloadPhase::Failed),
            ("stopping", "12", WorkloadPhase::Stopping),
        ] {
            server
                .local_state
                .reserve_workload(&workload_record(workload_id, lease_id, phase), 8)
                .expect("reserve workload");
        }
        let stop = |workload_id: &str| {
            provider_agent_service_server::ProviderAgentService::stop_keeping_data(
                &server,
                Request::new(StopKeepingDataRequest {
                    workload_id: workload_id.to_string(),
                    ..Default::default()
                }),
            )
        };

        assert!(!stop("refused").await.expect("answer").into_inner().success);
        // Its container may still run, so the caller has to ask again.
        let under_way = stop("stopping").await.expect("answer").into_inner();
        assert!(!under_way.success && !under_way.error.is_empty());
        assert!(stop("w2").await.expect("answer").into_inner().success);
        assert!(stop("w1").await.expect("answer").into_inner().success);
        let unknown = stop("unknown").await.expect_err("unknown workload");
        assert_eq!(unknown.code(), tonic::Code::NotFound);
        // A deployment that was still waiting, with a record or without one,
        // starts nothing after the answer.
        for (workload_id, lease_id) in [("w1", "9"), ("w2", "11"), ("unknown", "13")] {
            let waiting = workload_record(workload_id, lease_id, WorkloadPhase::Provisioning);
            assert!(matches!(
                server.local_state.reserve_workload(&waiting, 8),
                Err(LocalStateError::WorkloadGivenUp(_))
            ));
        }

        settle(&events, 1).await;
        let sent = events.0.lock().unwrap();
        assert_eq!(sent.len(), 1, "only what ran and was stopped");
        assert_eq!(sent[0].event_type, "STOPPED");
        assert_eq!(sent[0].subject_id, b"provider-a:w1".to_vec());
    }

    #[tokio::test]
    async fn no_deployment_starts_after_a_stop() {
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server(
            Arc::new(NoopExecutor),
            event_bus,
            Arc::new(RecordingEvents::default()),
        );
        let local_state = server.local_state.clone();
        let waiting = |id: &str| workload_record(id, "9", WorkloadPhase::Provisioning);
        // Refused from before the stop runs, so none slips in behind it.
        let refused = {
            let local_state = local_state.clone();
            let waiting = waiting("unknown");
            tokio::spawn(async move {
                let Some(AgentEvent::CmdStop { responder, .. }) = receiver.recv().await else {
                    panic!("expected a stop");
                };
                let reserved = local_state.reserve_workload(&waiting, 8);
                let _ = responder.send(Ok(()));
                matches!(reserved, Err(LocalStateError::WorkloadGivenUp(_)))
            })
        };
        let stop = |workload_id: String| {
            provider_agent_service_server::ProviderAgentService::stop(
                &server,
                Request::new(StopRequest {
                    workload_id,
                    ..Default::default()
                }),
            )
        };

        for bad in [String::new(), "w".repeat(65)] {
            let error = stop(bad).await.expect_err("invalid id");
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
        }
        let answer = stop("unknown".to_string()).await.expect("answer");
        assert!(answer.into_inner().success);
        assert!(refused.await.expect("joined"));
        local_state
            .reserve_workload(&waiting("another"), 8)
            .expect("another workload");
    }

    #[tokio::test]
    async fn a_refused_stop_is_not_attested() {
        let events = Arc::new(RecordingEvents::default());
        let (event_bus, mut receiver) = mpsc::channel(4);
        let (server, _dir) = attesting_server(Arc::new(NoopExecutor), event_bus, events.clone());
        tokio::spawn(async move {
            if let Some(AgentEvent::CmdStop { responder, .. }) = receiver.recv().await {
                let _ = responder.send(Err("no such workload".to_string()));
            }
        });
        let response = provider_agent_service_server::ProviderAgentService::stop(
            &server,
            Request::new(StopRequest {
                workload_id: "w1".to_string(),
                ..Default::default()
            }),
        )
        .await
        .expect("stop")
        .into_inner();
        assert!(!response.success);
        assert!(events.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn deploy_is_allowed_below_the_disconnect_threshold() {
        let (identity, _dir) = test_identity();
        let (event_bus, mut receiver) = mpsc::channel(1);
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state = Arc::new(
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state"),
        );
        let server = Arc::new(AgentGrpcServer {
            config: verify_config(),
            event_bus,
            identity_manager: identity,
            inventory_manager: Arc::new(InventoryManager::new()),
            executor: Arc::new(NoopExecutor),
            bandwidth_rate_limiter: BandwidthRateLimiter::new(),
            disconnect_state: DisconnectState::new(),
            chain: None,
            confirmations: None,
            local_state,
            provider_events: None,
            pinned_portals: None,
        });
        server.disconnect_state.record_failure();
        server.disconnect_state.record_failure();
        assert!(!server.disconnect_state.is_disconnected());

        let request = Request::new(DeployRequest {
            workload_id: "11111111-1111-1111-1111-111111111111".to_string(),
            lease_id: "11111111-1111-1111-1111-111111111111".to_string(),
            image:
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            limits: None,
            lease_end: None,
            ..Default::default()
        });
        let deploy_server = server.clone();
        let handle = tokio::spawn(async move { deploy_server.deploy(request).await });

        let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("event bus recv must not time out below the disconnect threshold")
            .expect("event bus must have an event");
        let AgentEvent::CmdDeploy { responder, .. } = event else {
            panic!("expected a CmdDeploy event");
        };
        let _ = responder.send(Ok("container-1".to_string()));

        let response = handle
            .await
            .expect("deploy task joined")
            .expect("deploy must not be refused below the threshold")
            .into_inner();
        assert!(response.success);
        assert_eq!(response.container_id, "container-1");
    }

    #[tokio::test]
    async fn deploy_is_refused_once_disconnected() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);
        for _ in 0..agent_core::disconnect::DISCONNECT_THRESHOLD {
            server.disconnect_state.record_failure();
        }
        assert!(server.disconnect_state.is_disconnected());

        let request = Request::new(DeployRequest {
            workload_id: "11111111-1111-1111-1111-111111111111".to_string(),
            lease_id: "11111111-1111-1111-1111-111111111111".to_string(),
            image:
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            limits: None,
            lease_end: None,
            ..Default::default()
        });
        let status = server
            .deploy(request)
            .await
            .expect_err("Deploy must be refused while disconnected");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains("disconnected"));
    }

    #[tokio::test]
    async fn deploy_over_the_push_path_refuses_secrets_and_never_reaches_the_executor() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);
        let status = server
            .deploy(Request::new(DeployRequest {
                workload_id: "11111111-1111-1111-1111-111111111111".to_string(),
                lease_id: "1".to_string(),
                image: "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                secrets: vec![SecretFile {
                    name: "db-password".to_string(),
                    value: b"CANARY-VALUE-123".to_vec(),
                }],
                ..Default::default()
            }))
            .await
            .expect_err("a push carrying secrets must be refused");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("ADR-051"), "{}", status.message());
        assert!(!status.message().contains("CANARY-VALUE-123"));
    }

    /// ADR-057 Amendment 4: a tenant key arrives only through a verified spec. A push
    /// carrying field 20 is refused before it reaches the executor.
    #[tokio::test]
    async fn deploy_over_the_push_path_refuses_a_tenant_key_and_never_reaches_the_executor() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);
        let status = server
            .deploy(Request::new(DeployRequest {
                workload_id: "22222222-2222-2222-2222-222222222222".to_string(),
                lease_id: "1".to_string(),
                image: "busybox:1.36".to_string(),
                tenant_public_key: vec![7u8; 1984],
                ..Default::default()
            }))
            .await
            .expect_err("a push carrying a tenant key must be refused");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(
            status.message().contains("field 20"),
            "{}",
            status.message()
        );
    }

    /// ADR-052 amendment 2: the push path checks no image signature, so it refuses a policy.
    #[tokio::test]
    async fn deploy_over_the_push_path_refuses_a_signer_policy_and_never_reaches_the_executor() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);
        let status = server
            .deploy(Request::new(DeployRequest {
                workload_id: "22222222-2222-2222-2222-222222222222".to_string(),
                lease_id: "1".to_string(),
                image: "busybox:1.36".to_string(),
                image_signer_policy: Some(Default::default()),
                ..Default::default()
            }))
            .await
            .expect_err("a push carrying a signer policy must be refused");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(
            status
                .message()
                .contains("not checked for this kind of workload"),
            "{}",
            status.message()
        );
    }

    #[tokio::test]
    async fn deploy_over_the_push_path_refuses_volumes_that_would_not_be_mounted() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);
        let volumes = vec![proto::VolumeAttachment {
            volume_id: "33333333-3333-3333-3333-333333333333".to_string(),
            mount_path: "/data".to_string(),
            read_only: false,
        }];
        let base = DeployRequest {
            workload_id: "22222222-2222-2222-2222-222222222222".to_string(),
            lease_id: "1".to_string(),
            image: "busybox:1.36".to_string(),
            volumes,
            ..Default::default()
        };
        let mut vm = base.clone();
        vm.runtime = proto::Runtime::Vm as i32;
        let mut function = base.clone();
        function.function = Some(Default::default());
        for (request, what) in [(vm, "a VM"), (function, "a function")] {
            let status = server
                .deploy(Request::new(request))
                .await
                .expect_err("the volumes would not be mounted");
            assert_eq!(status.code(), tonic::Code::FailedPrecondition);
            assert!(
                status.message().contains(&format!("not mounted in {what}")),
                "{}",
                status.message()
            );
        }
        let mut database = base.clone();
        database.database = Some(Default::default());
        assert!(refuse_unmounted_volumes(&database).is_err());
        assert!(refuse_unmounted_volumes(&base).is_ok());
    }

    #[tokio::test]
    async fn deploy_is_allowed_again_immediately_after_reconnecting() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);
        for _ in 0..agent_core::disconnect::DISCONNECT_THRESHOLD {
            server.disconnect_state.record_failure();
        }
        assert!(server.disconnect_state.is_disconnected());
        server.disconnect_state.record_success();
        assert!(!server.disconnect_state.is_disconnected());
    }

    /// ADR-044 §5 (Phase B, issue #228) amends ADR-028 §2: in
    /// `chain_mode = pull` the Control Plane disconnect gate is DROPPED for
    /// new work -- the chain's readiness gate (check 0, exercised by the
    /// check tests above) is what gates new work in pull mode. Losing the
    /// Control Plane no longer stops a provider from taking work. `off` and
    /// `verify` keep ADR-028's gate exactly (proven by
    /// `deploy_is_refused_once_disconnected`, which runs the default `off`
    /// config).
    #[tokio::test]
    async fn deploy_is_allowed_while_disconnected_in_pull_mode() {
        let (identity, _dir) = test_identity();
        let (event_bus, mut receiver) = mpsc::channel(1);
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state = Arc::new(
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state"),
        );
        let mut config = AgentConfig::default();
        config.chain.chain_mode = ChainMode::Pull;
        let server = Arc::new(AgentGrpcServer {
            config,
            event_bus,
            identity_manager: identity,
            inventory_manager: Arc::new(InventoryManager::new()),
            executor: Arc::new(NoopExecutor),
            bandwidth_rate_limiter: BandwidthRateLimiter::new(),
            disconnect_state: DisconnectState::new(),
            // The gate test is about the DISCONNECT gate, not the chain
            // checks: no verifier injected (the watch/verification wiring
            // is exercised by the check tests and agent-chain's own).
            chain: None,
            confirmations: None,
            local_state,
            provider_events: None,
            pinned_portals: None,
        });
        for _ in 0..agent_core::disconnect::DISCONNECT_THRESHOLD {
            server.disconnect_state.record_failure();
        }
        assert!(server.disconnect_state.is_disconnected());

        let request = Request::new(DeployRequest {
            workload_id: "11111111-1111-1111-1111-111111111111".to_string(),
            lease_id: "11111111-1111-1111-1111-111111111111".to_string(),
            image:
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            limits: None,
            lease_end: None,
            ..Default::default()
        });
        let deploy_server = server.clone();
        let handle = tokio::spawn(async move { deploy_server.deploy(request).await });

        // The request reaches the event bus: the disconnect gate did not
        // short-circuit it (ADR-044 §5's amendment, at the handler's
        // insertion point).
        let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the deploy must reach the event bus in pull mode while disconnected")
            .expect("event bus must have an event");
        let AgentEvent::CmdDeploy { responder, .. } = event else {
            panic!("expected a CmdDeploy event");
        };
        let _ = responder.send(Ok("container-1".to_string()));

        let response = handle
            .await
            .expect("deploy task joined")
            .expect("deploy must not be refused by the disconnect gate in pull mode")
            .into_inner();
        assert!(response.success);
        assert_eq!(response.container_id, "container-1");
    }

    #[tokio::test]
    async fn valid_probe_succeeds_and_hash_and_signature_verify() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity.clone());

        let upload_payload = vec![7u8; 1024];
        let request = Request::new(MeasureBandwidthRequest {
            probe_id: "probe-1".to_string(),
            upload_payload: upload_payload.clone(),
            requested_download_bytes: 512,
        });

        let response = server
            .measure_bandwidth(request)
            .await
            .expect("measure_bandwidth")
            .into_inner();

        let mut hasher = Sha256::new();
        hasher.update(&upload_payload);
        assert_eq!(response.upload_payload_hash, hasher.finalize().to_vec());
        assert_eq!(response.download_payload.len(), 512);
        assert_eq!(response.probe_id, "probe-1");

        let signed = bandwidth_signed_bytes(
            &response.probe_id,
            &response.upload_payload_hash,
            &response.download_payload,
            response.server_processing_ms,
        );
        let public_key_hex = identity.get_public_key().await.expect("public key");
        let public_key = hex::decode(public_key_hex).expect("hex decode public key");
        assert!(identity
            .verify(&signed, &response.signature, &public_key)
            .await
            .expect("verify signature"));

        // A tampered signature must not verify -- confirms the check above
        // is actually exercising real verification, not vacuously true.
        let mut tampered = response.signature.clone();
        tampered[0] ^= 0xFF;
        assert!(!identity
            .verify(&signed, &tampered, &public_key)
            .await
            .expect("verify tampered signature"));
    }

    #[tokio::test]
    async fn oversized_upload_payload_is_rejected() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);

        let request = Request::new(MeasureBandwidthRequest {
            probe_id: "probe-oversized-upload".to_string(),
            upload_payload: vec![0u8; MAX_BANDWIDTH_PROBE_BYTES + 1],
            requested_download_bytes: 0,
        });

        let status = server
            .measure_bandwidth(request)
            .await
            .expect_err("oversized upload_payload must be rejected");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }

    #[tokio::test]
    async fn oversized_requested_download_bytes_is_rejected() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);

        let request = Request::new(MeasureBandwidthRequest {
            probe_id: "probe-oversized-download".to_string(),
            upload_payload: vec![],
            requested_download_bytes: (MAX_BANDWIDTH_PROBE_BYTES + 1) as u32,
        });

        let status = server
            .measure_bandwidth(request)
            .await
            .expect_err("oversized requested_download_bytes must be rejected");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }

    #[tokio::test]
    async fn empty_probe_id_is_rejected() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);

        let request = Request::new(MeasureBandwidthRequest {
            probe_id: String::new(),
            upload_payload: vec![],
            requested_download_bytes: 0,
        });

        let status = server
            .measure_bandwidth(request)
            .await
            .expect_err("empty probe_id must be rejected");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn download_payload_length_exactly_matches_the_request() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);

        let request = Request::new(MeasureBandwidthRequest {
            probe_id: "probe-exact-length".to_string(),
            upload_payload: vec![],
            requested_download_bytes: 12_345,
        });

        let response = server
            .measure_bandwidth(request)
            .await
            .expect("measure_bandwidth")
            .into_inner();
        assert_eq!(response.download_payload.len(), 12_345);
    }

    /// Two concurrent calls sharing the same probe_id must not corrupt
    /// each other's result -- a concurrency-safety check (the handler has
    /// no business-logic reason to reject a repeated probe_id; the server
    /// deliberately does not enforce probe_id uniqueness).
    #[tokio::test]
    async fn concurrent_calls_with_the_same_probe_id_do_not_cross_talk() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);
        let server = Arc::new(server);

        let upload_a = vec![1u8; 4096];
        let upload_b = vec![2u8; 8192];

        let server_a = server.clone();
        let upload_a_clone = upload_a.clone();
        let task_a = tokio::spawn(async move {
            let request = Request::new(MeasureBandwidthRequest {
                probe_id: "shared-probe-id".to_string(),
                upload_payload: upload_a_clone,
                requested_download_bytes: 256,
            });
            server_a
                .measure_bandwidth(request)
                .await
                .expect("measure_bandwidth a")
                .into_inner()
        });

        let server_b = server.clone();
        let upload_b_clone = upload_b.clone();
        let task_b = tokio::spawn(async move {
            let request = Request::new(MeasureBandwidthRequest {
                probe_id: "shared-probe-id".to_string(),
                upload_payload: upload_b_clone,
                requested_download_bytes: 512,
            });
            server_b
                .measure_bandwidth(request)
                .await
                .expect("measure_bandwidth b")
                .into_inner()
        });

        let response_a = task_a.await.expect("task a joined");
        let response_b = task_b.await.expect("task b joined");

        let mut hasher_a = Sha256::new();
        hasher_a.update(&upload_a);
        assert_eq!(response_a.upload_payload_hash, hasher_a.finalize().to_vec());
        assert_eq!(response_a.download_payload.len(), 256);

        let mut hasher_b = Sha256::new();
        hasher_b.update(&upload_b);
        assert_eq!(response_b.upload_payload_hash, hasher_b.finalize().to_vec());
        assert_eq!(response_b.download_payload.len(), 512);
    }

    #[test]
    fn rate_limiter_blocks_a_caller_once_its_window_budget_is_exhausted() {
        let limiter = BandwidthRateLimiter::new();
        let caller = [7u8; 32];
        for _ in 0..BANDWIDTH_RATE_LIMIT_MAX_CALLS {
            assert!(
                limiter.allow(caller),
                "expected a call under budget to be allowed"
            );
        }
        assert!(
            !limiter.allow(caller),
            "expected a call over budget to be rejected"
        );
        // A different caller has its own independent budget.
        assert!(limiter.allow([9u8; 32]));
    }

    #[tokio::test]
    async fn rate_limit_exceeded_is_reported_as_resource_exhausted() {
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server(identity);

        let make_request = || {
            Request::new(MeasureBandwidthRequest {
                probe_id: "probe-rate-limit".to_string(),
                upload_payload: vec![],
                requested_download_bytes: 0,
            })
        };
        for _ in 0..BANDWIDTH_RATE_LIMIT_MAX_CALLS {
            server
                .measure_bandwidth(make_request())
                .await
                .expect("call under budget must succeed");
        }
        let status = server
            .measure_bandwidth(make_request())
            .await
            .expect_err("call over budget must be rejected");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }

    #[test]
    fn caller_public_key_falls_back_to_unknown_when_no_peer_certificate_is_present() {
        let request: Request<MeasureBandwidthRequest> =
            Request::new(MeasureBandwidthRequest::default());
        assert_eq!(caller_public_key(&request), UNKNOWN_CALLER);
    }

    #[test]
    fn extract_ed25519_raw_public_key_matches_a_real_self_signed_certificate() {
        use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519};

        let key_pair = KeyPair::generate_for(&PKCS_ED25519).expect("generate key");
        let raw_key: [u8; 32] = key_pair
            .public_key_raw()
            .try_into()
            .expect("32-byte raw key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(DnType::CommonName, "bandwidth-probe-test");
        let cert = params.self_signed(&key_pair).expect("self-sign");

        let extracted =
            extract_ed25519_raw_public_key(&cert.der()[..]).expect("parse Ed25519 certificate");
        assert_eq!(extracted, raw_key);
    }

    #[test]
    fn bandwidth_signed_bytes_changes_when_any_field_changes() {
        let base = bandwidth_signed_bytes("probe", &[1u8; 32], b"payload", 42);
        assert_ne!(
            base,
            bandwidth_signed_bytes("other", &[1u8; 32], b"payload", 42)
        );
        assert_ne!(
            base,
            bandwidth_signed_bytes("probe", &[2u8; 32], b"payload", 42)
        );
        assert_ne!(
            base,
            bandwidth_signed_bytes("probe", &[1u8; 32], b"different", 42)
        );
        assert_ne!(
            base,
            bandwidth_signed_bytes("probe", &[1u8; 32], b"payload", 43)
        );
    }

    fn fixed_usage_sample() -> UsageSample {
        UsageSample {
            lease_id: "lease-1".to_string(),
            sequence: 1,
            period_start: 1_700_000_000,
            period_end: 1_700_000_900,
            cpu_core_seconds: 0,
            ram_mb_seconds: 0,
            storage_gb_seconds: 0,
            network_egress_mb: 0,
            network_ingress_mb: 0,
            gpu_seconds: 0,
            final_statement: false,
        }
    }

    #[tokio::test]
    async fn get_usage_summary_returns_a_signature_that_verifies_against_the_response() {
        let (identity, _dir) = test_identity();
        let (server, _state_dir) = test_server_with_executor(
            identity.clone(),
            Arc::new(FixedUsageExecutor(fixed_usage_sample())),
        );

        let response = server
            .get_usage_summary(Request::new(GetUsageSummaryRequest {
                workload_id: "workload-1".to_string(),
            }))
            .await
            .expect("get_usage_summary")
            .into_inner();

        let summary = response.summary.expect("summary is present");
        assert_eq!(summary.workload_id, "workload-1");
        assert_eq!(summary.lease_id, "lease-1");
        assert_eq!(summary.sequence, 1);
        assert_eq!(summary.metering_schema_version, METERING_SCHEMA_VERSION);

        let signed = metering_signed_bytes(&NO_CHAIN, &summary);
        let public_key_hex = identity.get_public_key().await.expect("public key");
        let public_key = hex::decode(public_key_hex).expect("hex decode public key");
        assert!(identity
            .verify(&signed, &response.signature, &public_key)
            .await
            .expect("verify signature"));

        let mut hasher = Sha256::new();
        hasher.update(&signed);
        assert_eq!(response.evidence_hash, hex::encode(hasher.finalize()));

        // A tampered signature must not verify.
        let mut tampered = response.signature.clone();
        tampered[0] ^= 0xFF;
        assert!(!identity
            .verify(&signed, &tampered, &public_key)
            .await
            .expect("verify tampered signature"));
    }

    /// ADR-050 stage 1: the response also carries a composite signature over
    /// the same canonical bytes, verifiable under the shared context with the
    /// composite public key whose Ed25519 half is the identity key.
    #[tokio::test]
    async fn get_usage_summary_carries_a_verifiable_composite_signature() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let concrete = Ed25519IdentityManager::generate(dir.path().join("identity.key"))
            .expect("generate identity");
        let composite_public_key = concrete
            .composite_identity()
            .expect("composite identity")
            .public_key();
        let identity: Arc<dyn IdentityManager> = Arc::new(concrete);
        let (server, _state_dir) = test_server_with_executor(
            identity.clone(),
            Arc::new(FixedUsageExecutor(fixed_usage_sample())),
        );

        let response = server
            .get_usage_summary(Request::new(GetUsageSummaryRequest {
                workload_id: "workload-1".to_string(),
            }))
            .await
            .expect("get_usage_summary")
            .into_inner();
        let signed =
            metering_signed_bytes(&NO_CHAIN, &response.summary.expect("summary is present"));

        assert_eq!(METERING_COMPOSITE_CONTEXT, "openinfra/metering/v1");
        assert_eq!(
            agent_core::composite::verify(
                &composite_public_key,
                METERING_COMPOSITE_CONTEXT,
                &signed,
                &response.composite_signature
            ),
            Ok(())
        );
        // The legacy Ed25519 signature is still there (pallet-escrow verifies it).
        assert_eq!(response.signature.len(), 64);
        // A signature for another surface does not verify as metering evidence.
        let join = identity
            .sign_composite("openinfra/join/v1", &signed)
            .await
            .expect("sign")
            .expect("composite signature");
        assert!(agent_core::composite::verify(
            &composite_public_key,
            METERING_COMPOSITE_CONTEXT,
            &signed,
            &join
        )
        .is_err());
    }

    #[tokio::test]
    async fn get_usage_summary_rejects_empty_workload_id() {
        let (identity, _dir) = test_identity();
        let (server, _state_dir) =
            test_server_with_executor(identity, Arc::new(FixedUsageExecutor(fixed_usage_sample())));
        let status = server
            .get_usage_summary(Request::new(GetUsageSummaryRequest {
                workload_id: String::new(),
            }))
            .await
            .expect_err("empty workload_id must be rejected");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn get_usage_summary_maps_unknown_workload_to_not_found() {
        struct MissingWorkloadExecutor;
        #[async_trait]
        impl Executor for MissingWorkloadExecutor {
            async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
                unimplemented!()
            }
            async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
                unimplemented!()
            }
            async fn get_status(&self, _workload_id: &str) -> anyhow::Result<WorkloadStatus> {
                unimplemented!()
            }
            async fn usage_summary(
                &self,
                workload_id: &str,
                _now: u64,
                _max_period_seconds: u64,
            ) -> anyhow::Result<UsageSample> {
                Err(LocalStateError::WorkloadNotFound(workload_id.to_string()).into())
            }
        }
        let (identity, _dir) = test_identity();
        let (server, _dir) = test_server_with_executor(identity, Arc::new(MissingWorkloadExecutor));
        let status = server
            .get_usage_summary(Request::new(GetUsageSummaryRequest {
                workload_id: "missing".to_string(),
            }))
            .await
            .expect_err("unknown workload must be rejected");
        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    // ADR-029 §6's cross-language pin, the same convention
    // heartbeat_signing_payload_wire_bytes_are_a_pinned_cross_language_fixture
    // (agent-cli/src/main.rs) already established: a fixed-field summary,
    // its pinned canonical-byte hex, and the Ed25519 signature over it
    // with a fixed 32-byte seed key. Mirrored byte-for-byte in
    // control-plane/internal/metering/signing_test.go -- a mismatch there
    // means Go's verification has drifted from this encoding.
    #[tokio::test]
    async fn metering_signed_bytes_are_a_pinned_cross_language_fixture() {
        let summary = MeteringSummary {
            workload_id: "22222222-2222-2222-2222-222222222222".to_string(),
            lease_id: "42".to_string(),
            sequence: 7,
            period_start: 1_700_000_000,
            period_end: 1_700_003_600,
            metering_schema_version: 1,
            cpu_core_seconds: 3600,
            ram_mb_seconds: 16_384_000,
            storage_gb_seconds: 100,
            network_egress_mb: 512,
            network_ingress_mb: 256,
            gpu_seconds: 0,
            final_statement: false,
        };
        let signed = metering_signed_bytes(&[0x45; 32], &summary);

        const EXPECTED_WIRE_BYTES_HEX: &str = "6f70656e696e6672612d6d65746572696e672d76330045454545454545454545454545454545454545454545454545454545454545450000002432323232323232322d323232322d323232322d323232322d3232323232323232323232320000000234320000000000000007000000006553f100000000006553ff10000000010000000000000e100000000000fa0000000000000000006400000000000002000000000000000100000000000000000000";
        assert_eq!(
            hex::encode(&signed),
            EXPECTED_WIRE_BYTES_HEX,
            "encoded signed bytes changed -- update this fixture and the \
             mirrored one in signing_test.go together"
        );

        let directory = tempfile::tempdir().expect("temp dir");
        let key_path = directory.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &[0x02u8; 32]).expect("write fixed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("load fixed-seed identity");
        let public_key = identity.get_public_key().await.expect("public key");
        let signature = identity.sign(&signed).await.expect("sign fixture");
        assert!(identity
            .verify(
                &signed,
                &signature,
                &hex::decode(&public_key).expect("hex decode")
            )
            .await
            .expect("verify fixture signature"));
        // Pinned for signing_test.go's mirrored Go-side verification
        // fixture (Ed25519 signature over EXPECTED_WIRE_BYTES_HEX with
        // seed key [0x02; 32]) -- asserted here too so a future change to
        // either side's Ed25519 stack is caught locally, not only in Go.
        assert_eq!(
            public_key,
            "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"
        );
        assert_eq!(
            hex::encode(&signature),
            "24b200481de77c70d488f72f471ea45b8ed1446bb96a9136680b84fc24da2ef\
             d8ae54da452cb673da74cd543098da10d713d696e4de4ca11c16c76a1960a18\
             07"
        );
    }

    // =========================================================================
    // Issue #228 Phase A slice 2: the four pre-deploy checks (ADR-044 §3,
    // design §3) -- each refusal named and distinct (design §3.4 / §7.3's
    // item-by-item list, ADR-044 required test 2), the success path with the
    // provider-signed confirmation (required test 3), the idempotent retry,
    // `chain_mode = off` equivalence (required test 9), and the bounded
    // verification timeout.
    // =========================================================================

    use crate::openinfra::shared::v1::{Bandwidth, ResourceRequirements, WorkloadDefinition};
    use agent_chain::codec::{self, Lease, LeaseState, SchedulingRecord};
    use agent_chain::verifier::{
        ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
    };
    use agent_core::local_state::{WorkloadPhase, WorkloadRecord, WorkloadRuntime};

    /// An in-memory [`ChainVerifier`] double for the check tests: storage
    /// backed by the codec's REAL key derivations and decoders (so
    /// `read_lease`/`read_scheduled`/`read_confirmation` exercise the
    /// production read path), a configurable runtime version (check 0's
    /// exact-match gate), a configurable read hang (the timeout test), and a
    /// recording submission channel that can simulate inclusion (the success
    /// path).
    struct MockChain {
        storage: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        finalized_number: u64,
        spec_version: u32,
        confirm_on_submit: bool,
        submissions: Mutex<Vec<Vec<u8>>>,
        nonce: std::sync::atomic::AtomicU64,
        hang_reads: bool,
    }

    impl MockChain {
        fn new() -> Self {
            Self {
                storage: Mutex::new(HashMap::new()),
                finalized_number: 100,
                spec_version: 14,
                confirm_on_submit: true,
                submissions: Mutex::new(Vec::new()),
                nonce: std::sync::atomic::AtomicU64::new(0),
                hang_reads: false,
            }
        }

        fn with_lease(&self, lease_id: u64, lease: &Lease) -> &Self {
            self.storage
                .lock()
                .unwrap()
                .insert(codec::leases_storage_key(lease_id), lease.encode());
            self
        }

        fn with_scheduled(&self, lease_id: u64, record: &SchedulingRecord) -> &Self {
            self.storage.lock().unwrap().insert(
                codec::scheduled_leases_storage_key(lease_id),
                record.encode(),
            );
            self
        }

        fn with_confirmation(&self, lease_id: u64, block: u32) -> &Self {
            self.storage.lock().unwrap().insert(
                codec::deploy_confirmations_storage_key(lease_id),
                block.to_le_bytes().to_vec(),
            );
            self
        }

        fn confirmation(&self, lease_id: u64) -> u32 {
            match self
                .storage
                .lock()
                .unwrap()
                .get(&codec::deploy_confirmations_storage_key(lease_id))
            {
                Some(bytes) => u32::from_le_bytes(bytes.as_slice().try_into().expect("4 bytes")),
                None => 0,
            }
        }

        fn submissions(&self) -> std::sync::MutexGuard<'_, Vec<Vec<u8>>> {
            self.submissions.lock().unwrap()
        }
    }

    #[async_trait]
    impl ChainVerifier for MockChain {
        fn source_name(&self) -> &'static str {
            "mock"
        }

        async fn finalized_head(&self) -> Result<FinalizedHead, agent_chain::verifier::ChainError> {
            Ok(FinalizedHead {
                hash: [7u8; 32],
                number: self.finalized_number,
            })
        }

        async fn runtime_version(
            &self,
        ) -> Result<RuntimeVersionInfo, agent_chain::verifier::ChainError> {
            Ok(RuntimeVersionInfo {
                spec_version: self.spec_version,
                transaction_version: 7,
            })
        }

        async fn lag_status(&self) -> Result<LagStatus, agent_chain::verifier::ChainError> {
            Ok(LagStatus {
                finalized: FinalizedHead {
                    hash: [7u8; 32],
                    number: self.finalized_number,
                },
                announced: None,
                finalized_head_stale: None,
            })
        }

        async fn read_storage_finalized(
            &self,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, agent_chain::verifier::ChainError> {
            if self.hang_reads {
                // Far beyond any test's verification budget: the bounded
                // timeout must fire first (design §3.4: expiry is a refusal,
                // never a hang).
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            Ok(self.storage.lock().unwrap().get(key).cloned())
        }

        async fn read_storage_keys_paged(
            &self,
            prefix: &[u8],
            count: u32,
            start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, agent_chain::verifier::ChainError> {
            // The deploy-path tests never enumerate (the watch loop is
            // agent-chain's, tested there); the honest in-memory semantics
            // keep the mock a faithful seam double regardless.
            let mut keys: Vec<Vec<u8>> = self
                .storage
                .lock()
                .unwrap()
                .keys()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect();
            keys.sort();
            if let Some(start) = start_key {
                keys.retain(|key| key.as_slice() > start);
            }
            keys.truncate(count as usize);
            Ok(keys)
        }

        async fn signing_genesis_hash(
            &self,
        ) -> Result<[u8; 32], agent_chain::verifier::ChainError> {
            Ok([0xaa; 32])
        }

        async fn account_nonce(
            &self,
            _account: &[u8; 32],
        ) -> Result<u64, agent_chain::verifier::ChainError> {
            Ok(self.nonce.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
        }

        async fn submit_extrinsic(
            &self,
            extrinsic: &[u8],
        ) -> Result<(), agent_chain::verifier::ChainError> {
            self.submissions.lock().unwrap().push(extrinsic.to_vec());
            if self.confirm_on_submit {
                // Simulate inclusion: the call is the extrinsic's tail --
                // pallet index ++ call index ++ lease_id (8-byte LE u64).
                let call = &extrinsic[extrinsic.len() - 10..];
                if call[..2] == [19u8, 4u8] {
                    let mut lease_id = [0u8; 8];
                    lease_id.copy_from_slice(&call[2..]);
                    let lease_id = u64::from_le_bytes(lease_id);
                    self.storage.lock().unwrap().insert(
                        codec::deploy_confirmations_storage_key(lease_id),
                        (self.finalized_number as u32).to_le_bytes().to_vec(),
                    );
                }
            }
            Ok(())
        }

        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            ExpectedRuntimeVersion {
                spec_version: 14,
                transaction_version: 7,
            }
        }

        fn max_finality_lag(&self) -> u64 {
            20
        }

        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(60)
        }
    }

    /// The Agent's on-chain account: its identity public key (ADR-044
    /// §1.2), decoded the same way agent-cli wires the submitter.
    async fn account_of(identity: &Arc<dyn IdentityManager>) -> [u8; 32] {
        let public_key = identity.get_public_key().await.expect("public key");
        hex::decode(public_key)
            .expect("hex public key")
            .as_slice()
            .try_into()
            .expect("32-byte account")
    }

    /// A committed `WorkloadDefinition` (the exact bytes the Control Plane
    /// hashed), encoded with prost -- the same bytes field 10 carries.
    fn definition(cpu: f32, ram_mb: i64, egress_mbps: Option<i32>) -> Vec<u8> {
        WorkloadDefinition {
            workload_id: "workload-7".to_string(),
            profile: 1,
            requirements: Some(ResourceRequirements {
                cpu,
                ram_mb,
                storage_gb: 10,
                gpu_count: 0,
                bandwidth: egress_mbps.map(|egress| Bandwidth {
                    egress_mbps: egress,
                    ..Default::default()
                }),
            }),
            constraints: None,
            duration_seconds: 3600,
            replica_group_id: String::new(),
            replica_index: 0,
        }
        .encode_to_vec()
    }

    /// The finalized lease for (account, definition, image): the production
    /// `canonicalResourceHash` commitment over the same bytes.
    fn lease_for(account: [u8; 32], definition: &[u8], image: &str) -> Lease {
        Lease {
            provider: account,
            consumer: [0x22; 32],
            resource_hash: canonical_resource_hash_v1(definition, image.as_bytes()),
            start: 90,
            end: 200,
            state: LeaseState::Active,
        }
    }

    fn deploy_request(
        workload_id: &str,
        lease_id: &str,
        image: &str,
        definition: Vec<u8>,
        limits: Option<ResourceLimits>,
    ) -> DeployRequest {
        DeployRequest {
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image: image.to_string(),
            limits,
            lease_end: None,
            runtime: 1, // RUNTIME_CONTAINER
            workload_definition: definition,
            ..Default::default()
        }
    }

    fn limits(cpu_cores: f32, memory_mb: i64, egress_mbps: i32) -> ResourceLimits {
        ResourceLimits {
            gpu_count: 0,
            cpu_cores,
            memory_mb,
            egress_mbps,
        }
    }

    #[test]
    fn dp14_a_database_record_of_the_lease_is_not_a_workload_of_it() {
        let records = vec![
            workload_record("pgdb-abc", "7", WorkloadPhase::Running),
            workload_record("w-1", "7", WorkloadPhase::Running),
        ];
        let kept = super::workloads_of_lease_without_databases(records);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].workload_id, "w-1");
    }

    pub(crate) fn workload_record(
        workload_id: &str,
        lease_id: &str,
        phase: WorkloadPhase,
    ) -> WorkloadRecord {
        WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image:
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            spec_hash: [0x42; 32],
            container_id: Some(format!("container-{workload_id}")),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(17_000_003_600),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        }
    }

    /// An executor whose deploy always confirms RUNNING (the success-path
    /// tests need the handler's post-executor branch, not NoopExecutor's
    /// unimplemented!()).
    struct ContainerOkExecutor;

    #[async_trait]
    impl Executor for ContainerOkExecutor {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            Ok("container-1".to_string())
        }
        async fn stop(&self, _workload_id: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<WorkloadStatus> {
            unimplemented!("not exercised by the check tests")
        }
        async fn usage_summary(
            &self,
            _workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<UsageSample> {
            unimplemented!("not exercised by the check tests")
        }
    }

    /// A server wired the way agent-cli wires `chain_mode = verify` (chain +
    /// confirmations + local_state) or `off` (all None / the durable state
    /// only), with a known event-bus receiver for the success-path tests.
    fn verify_test_server(
        identity: Arc<dyn IdentityManager>,
        chain: Option<Arc<dyn ChainVerifier>>,
        confirmations: Option<Arc<ConfirmationSubmitter>>,
        mut config: AgentConfig,
    ) -> (
        AgentGrpcServer,
        mpsc::Receiver<AgentEvent>,
        tempfile::TempDir,
    ) {
        // agent-cli builds a chain in `verify` and `pull` only.
        if chain.is_some() && config.chain.chain_mode == ChainMode::Off {
            config.chain.chain_mode = ChainMode::Verify;
        }
        let (event_bus, receiver) = mpsc::channel(4);
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(agent_core::local_state::LocalState::open(dir.path()).expect("open state"));
        let server = AgentGrpcServer {
            config,
            event_bus,
            identity_manager: identity,
            inventory_manager: Arc::new(InventoryManager::new()),
            executor: Arc::new(ContainerOkExecutor),
            bandwidth_rate_limiter: BandwidthRateLimiter::new(),
            disconnect_state: DisconnectState::new(),
            chain,
            confirmations,
            local_state,
            provider_events: None,
            pinned_portals: None,
        };
        (server, receiver, dir)
    }

    /// Drives one deploy to success: the handler must reach the event bus,
    /// the test answers as the executor would, and the gRPC response comes
    /// back.
    async fn drive_deploy(
        server: AgentGrpcServer,
        mut receiver: mpsc::Receiver<AgentEvent>,
        request: Request<DeployRequest>,
    ) -> Result<DeployResponse, Status> {
        let handle = tokio::spawn(async move { server.deploy(request).await });
        let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the deploy reached the event bus (checks passed)")
            .expect("event bus open");
        let AgentEvent::CmdDeploy { responder, .. } = event else {
            panic!("expected a CmdDeploy event");
        };
        let _ = responder.send(Ok("container-1".to_string()));
        handle
            .await
            .expect("deploy task joined")
            .map(|response| response.into_inner())
    }

    /// The refusal assertion every check shares (design §3.4):
    /// FAILED_PRECONDITION carrying the check's name.
    async fn expect_named_refusal(
        server: &AgentGrpcServer,
        request: Request<DeployRequest>,
        check_name: &str,
    ) -> Status {
        let status = tokio::time::timeout(Duration::from_secs(10), server.deploy(request))
            .await
            .expect("the refusal must be immediate -- no hang")
            .expect_err("the push must be refused");
        assert_eq!(
            status.code(),
            tonic::Code::FailedPrecondition,
            "the refusal contract is FAILED_PRECONDITION: {status:?}"
        );
        assert!(
            status.message().contains(check_name),
            "the message must carry the check name {check_name:?}: {}",
            status.message()
        );
        status
    }

    // --- Check 0: chain readiness (design §3.2) -----------------------------

    #[tokio::test]
    async fn check_zero_readiness_refusal_is_named_chain_readiness() {
        // The chain reports a spec_version this Agent was not built for:
        // check 0's exact-match gate refuses at the deploy handler's
        // insertion point (ADR-044 required test 8's mechanism).
        let (identity, _dir) = test_identity();
        let chain = Arc::new(MockChain {
            spec_version: 6,
            ..MockChain::new()
        });
        let (server, mut receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let status = expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition(2.0, 4096, None),
                None,
            )),
            "chain_readiness",
        )
        .await;
        assert!(
            status.message().contains("spec_version"),
            "the reason class must be named: {}",
            status.message()
        );
        // Strictly before the executor: the event bus was never touched.
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_pushed_deploy_keeps_its_leases_consumer_and_reads_that_of_older_volumes() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let image =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let definition = definition(2.0, 4096, None);
        let chain = MockChain::new();
        chain.with_lease(7, &lease_for(account, &definition, image));
        // The lease of a volume an older record mounts, and another provider's.
        let older = Lease {
            consumer: [0x33; 32],
            ..lease_for(account, &definition, image)
        };
        chain.with_lease(5, &older);
        let elsewhere = Lease {
            provider: [0x44; 32],
            ..older.clone()
        };
        chain.with_lease(6, &elsewhere);
        let (server, receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::new(chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        for (workload_id, lease_id) in [("older", "5"), ("elsewhere", "6")] {
            let mut record = workload_record(workload_id, lease_id, WorkloadPhase::Stopped);
            record.volume_mounts = vec![agent_core::local_state::VolumeMount {
                volume_name: docker_volume_name("6f0e3f0a-0000-4000-8000-000000000000"),
                mount_path: "/data".to_string(),
                read_only: false,
            }];
            server
                .local_state
                .reserve_workload(&record, 8)
                .expect("reserve");
        }
        let mut request = deploy_request("workload-7", "7", image, definition, None);
        request.volumes = vec![crate::proto::VolumeAttachment {
            volume_id: "6f0e3f0a-0000-4000-8000-000000000000".to_string(),
            mount_path: "/data".to_string(),
            ..Default::default()
        }];
        let local_state = server.local_state.clone();
        drive_deploy(server, receiver, Request::new(request))
            .await
            .expect("deploy");

        let kept = |lease_id| local_state.lease_consumer(lease_id).expect("read");
        assert_eq!(kept("7"), Some([0x22; 32]));
        assert_eq!(kept("5"), Some([0x33; 32]));
        assert_eq!(kept("6"), None, "another provider's lease says nothing");
    }

    #[tokio::test]
    async fn a_lease_that_cannot_be_read_asks_for_another_try() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let image =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let definition = definition(2.0, 4096, None);
        let chain = MockChain::new();
        chain.with_lease(7, &lease_for(account, &definition, image));
        chain
            .storage
            .lock()
            .unwrap()
            .insert(codec::leases_storage_key(5), vec![0xff]);
        let (server, mut receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::new(chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let volume_id = "6f0e3f0a-0000-4000-8000-000000000000";
        let mut record = workload_record("older", "5", WorkloadPhase::Stopped);
        record.volume_mounts = vec![agent_core::local_state::VolumeMount {
            volume_name: docker_volume_name(volume_id),
            mount_path: "/data".to_string(),
            read_only: false,
        }];
        server
            .local_state
            .reserve_workload(&record, 8)
            .expect("reserve");
        let mut request = deploy_request("workload-7", "7", image, definition, None);
        request.volumes = vec![crate::proto::VolumeAttachment {
            volume_id: volume_id.to_string(),
            mount_path: "/data".to_string(),
            ..Default::default()
        }];

        let status = server
            .deploy(Request::new(request))
            .await
            .expect_err("not now");

        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn verification_timeout_refuses_and_never_hangs() {
        // A chain view that cannot answer within the bounded sub-budget
        // (design §3.4): the verification timeout fires, the deploy is
        // REFUSED -- never a hang, never a pass.
        let (identity, _dir) = test_identity();
        let chain = Arc::new(MockChain {
            hang_reads: true,
            ..MockChain::new()
        });
        let mut config = AgentConfig::default();
        config.chain.verification_timeout_secs = 1;
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            config,
        );
        let started = Instant::now();
        let status = tokio::time::timeout(
            Duration::from_secs(10),
            server.deploy(Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition(2.0, 4096, None),
                None,
            ))),
        )
        .await
        .expect("the 1s verification budget must fire long before the 30s hang -- no hang")
        .expect_err("a timed-out verification is a refusal, never a pass");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(
            status.message().contains("verification_timeout"),
            "the timeout refusal names its class: {}",
            status.message()
        );
        assert!(
            status.message().contains("chain_readiness"),
            "the timeout carries the check-0 name (design §3.4): {}",
            status.message()
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded: refused at the 1s budget, not the 30s hang"
        );
    }

    // --- Check 1: lease_authorized (design §3.3) ----------------------------

    #[tokio::test]
    async fn lease_absent_is_refused_by_name() {
        // No lease at the finalized head (this is also how "lease not yet
        // finalized" -- ADR-044 required test 2's item -- surfaces: reads
        // target the verified finalized head, where the lease does not
        // exist yet).
        let (identity, _dir) = test_identity();
        let chain = Arc::new(MockChain::new());
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition(2.0, 4096, None),
                None,
            )),
            "lease_absent",
        )
        .await;
    }

    #[tokio::test]
    async fn an_unparseable_lease_id_is_refused_as_lease_absent() {
        // A lease_id that is not the decimal u64 of an on-chain lease can
        // never match one: folded into lease_absent with the reason named.
        let (identity, _dir) = test_identity();
        let chain = Arc::new(MockChain::new());
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let status = expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "not-a-u64",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition(2.0, 4096, None),
                None,
            )),
            "lease_absent",
        )
        .await;
        assert!(
            status.message().contains("decimal u64"),
            "the reason must be named: {}",
            status.message()
        );
    }

    /// The local records are looked up by the text of the lease id: another spelling of a deployed
    /// lease's number would find none of them.
    #[tokio::test]
    async fn a_lease_id_with_another_spelling_is_refused_as_lease_absent() {
        const IMAGE: &str =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &lease_for(account, &definition, IMAGE));
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        for spelling in ["07", "+7"] {
            let request = deploy_request("workload-7", spelling, IMAGE, definition.clone(), None);
            expect_named_refusal(&server, Request::new(request), "lease_absent").await;
        }
    }

    #[tokio::test]
    async fn a_lease_for_another_provider_is_refused_by_name() {
        // The compromised-Control-Plane-pushes-another-provider's-lease case
        // (ADR-044's threat table row 2).
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let mut lease = lease_for(
            account,
            &definition,
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        );
        lease.provider = [0x99; 32];
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &lease);
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                None,
            )),
            "lease_provider_mismatch",
        )
        .await;
    }

    #[tokio::test]
    async fn a_created_lease_passes_check_one_and_deploys() {
        // ADR-045 Amendment 2: the Control Plane no longer activates the
        // lease before dispatching, so the push finds it `Created`. Check 1
        // accepts it (the Agent's own provider-signed `activate_lease`
        // follows the local RUNNING); the deploy reaches the executor.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let mut lease = lease_for(
            account,
            &definition,
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        );
        lease.state = LeaseState::Created;
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &lease);
        let (server, receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let response = drive_deploy(
            server,
            receiver,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                None,
            )),
        )
        .await
        .expect("a Created lease authorizes the push");
        assert!(response.success);
    }

    #[tokio::test]
    async fn a_terminal_or_disputed_lease_is_refused_by_name() {
        // Completed, Expired and Disputed authorize nothing: refused as
        // lease_not_live with the actual state named.
        for state in [
            LeaseState::Completed,
            LeaseState::Expired,
            LeaseState::Disputed,
        ] {
            let (identity, _dir) = test_identity();
            let account = account_of(&identity).await;
            let definition = definition(2.0, 4096, None);
            let mut lease = lease_for(account, &definition, "busybox:1.36");
            lease.state = state;
            let chain = Arc::new(MockChain::new());
            chain.with_lease(7, &lease);
            let (server, _receiver, _state_dir) = verify_test_server(
                identity,
                Some(chain as Arc<dyn ChainVerifier>),
                None,
                AgentConfig::default(),
            );
            let status = expect_named_refusal(
                &server,
                Request::new(deploy_request(
                    "workload-7",
                    "7",
                    "busybox:1.36",
                    definition,
                    None,
                )),
                "lease_not_live",
            )
            .await;
            assert!(
                status.message().contains(&format!("{state:?}")),
                "the actual state is named: {}",
                status.message()
            );
        }
    }

    #[tokio::test]
    async fn a_lease_past_its_end_is_refused_by_name() {
        // The finalized block number is at or past lease.end.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let mut lease = lease_for(
            account,
            &definition,
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        );
        lease.end = 50; // finalized head is 100
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &lease);
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                None,
            )),
            "lease_expired",
        )
        .await;
    }

    // --- Check 2: resource_hash_bound (design §3.3) -------------------------

    #[tokio::test]
    async fn an_empty_workload_definition_is_refused_by_name() {
        // The field is the hashed bytes; empty can never match a real lease
        // (fail closed per PR #238's field doc).
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition(2.0, 4096, None),
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                Vec::new(),
                None,
            )),
            "workload_definition_missing",
        )
        .await;
    }

    #[tokio::test]
    async fn a_tampered_image_is_refused_as_resource_hash_mismatch() {
        // ADR-044's threat table row 3 (tampered image): the push's image
        // does not hash to the finalized lease's commitment.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition,
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "evil@sha256:tampered",
                definition,
                None,
            )),
            "resource_hash_mismatch",
        )
        .await;
    }

    #[tokio::test]
    async fn a_tampered_definition_is_refused_as_resource_hash_mismatch() {
        // The same threat row for the definition: flipping a byte of the
        // hashed definition breaks the commitment.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition,
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        let mut tampered = definition.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                tampered,
                None,
            )),
            "resource_hash_mismatch",
        )
        .await;
    }

    #[tokio::test]
    async fn inconsistent_vm_image_fields_are_refused_by_name() {
        // design §3.3's verified subtlety: for VM workloads the hashed field
        // is vm.vm_image_url and request.image must be EMPTY -- a
        // desynchronization is exactly what a compromised pusher would use
        // to trick the Agent.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        // The lease hashes the qcow2 reference (what the orchestrator put in
        // item.Image for a VM workload).
        chain.with_lease(7, &lease_for(account, &definition, "file:///vm.qcow2"));

        // Variant 1: a non-empty `image` on a RUNTIME_VM request.
        let mut request = deploy_request(
            "workload-7",
            "7",
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            definition.clone(),
            None,
        );
        request.runtime = 2; // RUNTIME_VM
        request.vm = Some(proto::VmSpec {
            vm_image_url: "file:///vm.qcow2".to_string(),
            vm_image_sha256: String::new(),
        });
        let (server, _receiver, _state_dir) = verify_test_server(
            identity.clone(),
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(request.clone()),
            "vm_image_field_inconsistent",
        )
        .await;

        // Variant 2: RUNTIME_VM with no vm spec at all (the hashed qcow2
        // reference is absent).
        let mut request = request.clone();
        request.image = String::new();
        request.vm = None;
        let (server, _receiver, _state_dir) = verify_test_server(
            identity.clone(),
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(request.clone()),
            "vm_image_field_inconsistent",
        )
        .await;

        // Variant 3: RUNTIME_VM with an empty qcow2 reference.
        let mut request = request.clone();
        request.vm = Some(proto::VmSpec {
            vm_image_url: String::new(),
            vm_image_sha256: String::new(),
        });
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(request),
            "vm_image_field_inconsistent",
        )
        .await;
    }

    #[tokio::test]
    async fn a_consistent_vm_request_hashes_the_qcow2_reference_and_passes() {
        // The positive half of the VM subtlety: image empty, vm_image_url
        // carrying exactly what the lease hashed -> the checks pass.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &lease_for(account, &definition, "file:///vm.qcow2"));
        let mut request = deploy_request("workload-7", "7", "", definition, None);
        request.runtime = 2; // RUNTIME_VM
        request.vm = Some(proto::VmSpec {
            vm_image_url: "file:///vm.qcow2".to_string(),
            vm_image_sha256: String::new(),
        });
        let (server, receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let response = drive_deploy(server, receiver, Request::new(request))
            .await
            .expect("a consistent VM push passes the checks");
        assert!(response.success);
    }

    // --- Check 3: limits_within_commitment (design §3.3) --------------------

    #[tokio::test]
    async fn a_gpu_is_passed_only_when_the_chain_reserved_it() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let mut committed =
            WorkloadDefinition::decode(definition(2.0, 4096, None).as_slice()).expect("decode");
        committed
            .requirements
            .as_mut()
            .expect("requirements")
            .gpu_count = 1;
        let committed = committed.encode_to_vec();
        let mut wanted = limits(1.0, 1024, 0);
        wanted.gpu_count = 1;

        for reserved in [0u8, 1] {
            let chain = Arc::new(MockChain::new());
            chain.with_lease(7, &lease_for(account, &committed, "busybox:1.36"));
            if reserved > 0 {
                chain
                    .storage
                    .lock()
                    .unwrap()
                    .insert(codec::scheduled_gpus_storage_key(7), vec![reserved]);
            }
            let (server, receiver, _state_dir) = verify_test_server(
                identity.clone(),
                Some(chain as Arc<dyn ChainVerifier>),
                None,
                AgentConfig::default(),
            );
            let request = Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox:1.36",
                committed.clone(),
                Some(wanted),
            ));
            if reserved == 0 {
                expect_named_refusal(&server, request, "limits_exceed_commitment").await;
            } else {
                let response = drive_deploy(server, receiver, request)
                    .await
                    .expect("the reserved GPU passes the checks");
                assert!(response.success);
            }
        }
    }

    #[tokio::test]
    async fn limits_above_the_definition_requirements_are_refused_by_name() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let cases: Vec<(Vec<u8>, ResourceLimits, &str)> = vec![
            (
                definition(2.0, 4096, Some(100)),
                limits(3.0, 1024, 0),
                "requirements.cpu",
            ),
            (
                definition(2.0, 4096, Some(100)),
                limits(1.0, 5000, 0),
                "requirements.ram_mb",
            ),
            (
                definition(2.0, 4096, Some(100)),
                limits(1.0, 1024, 200),
                "committed egress",
            ),
            // An UNDECLARED bandwidth requirement bounds egress at 0 (the
            // Control Plane's workloadEgressMbps convention): a tampered
            // push carrying egress the definition never asked for is caught.
            (
                definition(2.0, 4096, None),
                limits(1.0, 1024, 50),
                "committed egress",
            ),
        ];
        for (case_definition, case_limits, expected_detail) in cases {
            // A fresh chain per case: the lease commits the case's own
            // definition bytes (check 2 passes; check 3 is what fires).
            let chain = Arc::new(MockChain::new());
            chain.with_lease(7, &lease_for(account, &case_definition, "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"));
            let (server, _receiver, _state_dir) = verify_test_server(
                identity.clone(),
                Some(chain as Arc<dyn ChainVerifier>),
                None,
                AgentConfig::default(),
            );
            let status = expect_named_refusal(
                &server,
                Request::new(deploy_request(
                    "workload-7",
                    "7",
                    "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    case_definition,
                    Some(case_limits),
                )),
                "limits_exceed_commitment",
            )
            .await;
            assert!(
                status.message().contains(expected_detail),
                "the bound that fired must be named ({expected_detail:?}): {}",
                status.message()
            );
        }
    }

    #[tokio::test]
    async fn limits_above_the_committed_capacity_are_refused_with_millicores_rounding() {
        // J7 (design §8): the on-chain record stores cpu in MILLOCORES; the
        // comparison is round(cpu_cores × 1000) ≤ record.cpu, round-half-
        // away-from-zero -- the same rule the Control Plane's
        // CPUCoresToMillicores applies. Tested both ways: the exact boundary
        // passes (a liveness bug if it refused), one millicore over refuses
        // (a security bug if it accepted).
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        // The definition is deliberately LOOSE (cpu 4.0 / ram 8192) so the
        // on-chain record -- not the definition -- is the bound that fires.
        let definition = definition(4.0, 8192, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition,
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        chain.with_scheduled(
            7,
            &SchedulingRecord {
                workload_id_hash: [0x44; 32],
                provider: account,
                cpu: 1500,
                ram: 2048,
                storage: 10,
                scheduled_at: 42,
            },
        );

        // The exact boundary passes: 1.5 cores = 1500 millicores ≤ 1500.
        let (server, receiver, _state_dir) = verify_test_server(
            identity.clone(),
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let response = drive_deploy(
            server,
            receiver,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition.clone(),
                Some(limits(1.5, 2048, 0)),
            )),
        )
        .await
        .expect("the exact millicore boundary must pass (liveness)");
        assert!(response.success);

        // One millicore over: 1.5006 cores → round(1500.6) = 1501 > 1500.
        let (server, _receiver, _state_dir) = verify_test_server(
            identity.clone(),
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let status = expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition.clone(),
                Some(limits(1.5006, 2048, 0)),
            )),
            "limits_exceed_commitment",
        )
        .await;
        assert!(
            status.message().contains("millicores"),
            "the millicore comparison is named: {}",
            status.message()
        );

        // RAM over the committed record (the definition bound is loose).
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                Some(limits(1.0, 2049, 0)),
            )),
            "limits_exceed_commitment",
        )
        .await;
    }

    // --- Check 4: no_foreign_confirmation (design §3.3) ---------------------

    #[tokio::test]
    async fn a_confirmed_lease_without_a_local_record_is_refused_by_name() {
        // The marker says this Agent already deployed the lease; the local
        // state cannot see it (lost state, or another deployment): fail
        // closed -- never deploy a second time for an already-confirmed
        // lease.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition,
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        chain.with_confirmation(7, 42);
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                None,
            )),
            "confirmation_without_local_record",
        )
        .await;
    }

    #[tokio::test]
    async fn a_confirmed_lease_whose_local_record_no_longer_consumes_capacity_is_refused() {
        // design §3.3: the record that was confirmed must be a
        // running/capacity-consuming one -- a Stopped record is not it.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition,
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        chain.with_confirmation(7, 42);
        let (server, _receiver, state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        server
            .local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Stopped),
                8,
            )
            .expect("reserve");
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                None,
            )),
            "confirmation_without_local_record",
        )
        .await;
        drop(state_dir);
    }

    #[tokio::test]
    async fn a_lease_already_deployed_to_another_workload_is_refused_by_name() {
        // One lease <-> one workload: a push whose workload_id differs from
        // the record already bound to this lease_id is forgery or state
        // corruption.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition,
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        server
            .local_state
            .reserve_workload(
                &workload_record("some-other-workload", "7", WorkloadPhase::Running),
                8,
            )
            .expect("reserve");
        expect_named_refusal(
            &server,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                None,
            )),
            "lease_already_deployed",
        )
        .await;
    }

    /// ADR-044 Amendment 11: a new order is refused while the account can't pay
    /// its end; an order that is already here is not.
    #[tokio::test]
    async fn an_order_the_account_cannot_pay_to_the_end_is_refused_by_name() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let image =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let chain = Arc::new(MockChain::new());
        for lease in [7, 8] {
            chain.with_lease(lease, &lease_for(account, &definition, image));
        }
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        server
            .local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Running),
                8,
            )
            .expect("reserve");
        server
            .local_state
            .record_fees(33, [(7, agent_core::fees::OPEN_ORDER_FEES)].into())
            .expect("reading");
        let order =
            |id: &str, lease: &str| deploy_request(id, lease, image, definition.clone(), None);
        expect_named_refusal(
            &server,
            Request::new(order("workload-8", "8")),
            "not_enough_for_fees",
        )
        .await;
        let known = order("workload-7", "7");
        run_predeploy_verification(&*chain, &server.local_state, &known, &account)
            .await
            .expect("an order that is here already goes on");
    }

    // --- The idempotent retry (design §3.3 check 4's legitimate case) -------

    #[tokio::test]
    async fn a_retry_with_the_same_workload_id_on_a_confirmed_lease_proceeds() {
        // The legitimate retry: same workload_id, same lease -- the checks
        // pass and the executor's existing idempotency (reserve_workload ->
        // Existing -> inspect/reconcile) makes it a no-or-reconcile, never a
        // second container.
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let chain = Arc::new(MockChain::new());
        chain.with_lease(
            7,
            &lease_for(
                account,
                &definition,
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            ),
        );
        chain.with_confirmation(7, 42);
        let (server, receiver, _state_dir) = verify_test_server(
            identity,
            Some(chain as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        server
            .local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Running),
                8,
            )
            .expect("reserve");
        let response = drive_deploy(
            server,
            receiver,
            Request::new(deploy_request(
                "workload-7",
                "7",
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                definition,
                None,
            )),
        )
        .await
        .expect("the legitimate retry proceeds");
        assert!(response.success);
    }

    // --- The success path (ADR-044 required test 3, Agent-side half) --------

    // The same file checks the Go Control Plane and the TypeScript and Python
    // SDKs.
    #[test]
    fn metering_signed_bytes_equal_the_shared_vectors() {
        use ed25519_dalek::Signer;

        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../sdk/vectors/metering-statement.json"
        ))
        .expect("vectors parse");
        let seed: [u8; 32] = hex::decode(vectors["test_only_seed"].as_str().expect("seed"))
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let statements = vectors["statements"].as_array().expect("statements");
        assert!(!statements.is_empty());
        for vector in statements {
            let text = |name: &str| vector[name].as_str().expect("string").to_string();
            let number = |name: &str| text(name).parse::<u64>().expect("u64");
            let summary = MeteringSummary {
                workload_id: text("workload_id"),
                lease_id: text("lease_id"),
                sequence: number("sequence"),
                period_start: number("period_start"),
                period_end: number("period_end"),
                metering_schema_version: vector["metering_schema_version"]
                    .as_u64()
                    .expect("version") as u32,
                cpu_core_seconds: number("cpu_core_seconds"),
                ram_mb_seconds: number("ram_mb_seconds"),
                storage_gb_seconds: number("storage_gb_seconds"),
                network_egress_mb: number("network_egress_mb"),
                network_ingress_mb: number("network_ingress_mb"),
                gpu_seconds: number("gpu_seconds"),
                final_statement: vector["final_statement"].as_bool().expect("flag"),
            };
            let genesis: [u8; 32] = hex::decode(text("genesis_hash"))
                .expect("hex")
                .try_into()
                .expect("32 bytes");
            let signed = metering_signed_bytes(&genesis, &summary);
            assert_eq!(hex::encode(&signed), text("signed_bytes"));
            assert_eq!(hex::encode(key.sign(&signed).to_bytes()), text("signature"));
        }
    }

    #[tokio::test]
    async fn a_usage_summary_starts_from_what_the_chain_settled() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let chain = Arc::new(MockChain::new());
        // An escrow of this Agent: payer, provider, lease .. schema, last
        // sequence 40, state .. options, last period end.
        let mut escrow = vec![0x22; 32];
        escrow.extend_from_slice(&account);
        escrow.extend_from_slice(&[0; 8 + 8 + 4 * 8 + 2]);
        escrow.extend_from_slice(&40u64.to_le_bytes());
        escrow.extend_from_slice(&[0; 1 + 4 + 1 + 1 + 8]);
        escrow.extend_from_slice(&1_700_000_000u64.to_le_bytes());
        escrow.extend_from_slice(&[0, 0]);
        let settled: Vec<u8> = [900u64, 0, 0, 0, 0]
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        {
            let mut storage = chain.storage.lock().unwrap();
            storage.insert(agent_chain::payout::escrow_storage_key(7), escrow);
            storage.insert(agent_chain::payout::settled_usage_storage_key(7), settled);
        }
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let local_state = Arc::clone(&server.local_state);
        local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Running),
                4,
            )
            .expect("reserve");

        server.recover_metering_floor("workload-7").await;

        let period = local_state
            .next_metering_period("workload-7", 1_700_000_060, 3600)
            .expect("period");
        assert_eq!((period.sequence, period.period_start), (41, 1_700_000_000));
        let totals = local_state
            .add_metering_usage("workload-7", "7", Default::default())
            .expect("totals");
        assert_eq!(totals.cpu_core_seconds, 900);
        // `MockChain`'s genesis hash.
        assert_eq!(server.metering_genesis_hash().await.unwrap(), [0xaa; 32]);
    }

    #[tokio::test]
    async fn a_statement_is_final_only_once_nothing_can_run_on_the_lease() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let chain = Arc::new(MockChain::new());
        let (server, _receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        server
            .local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Stopped),
                4,
            )
            .expect("reserve");
        let lease = |state| agent_chain::codec::Lease {
            provider: account,
            consumer: [0x22; 32],
            resource_hash: [0x33; 32],
            start: 1,
            end: u32::MAX,
            state,
        };
        let set = |lease: agent_chain::codec::Lease| {
            chain
                .storage
                .lock()
                .unwrap()
                .insert(agent_chain::codec::leases_storage_key(7), lease.encode());
        };
        use agent_chain::codec::LeaseState;

        // Unknown or running: a stop may be followed by a new start.
        assert!(!server.may_sign_final("workload-7", "7").await);
        set(lease(LeaseState::Active));
        assert!(!server.may_sign_final("workload-7", "7").await);

        set(lease(LeaseState::Completed));
        assert!(server.may_sign_final("workload-7", "7").await);
        set(agent_chain::codec::Lease {
            end: 0,
            ..lease(LeaseState::Active)
        });
        assert!(server.may_sign_final("workload-7", "7").await);

        set(lease(LeaseState::Active));
        server
            .local_state
            .retire_workload("workload-7")
            .expect("retire");
        assert!(server.may_sign_final("workload-7", "7").await);

        // Another workload of the lease still runs.
        server
            .local_state
            .reserve_workload(
                &workload_record("workload-7b", "7", WorkloadPhase::Running),
                4,
            )
            .expect("reserve");
        assert!(!server.may_sign_final("workload-7", "7").await);
    }

    #[tokio::test]
    async fn without_a_chain_a_statement_is_not_final_while_the_lease_runs_elsewhere() {
        let (identity, _dir) = test_identity();
        let (server, _receiver, _state_dir) =
            verify_test_server(identity, None, None, AgentConfig::default());
        assert!(server.may_sign_final("workload-7", "7").await);
        server
            .local_state
            .reserve_workload(
                &workload_record("workload-7b", "7", WorkloadPhase::Running),
                4,
            )
            .expect("reserve");
        assert!(!server.may_sign_final("workload-7", "7").await);
    }

    /// A `pallet_escrow::EscrowRecord` of lease 7 paying `provider`, in `state`.
    fn escrow_of_lease_7(provider: [u8; 32], state: u8) -> Vec<u8> {
        let mut value = vec![0x22; 32];
        value.extend_from_slice(&provider);
        value.extend_from_slice(&7u64.to_le_bytes());
        value.extend_from_slice(&[0; 8 + 4 * 8 + 2 + 8]);
        value.push(state);
        value.extend_from_slice(&[0; 4 + 1 + 1 + 8 + 8 + 1 + 1]);
        value
    }

    #[derive(Default)]
    struct StopRecorder {
        stops: std::sync::Mutex<Vec<String>>,
        /// What a sample adds to the totals, and where.
        measures: Option<(Arc<LocalState>, u64)>,
        /// When set, every stop is refused and nothing is recorded as stopped.
        fail_stop: bool,
    }

    #[async_trait]
    impl Executor for StopRecorder {
        async fn deploy(&self, _req: DeployRequest) -> anyhow::Result<String> {
            anyhow::bail!("not used")
        }
        async fn stop(&self, workload_id: &str) -> anyhow::Result<()> {
            if self.fail_stop {
                anyhow::bail!("stop refused by the test executor");
            }
            self.stops.lock().unwrap().push(workload_id.to_string());
            Ok(())
        }
        async fn get_status(&self, _workload_id: &str) -> anyhow::Result<WorkloadStatus> {
            anyhow::bail!("not used")
        }
        async fn usage_summary(
            &self,
            workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> anyhow::Result<UsageSample> {
            if let Some((local_state, cpu_core_seconds)) = self.measures.as_ref() {
                let lease_id = local_state.workload(workload_id)?.lease_id;
                local_state.add_metering_usage(
                    workload_id,
                    &lease_id,
                    agent_core::local_state::UsageTotals {
                        cpu_core_seconds: *cpu_core_seconds,
                        ..Default::default()
                    },
                )?;
            }
            anyhow::bail!("the totals are read from local state")
        }
    }

    #[tokio::test]
    async fn a_disputed_escrow_that_cannot_pay_for_the_usage_stops_the_workload() {
        // 100 left at one unit a CPU second. Disputed: the chain takes no
        // statement, so only the Agent's own count says when it runs out.
        for (cpu_core_seconds, stopped) in [(60, false), (101, true)] {
            let provider = [0x11; 32];
            let chain = Arc::new(MockChain::new());
            let dir = tempfile::tempdir().expect("tempdir");
            let local_state =
                Arc::new(LocalState::open(dir.path().join("state.json")).expect("local state"));
            local_state
                .reserve_workload(
                    &workload_record("workload-7", "7", WorkloadPhase::Running),
                    4,
                )
                .expect("reserve");
            let mut escrow = escrow_of_lease_7(provider, 3);
            // max_charge, then the CPU price.
            escrow[72..80].copy_from_slice(&100u64.to_le_bytes());
            escrow[80..88].copy_from_slice(&1u64.to_le_bytes());
            chain
                .storage
                .lock()
                .unwrap()
                .insert(agent_chain::payout::escrow_storage_key(7), escrow);

            // Each look measures the same again from nothing: the first one
            // already tells.
            let recorder = Arc::new(StopRecorder {
                measures: Some((Arc::clone(&local_state), cpu_core_seconds)),
                ..Default::default()
            });
            let mut watch = crate::escrowwatch::EscrowWatch::new(
                Arc::clone(&chain) as Arc<dyn ChainVerifier>,
                Arc::clone(&local_state),
                Arc::clone(&recorder) as Arc<dyn Executor>,
                provider,
                Duration::from_secs(3600),
            );
            let start = std::time::Instant::now();
            watch.poll(start).await;
            assert!(recorder.stops.lock().unwrap().is_empty());
            if !stopped {
                continue;
            }
            watch.poll(start + Duration::from_secs(3600)).await;
            assert_eq!(*recorder.stops.lock().unwrap(), vec!["workload-7"]);
        }
    }

    #[tokio::test]
    async fn a_workload_with_an_exhausted_escrow_is_stopped_after_the_wait() {
        let provider = [0x11; 32];
        let chain = Arc::new(MockChain::new());
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(LocalState::open(dir.path().join("state.json")).expect("local state"));
        for (id, lease) in [("workload-7", "7"), ("workload-free", "8")] {
            local_state
                .reserve_workload(&workload_record(id, lease, WorkloadPhase::Running), 4)
                .expect("reserve");
        }
        let executor = Arc::new(StopRecorder::default());
        let hour = Duration::from_secs(3_600);
        let mut watch = escrowwatch::EscrowWatch::new(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            local_state,
            Arc::clone(&executor) as Arc<dyn Executor>,
            provider,
            hour,
        );
        let start = std::time::Instant::now();
        let set = |state: u8| {
            chain.storage.lock().unwrap().insert(
                agent_chain::payout::escrow_storage_key(7),
                escrow_of_lease_7(provider, state),
            );
        };
        let stops = || executor.stops.lock().unwrap().clone();

        // Funded: nothing to do, however long it lasts.
        set(0);
        watch.poll(start).await;
        watch.poll(start + 2 * hour).await;
        assert!(stops().is_empty());

        // Degraded: warned, then stopped one wait later, not before.
        set(4);
        watch.poll(start + 2 * hour).await;
        watch.poll(start + 3 * hour - Duration::from_secs(1)).await;
        assert!(stops().is_empty());
        watch.poll(start + 3 * hour).await;
        assert_eq!(stops(), ["workload-7"]);
    }

    /// One subscriber for the whole test process, installed on first use. A per-thread subscriber
    /// (set_default) is not reliable here: under parallel load the warning line was missed in about half
    /// of the runs, because tracing cached the callsite before this thread's subscriber existed.
    fn process_log() -> LogCapture {
        static LOGS: std::sync::OnceLock<LogCapture> = std::sync::OnceLock::new();
        LOGS.get_or_init(|| {
            let logs = LogCapture::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .with_thread_names(true)
                .with_max_level(tracing::Level::INFO)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            logs
        })
        .clone()
    }

    /// Collects what the tracing subscriber writes, so a test can read the
    /// warning an operator reads in the Agent's log.
    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

    impl LogCapture {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).expect("utf-8 log")
        }
    }

    impl std::io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
        type Writer = LogCapture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Records the entries an escrow watch writes: `.0` the NOTICE entries and
    /// `.1` the STOPPED entries, each as (workload, lease, payload).
    #[derive(Default)]
    struct NoticeRecorder(
        std::sync::Mutex<Vec<(String, u64, String)>>,
        std::sync::Mutex<Vec<(String, u64, String)>>,
    );

    impl escrowwatch::NoticeSink for NoticeRecorder {
        fn notice(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
            self.0.lock().unwrap().push((
                workload_id.to_string(),
                lease_id,
                String::from_utf8(payload).expect("utf-8 payload"),
            ));
        }
    }

    impl escrowwatch::StopSink for NoticeRecorder {
        fn stopped(&self, workload_id: &str, lease_id: u64, payload: Vec<u8>) {
            self.1.lock().unwrap().push((
                workload_id.to_string(),
                lease_id,
                String::from_utf8(payload).expect("utf-8 payload"),
            ));
        }
    }

    /// ADR-029 Amendment 2 §3 as an operator sees it: an exhausted escrow is
    /// warned about once in the Agent's log, the workload is stopped one wait
    /// later and not before, and the warning is not repeated while it waits.
    #[tokio::test]
    async fn an_exhausted_escrow_is_warned_once_then_stopped_one_wait_later() {
        const THIS_TEST: &str = "an_exhausted_escrow_is_warned_once_then_stopped_one_wait_later";
        let logs = process_log();
        let notices = Arc::new(NoticeRecorder::default());

        let provider = [0x11; 32];
        let chain = Arc::new(MockChain::new());
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(LocalState::open(dir.path().join("state.json")).expect("local state"));
        local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Running),
                4,
            )
            .expect("reserve");
        let executor = Arc::new(StopRecorder::default());
        let hour = Duration::from_secs(3_600);
        let mut watch = escrowwatch::EscrowWatch::new(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            local_state,
            Arc::clone(&executor) as Arc<dyn Executor>,
            provider,
            hour,
        )
        .with_notices(Arc::clone(&notices) as Arc<dyn escrowwatch::NoticeSink>)
        .with_stops(Arc::clone(&notices) as Arc<dyn escrowwatch::StopSink>);
        let start = std::time::Instant::now();
        let set = |state: u8| {
            chain.storage.lock().unwrap().insert(
                agent_chain::payout::escrow_storage_key(7),
                escrow_of_lease_7(provider, state),
            );
        };
        // The log is process-wide, and a sibling test warns on the same line: count this test's lines only.
        let mine = || {
            logs.text()
                .lines()
                .filter(|line| line.contains(THIS_TEST))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let warnings = || mine().matches("cannot pay for more").count();
        let stops = || executor.stops.lock().unwrap().clone();

        // Funded: no warning and no stop.
        set(0);
        watch.poll(start).await;
        assert_eq!(warnings(), 0);

        // Degraded: one warning, with the wait it promises.
        set(4);
        watch.poll(start + 2 * hour).await;
        assert_eq!(warnings(), 1);
        assert!(mine().contains("stops_in_secs=3600"), "log: {}", mine());
        assert!(stops().is_empty());

        // Still waiting: no second warning, no stop yet.
        watch.poll(start + 3 * hour - Duration::from_secs(60)).await;
        assert_eq!(warnings(), 1);
        assert!(stops().is_empty());

        // The wait is over: stopped, and the log says why.
        watch.poll(start + 3 * hour).await;
        assert_eq!(stops(), ["workload-7"]);
        assert_eq!(warnings(), 1);
        assert_eq!(mine().matches("its escrow can pay nothing more").count(), 1);

        // The same warning, signed: one NOTICE for the lease and workload,
        // with the cause and a planned stop one wait after it was written.
        let recorded = notices.0.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1, "notices: {recorded:?}");
        assert_eq!(recorded[0].0, "workload-7");
        assert_eq!(recorded[0].1, 7);
        assert!(
            recorded[0]
                .2
                .starts_with(r#"{"cause":"ESCROW_EXHAUSTED","layout":2,"planned_stop_unix":"#),
            "payload: {}",
            recorded[0].2
        );

        // The stop, signed: one STOPPED entry with the reason for an exhausted escrow,
        // written once the stop has happened (ADR-039 Amendment 6).
        let stopped = notices.1.lock().unwrap().clone();
        assert_eq!(stopped.len(), 1, "stopped entries: {stopped:?}");
        assert_eq!(stopped[0].0, "workload-7");
        assert_eq!(stopped[0].1, 7);
        assert_eq!(
            stopped[0].2,
            r#"{"layout":2,"state":"STOPPED","stop_reason":"PROVIDER_STATEMENT"}"#
        );
    }

    /// Queues as the emitter does.
    struct TermEndQueue(Arc<LocalState>);

    impl termend::TermEndSink for TermEndQueue {
        fn term_ended(&self, workload_id: &str, _lease_id: u64) -> anyhow::Result<()> {
            self.0.queue_term_end(workload_id, b"entry")?;
            Ok(())
        }
    }

    /// ADR-039 Amendment 7. The mock's finalized head is block 100.
    #[tokio::test]
    async fn the_end_of_a_term_is_written_once_the_finalized_chain_shows_it() {
        use LeaseState::{Active, Completed, Created, Disputed, Expired};
        let provider = [0x11; 32];
        // What the chain says, then the entries written and the marks left.
        for (case, lease, entries, marks) in [
            ("active", Some((provider, Active, 100)), 1, 0),
            ("expired", Some((provider, Expired, 100)), 1, 0),
            ("disputed", Some((provider, Disputed, 100)), 1, 0),
            ("one block early", Some((provider, Active, 101)), 0, 1),
            ("unreadable", None, 0, 1),
            ("completed", Some((provider, Completed, 100)), 0, 0),
            ("never started", Some((provider, Created, 100)), 0, 0),
            ("another provider's", Some(([0x12; 32], Active, 100)), 0, 0),
        ] {
            let chain = Arc::new(MockChain::new());
            let bytes = lease.map_or(vec![1], |(provider, state, end)| {
                Lease {
                    provider,
                    consumer: [0x22; 32],
                    resource_hash: [0x33; 32],
                    start: 1,
                    end,
                    state,
                }
                .encode()
            });
            chain
                .storage
                .lock()
                .unwrap()
                .insert(codec::leases_storage_key(7), bytes);
            let dir = tempfile::tempdir().expect("tempdir");
            let state = Arc::new(LocalState::open(dir.path().join("s")).expect("local state"));
            state.enable_term_end_marks();
            let mut record = workload_record("workload-7", "7", WorkloadPhase::Running);
            state.reserve_workload(&record, 4).expect("reserve");
            state.note_term_over("workload-7", 7).expect("note");
            state.mark_term_end(&record).expect("mark");
            let writer = termend::TermEndWriter::new(
                Arc::clone(&chain) as Arc<dyn ChainVerifier>,
                Arc::clone(&state),
                provider,
                Arc::new(TermEndQueue(Arc::clone(&state))),
            );
            let written = || state.pending_attestations().unwrap().len();
            writer.poll().await;
            assert_eq!(written(), 0, "{case}: the stop has not finished");
            assert_eq!(state.term_ends().unwrap().len(), 1, "{case}");
            record.phase = WorkloadPhase::Stopped;
            state.store_workload(&record).expect("store");
            writer.poll().await;
            writer.poll().await;
            assert_eq!(written(), entries, "{case}");
            assert_eq!(state.term_ends().unwrap().len(), marks, "{case}");
        }
    }

    /// A stop that fails is not written: the entry would claim a stop that
    /// did not happen. The watch tries again on its next wait.
    #[tokio::test]
    async fn a_failed_exhausted_stop_writes_no_stopped_entry() {
        // The same warning site as the test above: give it a subscriber of its
        // own so it does not leave that site cached as off for the other test.
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(LogCapture::default())
                .with_max_level(tracing::Level::INFO)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let notices = Arc::new(NoticeRecorder::default());
        let provider = [0x11; 32];
        let chain = Arc::new(MockChain::new());
        let dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            Arc::new(LocalState::open(dir.path().join("state.json")).expect("local state"));
        local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Running),
                4,
            )
            .expect("reserve");
        let executor = Arc::new(StopRecorder {
            fail_stop: true,
            ..Default::default()
        });
        let hour = Duration::from_secs(3_600);
        let mut watch = escrowwatch::EscrowWatch::new(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            local_state,
            executor as Arc<dyn Executor>,
            provider,
            hour,
        )
        .with_notices(Arc::clone(&notices) as Arc<dyn escrowwatch::NoticeSink>)
        .with_stops(Arc::clone(&notices) as Arc<dyn escrowwatch::StopSink>);
        let start = std::time::Instant::now();
        chain.storage.lock().unwrap().insert(
            agent_chain::payout::escrow_storage_key(7),
            escrow_of_lease_7(provider, 4),
        );
        watch.poll(start).await;
        watch.poll(start + 2 * hour).await;

        assert!(notices.1.lock().unwrap().is_empty());
    }

    /// The wait an operator gets when nothing is configured is one hour, as
    /// ADR-029 Amendment 2 §3 says.
    #[test]
    fn the_default_exhausted_stop_wait_is_one_hour() {
        assert_eq!(
            agent_core::ChainSettings::default().exhausted_stop_secs,
            3_600
        );
    }

    /// Without any minimum terms, a lease whose money already ran out is not
    /// started again.
    #[tokio::test]
    async fn a_push_on_an_exhausted_escrow_is_refused_without_terms() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let image =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &lease_for(account, &definition, image));
        chain.storage.lock().unwrap().insert(
            agent_chain::payout::escrow_storage_key(7),
            escrow_of_lease_7(account, 4),
        );
        let (server, mut receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            AgentConfig::default(),
        );
        let request = Request::new(deploy_request(
            "workload-7",
            "7",
            image,
            definition,
            Some(limits(2.0, 4096, 0)),
        ));
        let refusal = server.deploy(request).await.expect_err("refused");
        assert!(
            refusal.message().contains("can pay nothing more"),
            "{}",
            refusal.message()
        );
        assert!(receiver.try_recv().is_err(), "nothing reached the executor");
    }

    /// With minimum terms set, a verified push on a lease with no escrow is
    /// refused; without them the same push passes (the test below).
    #[tokio::test]
    async fn a_push_is_refused_when_the_lease_has_no_escrow_and_terms_are_asked() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let image =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let chain = Arc::new(MockChain::new());
        chain.with_lease(7, &lease_for(account, &definition, image));
        let mut config = AgentConfig::default();
        config.chain.payment = Some(agent_core::PaymentSettings {
            min_price_cpu_core_second: 1,
            min_price_ram_mb_second: 0,
            min_price_storage_gb_second: 0,
            min_price_network_mb: 0,
            min_funded_secs: 3_600,
            metering_schema_version: 1,
        });
        let (server, mut receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            None,
            config,
        );
        let request = Request::new(deploy_request(
            "workload-7",
            "7",
            image,
            definition,
            Some(limits(2.0, 4096, 0)),
        ));
        let refusal = server.deploy(request).await.expect_err("refused");
        assert_eq!(refusal.code(), tonic::Code::FailedPrecondition);
        assert!(
            refusal.message().contains("escrow_terms")
                && refusal.message().contains("has no escrow"),
            "{}",
            refusal.message()
        );
        assert!(receiver.try_recv().is_err(), "nothing reached the executor");
    }

    #[tokio::test]
    async fn a_matching_push_deploys_and_the_confirmation_lands_from_the_agents_own_account() {
        let (identity, _dir) = test_identity();
        let account = account_of(&identity).await;
        let definition = definition(2.0, 4096, None);
        let image =
            "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let chain = Arc::new(MockChain::new());
        let lease = lease_for(account, &definition, image);
        chain.with_lease(7, &lease);
        // An on-chain-scheduled lease: the confirmation is keyed on this
        // record (an off-chain create_lease lease has none and is never
        // confirmed -- the worker skips it).
        chain.with_scheduled(
            7,
            &SchedulingRecord {
                workload_id_hash: [0x44; 32],
                provider: account,
                cpu: 2000,
                ram: 4096,
                storage: 10,
                scheduled_at: 42,
            },
        );
        let submitter = Arc::new(ConfirmationSubmitter::with_timing(
            Arc::clone(&chain) as Arc<dyn ChainVerifier>,
            Arc::clone(&identity),
            account,
            agent_chain::submit::SubmitTiming {
                finality_wait: Duration::from_millis(300),
                poll_interval: Duration::from_millis(10),
                max_attempts: 3,
                retry_backoff: Duration::from_millis(5),
            },
        ));
        let identity_for_verify = Arc::clone(&identity);
        let (server, receiver, _state_dir) = verify_test_server(
            identity,
            Some(Arc::clone(&chain) as Arc<dyn ChainVerifier>),
            Some(submitter),
            AgentConfig::default(),
        );
        let state = Arc::clone(&server.local_state);
        let response = drive_deploy(
            server,
            receiver,
            Request::new(deploy_request(
                "workload-7",
                "7",
                image,
                definition,
                Some(limits(2.0, 4096, 0)),
            )),
        )
        .await
        .expect("a matching push deploys");
        assert!(response.success);
        assert_eq!(response.container_id, "container-1");
        let kept = state.kept_commitment("workload-7", "7");
        assert_eq!(kept.expect("read"), Some(lease.resource_hash));

        // The confirmation lands: the worker submitted it and the marker was
        // re-read from (simulated) verified finalized state -- the relay's
        // acknowledgement was never the evidence (design §4.4).
        let mut landed = 0;
        for _ in 0..300 {
            landed = chain.confirmation(7);
            if landed != 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(landed, 100, "DeployConfirmations marker landed");
        assert_eq!(chain.submissions().len(), 1, "exactly one extrinsic");

        // The extrinsic itself (test 3's Agent-side half): FROM the Agent's
        // own account, call = confirm_deployed_by_provider(7) (pallet 19,
        // call_index 4), signed by the Agent's key over the genesis-bound
        // payload. The DeployConfirmations/DeployConfirmed shape parity with
        // the root-gated path is the pallet's own tested property (the two
        // writers share the one marker and the one event).
        let extrinsic = chain.submissions()[0].clone();
        let (body_len, consumed) = codec::compact_decode(&extrinsic).expect("length prefix");
        assert_eq!(consumed + body_len as usize, extrinsic.len());
        let body = &extrinsic[consumed..];
        assert_eq!(body[0], 0x80 | codec::RUNTIME_EXTRINSIC_VERSION);
        assert_eq!(body[1], 0x00, "MultiAddress::Id variant");
        assert_eq!(
            &body[2..34],
            &account[..],
            "the confirmation is submitted from the Agent's own chain account"
        );
        assert_eq!(body[34], 0x00, "Ed25519 signature type");
        let signature: [u8; 64] = body[35..99].try_into().expect("64-byte signature");
        let call = &body[body.len() - 10..];
        assert_eq!(
            call,
            &agent_chain::submit::confirm_deployed_call(7),
            "the call is confirm_deployed_by_provider(7)"
        );
        let extra = &body[99..body.len() - 10];
        let payload = codec::extrinsic_signing_payload(
            call,
            extra,
            &codec::RuntimeVersionPair {
                spec_version: 14,
                transaction_version: 7,
            },
            &[0xaa; 32],
            // The mortal era's implicit: the finalized head's hash the
            // test double reports (ADR-046/#230).
            &[7u8; 32],
        );
        let public_key = hex::decode(
            // The identity double-checks its own signature over the exact
            // payload: the confirmation is provider-signed (ADR-044 §3).
            identity_for_verify
                .get_public_key()
                .await
                .expect("public key"),
        )
        .expect("hex public key");
        assert!(
            identity_for_verify
                .verify(&payload, &signature, &public_key)
                .await
                .expect("verify"),
            "the confirmation signature must verify against the Agent's key"
        );
    }

    // --- chain_mode = off (ADR-044 Amendment 8) ----------------------------

    /// No chain, no confirmation queue: agent-cli's `off` wiring.
    #[tokio::test]
    async fn off_refuses_a_new_workload_and_says_how_to_change_it() {
        let (identity, _dir) = test_identity();
        let (server, mut receiver, _state_dir) =
            verify_test_server(identity, None, None, AgentConfig::default());
        // Neither an unknown workload, nor one that no longer runs, nor another
        // workload on the lease of one that runs.
        for (id, lease, phase) in [
            ("workload-8", "8", WorkloadPhase::Failed),
            ("workload-9", "9", WorkloadPhase::Running),
        ] {
            server
                .local_state
                .reserve_workload(&workload_record(id, lease, phase), 8)
                .expect("reserve");
        }
        for (id, lease) in [("workload-7", "7"), ("workload-8", "8"), ("other", "9")] {
            let request = deploy_request(id, lease, "busybox:1.36", Vec::new(), None);
            let status = provider_agent_service_server::ProviderAgentService::deploy(
                &server,
                Request::new(request),
            )
            .await
            .expect_err("off takes no new workload");
            assert_eq!(status.code(), tonic::Code::FailedPrecondition);
            for said in ["chain_mode_off", id, "chain.chain_mode to pull"] {
                assert!(status.message().contains(said), "{status}");
            }
        }
        assert!(receiver.try_recv().is_err(), "nothing reached the executor");
    }

    #[tokio::test]
    async fn off_still_answers_for_a_workload_that_already_runs() {
        let (identity, _dir) = test_identity();
        let (server, receiver, _state_dir) =
            verify_test_server(identity, None, None, AgentConfig::default());
        server
            .local_state
            .reserve_workload(
                &workload_record("workload-7", "7", WorkloadPhase::Running),
                8,
            )
            .expect("reserve");
        let request = deploy_request("workload-7", "7", "busybox:1.36", Vec::new(), None);
        let response = drive_deploy(server, receiver, Request::new(request))
            .await
            .expect("a workload placed before the switch to off is not new");
        assert_eq!(response.container_id, "container-1");
    }
}

/// ADR-077 F17-2: the one check on an image-layers block. The digest is a strict
/// `sha256:` with 64 lowercase hex digits, and an empty block is refused.
pub fn validate_image_layers(block: &ImageLayers) -> Result<(), String> {
    let digest = block.manifest_digest.as_str();
    if digest.is_empty() {
        return Err("the image layers block is empty".to_string());
    }
    let well_formed = digest.len() == 71
        && digest.starts_with("sha256:")
        && digest[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if well_formed {
        Ok(())
    } else {
        Err("manifest_digest must be sha256 with 64 lowercase hex digits".to_string())
    }
}

#[cfg(test)]
mod image_layers_field_tests {
    use super::*;

    fn with_salt(request: &DeployRequest) -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        bytes.extend_from_slice(&request.encode_to_vec());
        bytes
    }

    // F17-1: the spec check admits field 17 (ADR-077) with the real supported list and the
    // generated type. What still refuses it is the layers source, which is off by default: the
    // handler refuses it with "source is off" (specdelivery's
    // an_ordinary_spec_with_layers_is_refused_while_the_source_is_off), and the push path refuses
    // field 17 outright.
    #[test]
    fn a_spec_carrying_field_17_passes_the_spec_check_and_is_left_to_the_layers_source() {
        let request = DeployRequest {
            image_layers: Some(ImageLayers {
                manifest_digest: format!("sha256:{}", "a".repeat(64)),
            }),
            ..Default::default()
        };
        let spec = with_salt(&request);
        let admitted = agent_chain::codec::admit_spec_fields(
            &spec,
            agent_chain::delivery::SUPPORTED_DEPLOY_FIELDS,
        );
        assert!(admitted.is_ok(), "{admitted:?}");
    }

    #[test]
    fn a_spec_without_field_17_is_admitted() {
        let request = DeployRequest {
            lease_id: "1".into(),
            ..Default::default()
        };
        assert!(agent_chain::codec::admit_spec_fields(
            &with_salt(&request),
            agent_chain::delivery::SUPPORTED_DEPLOY_FIELDS
        )
        .is_ok());
    }

    // F17-2
    #[test]
    fn the_layers_block_is_validated() {
        let good = format!("sha256:{}", "a".repeat(64));
        assert!(validate_image_layers(&ImageLayers {
            manifest_digest: good
        })
        .is_ok());
        assert!(validate_image_layers(&ImageLayers {
            manifest_digest: String::new()
        })
        .is_err());
        assert!(validate_image_layers(&ImageLayers {
            manifest_digest: format!("sha256:{}", "A".repeat(64))
        })
        .is_err());
        assert!(validate_image_layers(&ImageLayers {
            manifest_digest: "a".repeat(64)
        })
        .is_err());
        assert!(validate_image_layers(&ImageLayers {
            manifest_digest: format!("sha256:{}", "a".repeat(63))
        })
        .is_err());
    }
}

#[cfg(test)]
mod image_signature_carrier_tests {
    use super::proto::{DeployRequest, ImageSignature};
    use agent_core::composite::CompositeKeyPair;
    use agent_core::composite::ParamSet;
    use agent_core::image_signature::{sign_image_digest, verify_image_signature};
    use prost::Message as _;

    // ADR-052 §4 carrier (issue #345): `image_signatures` is field 13 and
    // additive. An unsigned DeployRequest must encode to the bytes it encoded
    // to before the field existed (golden captured from the pre-change
    // generated code and checked against the Go side), so spec_hash is
    // unchanged for every existing spec.
    const UNSIGNED_DEPLOY_REQUEST_GOLDEN_HEX: &str = "0a2436376535353034342d313062312d343236662d393234372d6262363830653566653063381201371a61646f636b65722e696f2f6c6962726172792f62757379626f78407368613235363a313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131312a060880e2cfaa06";

    fn image() -> String {
        format!("docker.io/library/busybox@sha256:{}", "1".repeat(64))
    }

    #[test]
    fn unsigned_deploy_request_encodes_to_pre_change_bytes() {
        let request = DeployRequest {
            workload_id: "67e55044-10b1-426f-9247-bb680e5fe0c8".to_string(),
            lease_id: "7".to_string(),
            image: image(),
            lease_end: Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 0,
            }),
            ..Default::default()
        };
        assert_eq!(
            hex::encode(request.encode_to_vec()),
            UNSIGNED_DEPLOY_REQUEST_GOLDEN_HEX
        );
    }

    #[test]
    fn signature_survives_the_spec_and_verifies_against_the_digest() {
        let publisher = CompositeKeyPair::generate(ParamSet::Composite65).expect("key");
        let digest = format!("sha256:{}", "1".repeat(64));
        let signature = sign_image_digest(&publisher, &digest).expect("sign");
        let request = DeployRequest {
            image: image(),
            image_signatures: vec![ImageSignature {
                publisher_public_key: publisher.public_key(),
                signature: signature.clone(),
            }],
            ..Default::default()
        };
        let decoded = DeployRequest::decode(request.encode_to_vec().as_slice()).expect("decode");
        let carried = &decoded.image_signatures[0];
        assert_eq!(carried.signature, signature);
        assert_eq!(
            verify_image_signature(&carried.publisher_public_key, &digest, &carried.signature),
            Ok(())
        );
    }
}

#[cfg(test)]
mod busy_refusal_status_tests {
    use super::*;

    #[test]
    fn a_busy_refusal_is_sent_as_resource_exhausted() {
        let status = executor_status_error(anyhow::Error::new(BusyRefusal(
            "this Agent has as many image pulls in progress as it allows; retry later".to_string(),
        )));
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }

    #[test]
    fn other_executor_errors_stay_internal() {
        let status = executor_status_error(anyhow::anyhow!("boom"));
        assert_eq!(status.code(), tonic::Code::Internal);
    }
}
