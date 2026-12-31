//! Per-RPC authorization of the Agent's gRPC server (ADR-027 Amendment 1).
//!
//! `mtls` decides who may open a session; this decides what each caller may
//! ask for. A pinned Portal key may call every RPC. A Network Validator key
//! may call the challenge RPCs of ADR-013 and nothing else. Anyone else may
//! call nothing. The rule is deny-by-default on the request path, so an RPC
//! added later is Portal-only until it is listed here.

use crate::mtls::{extract_ed25519_raw_public_key, LivePortalKeys, ValidatorAllowlist};
use agent_core::callerauth::TENANT_MAX_BODY_BYTES;
use agent_core::callerauth::{
    authorize_tenant, source_key, validate_rpc_policy, Authorizer, CallerAuthError, CallerRequest,
    CallerVerifier, FailureLimiter, FinalizedLeases, PolicyError, SourceKey, NONCE_LEN,
};
use agent_core::invocation_service::VerifiedTenant;
use agent_core::{AgentConfig, ChainMode, EndpointScope, PortalKeys, PortalRight};
use anyhow::{Context as _, Result};
use http_body::{Body, Frame};
#[cfg(test)]
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tonic::body::BoxBody;
use tonic::codegen::{http, BoxFuture, Service};
use tonic::server::NamedService;
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::Status;
use tracing::{error, info, warn};

/// Every RPC of `ProviderAgentService`, which Portals may call (ADR-027).
/// Kept in step with agent.proto by the `portal_rpcs_match_the_proto` test.
/// Any other service on the router, and any unlisted method, is refused for a
/// Portal: the table is the fail-closed boundary, not the set of registered services.
const PORTAL_RPCS: [&str; 12] = [
    "/openinfra.agent.v1.ProviderAgentService/GetAgentInfo",
    "/openinfra.agent.v1.ProviderAgentService/HealthCheck",
    "/openinfra.agent.v1.ProviderAgentService/GetInventory",
    "/openinfra.agent.v1.ProviderAgentService/SolveChallenge",
    "/openinfra.agent.v1.ProviderAgentService/Deploy",
    "/openinfra.agent.v1.ProviderAgentService/Stop",
    "/openinfra.agent.v1.ProviderAgentService/StopKeepingData",
    "/openinfra.agent.v1.ProviderAgentService/GetWorkloadStatus",
    "/openinfra.agent.v1.ProviderAgentService/StreamMetrics",
    "/openinfra.agent.v1.ProviderAgentService/MeasureBandwidth",
    "/openinfra.agent.v1.ProviderAgentService/GetUsageSummary",
    "/openinfra.agent.v1.ProviderAgentService/DeleteVolume",
];

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The RPCs a Network Validator needs (ADR-013 §3, ADR-015).
const VALIDATOR_RPCS: [&str; 3] = [
    "/openinfra.agent.v1.ProviderAgentService/HealthCheck",
    "/openinfra.agent.v1.ProviderAgentService/MeasureBandwidth",
    "/openinfra.agent.v1.ProviderAgentService/SolveChallenge",
];

/// What the handlers are told about the pinned keys. `None` with `--dev`: its
/// loopback plaintext listener identifies no caller, so no key decides there.
pub fn keys_view(
    dev: bool,
    portals: &LivePortalKeys,
) -> Option<Arc<dyn Fn() -> PortalKeys + Send + Sync>> {
    (!dev).then(|| {
        let portals = portals.clone();
        Arc::new(move || portals.snapshot()) as Arc<dyn Fn() -> PortalKeys + Send + Sync>
    })
}

/// What key groups need from the configuration the Agent runs with.
fn check_portal_groups(config: &AgentConfig, portals: &PortalKeys) -> Result<()> {
    if !portals.is_grouped() {
        return Ok(());
    }
    if config.chain.chain_mode == ChainMode::Off {
        anyhow::bail!(
            "control_plane.portals needs chain.chain_mode verify or pull: the account of a \
             lease is read from the chain"
        );
    }
    if config.executor.vm_enabled {
        anyhow::bail!(
            "control_plane.portals cannot be used with VM workloads yet: turn \
             executor.vm_enabled off"
        );
    }
    Ok(())
}

/// The keys of a configuration read again, held to what the running Agent
/// started with: the chain mode, the VM switch and the Portal of each endpoint
/// apply only at a restart.
pub fn reread_portal_keys(running: &AgentConfig, reread: &AgentConfig) -> Result<PortalKeys> {
    let portals = reread
        .control_plane
        .load_portal_keys()
        .context("load the pinned Portal keys")?;
    if running.control_plane.portals.is_empty() == portals.is_grouped() {
        anyhow::bail!("restart the Agent to change between portal_keys and portals");
    }
    check_portal_groups(running, &portals)?;
    for url in running.control_plane.endpoint_list() {
        let scope = reread.control_plane.endpoint_scope(&url);
        if scope != EndpointScope::Nothing && scope != running.control_plane.endpoint_scope(&url) {
            anyhow::bail!("restart the Agent to give {url} to another Portal");
        }
    }
    Ok(portals)
}

/// Loads the pinned Portal keys at start-up, failing closed.
///
/// Without a key no Portal can reach the Agent. In `off` and `verify` modes
/// work only arrives from a Portal, so starting would leave a provider that
/// heartbeats and refuses everything: that is a start-up error instead. A
/// `pull` Agent takes its work from the chain (ADR-044), so it starts and
/// refuses every Portal RPC.
pub fn startup_portal_keys(config: &AgentConfig) -> Result<PortalKeys> {
    let portals = config
        .control_plane
        .load_portal_keys()
        .context("load the pinned Portal keys")?;
    if portals.is_empty() {
        const HOW: &str = "set control_plane.portal_keys (or portal_keys_file, or \
             OPENINFRA_AGENT_PORTAL_KEYS_FILE) to the public key each of your Portals \
             publishes (`controlplane-admin portal-key` on the Portal host)";
        if config.chain.chain_mode != ChainMode::Pull {
            anyhow::bail!("no Portal key is configured: {HOW}");
        }
        warn!("no Portal key is configured: every Portal RPC will be refused. To accept a Portal, {HOW}");
    }
    check_portal_groups(config, &portals)?;
    for key in portals.iter() {
        match portals.right_of(key) {
            PortalRight::Account(account) => info!(
                portal_key = %fingerprint(key),
                account = %hex::encode(account),
                "Portal key pinned"
            ),
            _ => info!(portal_key = %fingerprint(key), "Portal key pinned"),
        }
    }
    Ok(portals)
}

/// How often a running Agent re-reads its Portal keys.
const RELOAD_INTERVAL: Duration = Duration::from_secs(5);

/// How long one read may take before the keys are dropped.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// The server-streaming RPCs, where a caller keeps receiving after the check
/// made when the request started.
const STREAMING_RPCS: [&str; 1] = ["/openinfra.agent.v1.ProviderAgentService/StreamMetrics"];

/// Longest request path written to the log.
const LOGGED_PATH_CHARS: usize = 128;

/// Enough of a public key to tell it apart in a log.
fn fingerprint(key: &[u8; 32]) -> String {
    hex::encode(&key[..8])
}

/// Applies one re-read of the configuration to the running set, naming each key
/// it adds or removes: a change to who commands the node must be visible. A
/// source that cannot be read or parsed empties the set until the next good
/// read, so that an operator removing a key never keeps it active because of a
/// typo elsewhere in the same file. `last_error` keeps each problem to one log
/// line.
fn apply_reload(
    portals: &LivePortalKeys,
    loaded: Result<PortalKeys>,
    last_error: &mut Option<String>,
) {
    let keys = match loaded {
        Ok(keys) => {
            *last_error = None;
            keys
        }
        Err(problem) => {
            let problem = format!("{problem:#}");
            if last_error.as_ref() != Some(&problem) {
                error!(error = %problem, "cannot read the Portal keys: every Portal RPC is refused until this is fixed");
                *last_error = Some(problem);
            }
            PortalKeys::default()
        }
    };
    let change = portals.replace(keys);
    for key in &change.added {
        warn!(portal_key = %fingerprint(key), "Portal key added");
    }
    for key in &change.removed {
        warn!(portal_key = %fingerprint(key), "Portal key removed");
    }
}

/// Keeps `portals` in step with what `load` reads.
pub fn spawn_reload(
    portals: LivePortalKeys,
    load: impl Fn() -> Result<PortalKeys> + Send + Sync + 'static,
) {
    tokio::spawn(reload_loop(
        portals,
        Arc::new(load),
        RELOAD_INTERVAL,
        RELOAD_TIMEOUT,
    ));
}

/// Each read runs on a blocking thread, so that one that hangs or panics is
/// seen here and empties the set. If this loop itself stops, the set expires
/// (`LivePortalKeys`).
async fn reload_loop(
    portals: LivePortalKeys,
    load: Arc<dyn Fn() -> Result<PortalKeys> + Send + Sync>,
    interval: Duration,
    timeout: Duration,
) {
    let mut last_error = None;
    loop {
        let reader = Arc::clone(&load);
        let mut read = tokio::task::spawn_blocking(move || reader());
        match tokio::time::timeout(timeout, &mut read).await {
            Ok(joined) => {
                let loaded = joined
                    .unwrap_or_else(|failed| Err(anyhow::anyhow!("the read failed: {failed}")));
                apply_reload(&portals, loaded, &mut last_error);
                tokio::time::sleep(interval).await;
            }
            Err(_) => {
                let stuck = anyhow::anyhow!("a read has not returned after {timeout:?}");
                apply_reload(&portals, Err(stuck), &mut last_error);
                // One stuck read at a time: wait for it, and drop its late answer.
                let _ = read.await;
            }
        }
    }
}

/// A response stream that ends as soon as its caller loses access.
struct WhileAuthorized {
    inner: BoxBody,
    permitted: Box<dyn Fn() -> bool + Send>,
    ended: bool,
}

impl Body for WhileAuthorized {
    type Data = <BoxBody as Body>::Data;
    type Error = <BoxBody as Body>::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        // Checked before each item is taken from the handler.
        if !(self.permitted)() {
            self.ended = true;
            let status = Status::permission_denied("caller is no longer authorized");
            let mut trailers = http::HeaderMap::new();
            return Poll::Ready(Some(
                status
                    .add_header(&mut trailers)
                    .map(|()| Frame::trailers(trailers)),
            ));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }
}

/// Settings for tenant-signed RPCs (ADR-067). Without one, tenant RPCs are
/// refused like any unlisted RPC, so the layer is off by default.
pub struct TenantGate {
    verifier: CallerVerifier,
    limiter: FailureLimiter,
    leases: Arc<dyn FinalizedLeases>,
    genesis: [u8; 32],
    rpcs: Vec<&'static str>,
    /// Bodies being read before authentication, at most `PRE_AUTH_READS` at once (G7).
    pre_auth: Arc<tokio::sync::Semaphore>,
    /// Pending pre-authentication reads per source, at most `PER_SOURCE_PENDING_READS` (N2).
    pending: std::sync::Mutex<std::collections::HashMap<SourceKey, usize>>,
    /// Read slots that unknown sources may hold, at most `UNKNOWN_PRE_AUTH_READS` (N4).
    unknown: Arc<tokio::sync::Semaphore>,
}

/// Unauthenticated body reads in progress at once: this bounds the memory held
/// before a signature is checked to this many times `TENANT_MAX_BODY_BYTES`.
pub const PRE_AUTH_READS: usize = 32;

/// Pre-authentication reads one source may hold at once (N2).
pub const PER_SOURCE_PENDING_READS: usize = 4;

/// The read slots unknown sources may hold together (N4). The rest stay free for
/// sources that passed a full check, so a flood of unknown sources cannot take
/// every slot from a tenant that is already known.
pub const UNKNOWN_PRE_AUTH_READS: usize = 16;

/// The longest a body may take to arrive before authentication. A stalled body
/// is a failed check against its source and releases its slot (N2).
pub const PRE_AUTH_READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// The slots one pre-authentication body read holds, released together on drop.
pub struct PreAuthRead {
    _source: SourceRead,
    _slot: tokio::sync::OwnedSemaphorePermit,
    _unknown: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// A pending read of one source, released on drop.
struct SourceRead {
    gate: Arc<TenantGate>,
    source: SourceKey,
}

impl Drop for SourceRead {
    fn drop(&mut self) {
        let mut pending = self.gate.pending.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = pending.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                pending.remove(&self.source);
            }
        }
    }
}

impl TenantGate {
    /// Takes the slots for reading one request body before authentication: the
    /// source's share, a global slot, and, for an unknown source, one of the
    /// unknown sources' slots (N4). `None` when any is full.
    pub fn reserve_read(self: &Arc<Self>, source: SourceKey, now: u64) -> Option<PreAuthRead> {
        let known = self.limiter.is_known(&source, now);
        let source_read = self.reserve_source_read(source)?;
        let unknown = if known {
            None
        } else {
            Some(self.unknown.clone().try_acquire_owned().ok()?)
        };
        let slot = self.pre_auth.clone().try_acquire_owned().ok()?;
        Some(PreAuthRead {
            _source: source_read,
            _slot: slot,
            _unknown: unknown,
        })
    }

    fn reserve_source_read(self: &Arc<Self>, source: SourceKey) -> Option<SourceRead> {
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        let n = pending.entry(source).or_insert(0);
        if *n >= PER_SOURCE_PENDING_READS {
            return None;
        }
        *n += 1;
        Some(SourceRead {
            gate: Arc::clone(self),
            source,
        })
    }
}

impl TenantGate {
    /// Validates the RPC paths (unique, full gRPC paths, C5) before the gate exists.
    pub fn new(
        verifier: CallerVerifier,
        limiter: FailureLimiter,
        leases: Arc<dyn FinalizedLeases>,
        genesis: [u8; 32],
        rpcs: &[&'static str],
    ) -> Result<Self, PolicyError> {
        let table: Vec<(&str, Authorizer)> = rpcs
            .iter()
            .map(|path| (*path, Authorizer::TenantSignedRequest))
            .collect();
        validate_rpc_policy(&table)?;
        Ok(Self {
            verifier,
            limiter,
            leases,
            genesis,
            rpcs: rpcs.to_vec(),
            pre_auth: Arc::new(tokio::sync::Semaphore::new(PRE_AUTH_READS)),
            pending: std::sync::Mutex::new(std::collections::HashMap::new()),
            unknown: Arc::new(tokio::sync::Semaphore::new(UNKNOWN_PRE_AUTH_READS)),
        })
    }

    fn lists(&self, path: &str) -> bool {
        self.rpcs.contains(&path)
    }
}

/// The RPCs that accept tenant-signed requests. Empty until a tenant RPC is
/// defined: a listed path needs its own ADR-067 review before it is added.
/// RPCs served to tenant callers, each behind the ADR-067 gate.
///
/// `FunctionService/Invoke` (ADR-061 Stage 1) is listed for review, not yet
/// served: nothing registers it until `functions.enabled` is on, and the gate
/// only verifies the caller. The review text in ADR-067 scope: the gate
/// authenticates tenant callers only; Control Plane authentication is
/// unchanged. Its handler reads the verified account from the request
/// extensions, never from the body (C7).
pub const TENANT_RPCS: &[&str] = &["/openinfra.functions.v1.FunctionService/Invoke"];

/// Builds the tenant gate from the chain (ADR-067). The genesis hash and the
/// finalized lease reads come from the same chain source as the rest of the
/// Agent, and the provider account is the Agent's own key.
pub async fn build_tenant_gate(
    chain: Arc<dyn agent_chain::ChainVerifier>,
    provider: [u8; 32],
    started_at: u64,
) -> Result<TenantGate> {
    let genesis = chain
        .signing_genesis_hash()
        .await
        .context("read the chain's genesis hash for caller authentication")?;
    let verifier = CallerVerifier::new(
        agent_core::callerauth::CallerAuthConfig {
            enabled: true,
            ..agent_core::callerauth::CallerAuthConfig::default()
        },
        provider,
        started_at,
    );
    let limiter = FailureLimiter::new(20, 60, 10_000);
    let leases: Arc<dyn FinalizedLeases> = Arc::new(
        agent_chain::callerauth_leases::CachedLeases::new(chain, provider),
    );
    TenantGate::new(verifier, limiter, leases, genesis, TENANT_RPCS)
        .map_err(|error| anyhow::anyhow!("tenant RPC table is invalid: {error}"))
}

/// Header names carrying a tenant-signed request (ADR-067 §1.2). The body is
/// the signed payload, and the RPC path is the signed method.
pub const CALLER_ACCOUNT: &str = "x-openinfra-caller-account";
pub const CALLER_PROVIDER: &str = "x-openinfra-caller-provider";
pub const CALLER_LEASE_ID: &str = "x-openinfra-caller-lease-id";
pub const CALLER_NONCE: &str = "x-openinfra-caller-nonce";
pub const CALLER_EXPIRES_AT: &str = "x-openinfra-caller-expires-at";
pub const CALLER_SIGNATURE: &str = "x-openinfra-caller-signature";

/// The refusal a caller sees. It says nothing about which check failed.
const TENANT_REFUSED: &str = "caller is not authorized for this RPC";

/// The one value of a caller header. A header sent twice is refused, so a
/// gateway cannot make the gate read a different value than the one it checks.
fn single<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<&'a str, String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next().ok_or_else(|| format!("missing {name}"))?;
    if values.next().is_some() {
        return Err(format!("{name} is sent more than once"));
    }
    first.to_str().map_err(|_| format!("{name} is not ASCII"))
}

fn hex_field<const N: usize>(headers: &http::HeaderMap, name: &str) -> Result<[u8; N], String> {
    let value = single(headers, name)?;
    let bytes = hex::decode(value).map_err(|_| format!("{name} is not hex"))?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| format!("{name} has the wrong length"))
}

fn u64_field(headers: &http::HeaderMap, name: &str) -> Result<u64, String> {
    let value = single(headers, name)?;
    // Digits only: no sign, no spaces, no leading "+".
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name} is not a number"));
    }
    value
        .parse::<u64>()
        .map_err(|_| format!("{name} is out of range"))
}

/// Builds the signed request from headers. The method is the RPC path, so a
/// request cannot be replayed as another RPC.
pub fn caller_request_from_headers(
    headers: &http::HeaderMap,
    path: &str,
) -> Result<CallerRequest, String> {
    let account: [u8; 32] = hex_field(headers, CALLER_ACCOUNT)?;
    let provider: [u8; 32] = hex_field(headers, CALLER_PROVIDER)?;
    let nonce: [u8; NONCE_LEN] = hex_field(headers, CALLER_NONCE)?;
    let signature = hex::decode(single(headers, CALLER_SIGNATURE)?)
        .map_err(|_| format!("{CALLER_SIGNATURE} is not hex"))?;
    Ok(CallerRequest {
        account,
        provider,
        method: path.to_string(),
        lease_id: u64_field(headers, CALLER_LEASE_ID)?,
        nonce,
        expires_at: u64_field(headers, CALLER_EXPIRES_AT)?,
        signature,
    })
}

/// The decision for one tenant-signed request, independent of the transport.
/// `source` is the peer address; without one the request is refused.
pub async fn authorize_tenant_rpc(
    gate: &TenantGate,
    source: Option<SourceKey>,
    headers: &http::HeaderMap,
    path: &str,
    body: &[u8],
    now: u64,
) -> Result<VerifiedTenant, CallerAuthError> {
    let source = source.ok_or(CallerAuthError::BadSignature)?;
    let req = caller_request_from_headers(headers, path)
        .map_err(|_| CallerAuthError::MalformedSignature)?;
    authorize_tenant(
        &gate.verifier,
        &gate.limiter,
        &source,
        &req,
        body,
        &gate.genesis,
        path,
        now,
        gate.leases.as_ref(),
    )
    .await
    .map(|consumer| VerifiedTenant {
        account: consumer,
        lease_id: req.lease_id,
    })
}

fn peer_source<B>(request: &http::Request<B>) -> Option<SourceKey> {
    let ip = request
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()
        .and_then(|info| info.get_ref().remote_addr())
        .or_else(|| {
            request
                .extensions()
                .get::<TcpConnectInfo>()
                .and_then(|info| info.remote_addr())
        })?
        .ip();
    Some(source_key(ip))
}

/// Wraps the gRPC service with the caller check.
#[derive(Clone)]
pub struct Authorized<S> {
    inner: S,
    portals: LivePortalKeys,
    validators: ValidatorAllowlist,
    tenant: Option<Arc<TenantGate>>,
}

impl<S> Authorized<S> {
    pub fn new(inner: S, portals: LivePortalKeys, validators: ValidatorAllowlist) -> Self {
        Self {
            inner,
            portals,
            validators,
            tenant: None,
        }
    }

    /// Enables tenant-signed RPCs for the paths the gate lists (tests only;
    /// the server sets the gate through `GateLayer`).
    #[cfg(test)]
    #[cfg(test)]
    #[cfg(test)]
    pub fn with_tenant_gate(mut self, gate: TenantGate) -> Self {
        self.tenant = Some(Arc::new(gate));
        self
    }

    fn permits(&self, caller: Option<[u8; 32]>, path: &str) -> bool {
        key_permits(&self.portals, &self.validators, caller, path)
    }
}

/// Both key sets are read on every check, so a removed Portal key or a
/// validator that leaves the active set loses access on connections it already
/// holds.
fn key_permits(
    portals: &LivePortalKeys,
    validators: &ValidatorAllowlist,
    caller: Option<[u8; 32]>,
    path: &str,
) -> bool {
    match caller {
        Some(key) if portals.contains(&key) => PORTAL_RPCS.contains(&path),
        Some(key) if validators.contains(&key) => VALIDATOR_RPCS.contains(&path),
        _ => false,
    }
}

fn caller_key<B>(request: &http::Request<B>) -> Option<[u8; 32]> {
    let certificates = request
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()?
        .peer_certs()?;
    extract_ed25519_raw_public_key(certificates.first()?.as_ref())
}

impl<S> Service<http::Request<BoxBody>> for Authorized<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>> + Clone + Send + 'static,
    S::Error: Into<BoxError>,
    S::Future: Send + 'static,
{
    type Response = http::Response<BoxBody>;
    type Error = BoxError;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        let path = request.uri().path().to_string();
        if let Some(gate) = self.tenant.clone().filter(|gate| gate.lists(&path)) {
            let mut inner = self.inner.clone();
            let source = peer_source(&request);
            return Box::pin(async move {
                let (parts, body) = request.into_parts();
                // Cheap checks first (G2): a source in a failure lockout, or a
                // request without well-formed caller headers, never has its body read.
                let Some(src) = source else {
                    return Ok(refused());
                };
                // Unknown sources are read only while the global budget has room (G6).
                if !gate.limiter.may_read(&src, now_secs()) {
                    return Ok(refused());
                }
                if caller_request_from_headers(&parts.headers, &path).is_err() {
                    gate.limiter.record_failure(&src, now_secs());
                    return Ok(refused());
                }
                // Pre-authentication memory is bounded in total (G7) and per
                // kind of source (N2, N4): a read that finds no free slot is
                // refused unread.
                let Some(reservation) = gate.reserve_read(src, now_secs()) else {
                    return Ok(refused());
                };
                // The body is read under a size bound and a deadline, so an oversized
                // or stalled body is refused unread past the bound (N2).
                let read = tokio::time::timeout(
                    PRE_AUTH_READ_DEADLINE,
                    http_body_util::BodyExt::collect(http_body_util::Limited::new(
                        body,
                        TENANT_MAX_BODY_BYTES,
                    )),
                )
                .await;
                // The read slots are released once the body is read (N1): they do
                // not stay held through the handler.
                drop(reservation);
                let bytes = match read {
                    Ok(Ok(collected)) => collected.to_bytes(),
                    _ => {
                        gate.limiter.record_failure(&src, now_secs());
                        return Ok(refused());
                    }
                };
                match authorize_tenant_rpc(&gate, source, &parts.headers, &path, &bytes, now_secs())
                    .await
                {
                    Ok(verified) => {
                        let mut rebuilt = http::Request::from_parts(
                            parts,
                            tonic::body::boxed(http_body_util::Full::new(bytes)),
                        );
                        // The handler reads the verified account and lease from here, never from the body.
                        rebuilt.extensions_mut().insert(verified);
                        inner.call(rebuilt).await.map_err(Into::into)
                    }
                    Err(error) => {
                        warn!(path = path.as_str(), ?error, "tenant RPC refused");
                        if matches!(error, CallerAuthError::ChainRead(_)) {
                            // The chain view cannot be read or is not current: a named, temporary refusal.
                            Ok(unavailable_chain_view())
                        } else {
                            Ok(refused())
                        }
                    }
                }
            });
        }
        let caller = caller_key(&request);
        if !self.permits(caller, request.uri().path()) {
            // The path is the caller's text: log a bounded prefix of it.
            let path: String = request
                .uri()
                .path()
                .chars()
                .take(LOGGED_PATH_CHARS)
                .collect();
            warn!(%path, stale_portal_keys = self.portals.is_stale(), "RPC refused: caller not authorized");
            return Box::pin(async {
                Ok(Status::permission_denied("caller is not authorized for this RPC").into_http())
            });
        }
        let Some(rpc) = STREAMING_RPCS
            .into_iter()
            .find(|rpc| *rpc == request.uri().path())
        else {
            let response = self.inner.call(request);
            return Box::pin(async move { response.await.map_err(Into::into) });
        };
        let portals = self.portals.clone();
        let validators = self.validators.clone();
        let response = self.inner.call(request);
        Box::pin(async move {
            let response = response.await.map_err(Into::into)?;
            Ok(response.map(|inner| {
                tonic::body::boxed(WhileAuthorized {
                    inner,
                    permitted: Box::new(move || key_permits(&portals, &validators, caller, rpc)),
                    ended: false,
                })
            }))
        })
    }
}

/// Wraps the whole gRPC router (every registered service) in the caller gate:
/// a method reaches a handler only if a policy table lists it (`PORTAL_RPCS`,
/// `VALIDATOR_RPCS`, or `TENANT_RPCS` with a verified signature). Registering
/// a service adds no access by itself.
#[derive(Clone)]
pub struct GateLayer {
    portals: LivePortalKeys,
    validators: ValidatorAllowlist,
    tenant: Option<Arc<TenantGate>>,
}

impl GateLayer {
    pub fn new(portals: LivePortalKeys, validators: ValidatorAllowlist) -> Self {
        Self {
            portals,
            validators,
            tenant: None,
        }
    }
}

impl GateLayer {
    /// Shares one tenant gate between listeners, so both see the same replay
    /// cache and failure limiter.
    pub fn with_shared_tenant_gate(mut self, gate: Arc<TenantGate>) -> Self {
        self.tenant = Some(gate);
        self
    }
}

impl<S> tower::Layer<S> for GateLayer {
    type Service = Authorized<S>;

    fn layer(&self, inner: S) -> Self::Service {
        let mut gate = Authorized::new(inner, self.portals.clone(), self.validators.clone());
        if let Some(tenant) = &self.tenant {
            gate.tenant = Some(tenant.clone());
        }
        gate
    }
}

fn refused() -> http::Response<BoxBody> {
    Status::permission_denied(TENANT_REFUSED).into_http()
}

/// The answer while the chain view is stale or unreadable: a temporary refusal that names the cause,
/// so the caller retries instead of treating the key or lease as refused.
fn unavailable_chain_view() -> http::Response<BoxBody> {
    Status::unavailable("the chain view is not current; retry shortly").into_http()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl<S: NamedService> NamedService for Authorized<S> {
    const NAME: &'static str = S::NAME;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtls::{install_default_crypto_provider, serve_incoming};
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, PKCS_ED25519,
    };
    use std::net::SocketAddr;
    use tonic::codec::ProstCodec;
    use tonic::transport::{Certificate as TlsCertificate, ClientTlsConfig, Endpoint, Identity};
    use tonic::Code;

    const SERVICE: &str = "openinfra.agent.v1.ProviderAgentService";

    /// Stands in for the real service: any request that gets past the check
    /// answers `Unimplemented`.
    #[derive(Clone)]
    struct Reached;

    impl Service<http::Request<BoxBody>> for Reached {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: http::Request<BoxBody>) -> Self::Future {
            Box::pin(async { Ok(Status::unimplemented("reached").into_http()) })
        }
    }

    impl NamedService for Reached {
        const NAME: &'static str = SERVICE;
    }

    /// Every RPC of the contract, read from the `.proto` so a new one is
    /// covered without editing this test.
    fn all_rpcs() -> Vec<String> {
        let rpcs: Vec<String> =
            include_str!("../../../../protocol/proto/openinfra/agent/v1/agent.proto")
                .lines()
                .filter_map(|line| line.trim().strip_prefix("rpc "))
                .filter_map(|rest| rest.split('(').next())
                .map(|name| format!("/{SERVICE}/{}", name.trim()))
                .collect();
        assert!(rpcs.len() >= 11, "parsed too few RPCs: {rpcs:?}");
        rpcs
    }

    struct Client {
        certificate_pem: String,
        key_pem: String,
        raw_key: [u8; 32],
    }

    fn key_pair() -> KeyPair {
        KeyPair::generate_for(&PKCS_ED25519).unwrap()
    }

    fn client(common_name: &str, issuer: Option<(&Certificate, &KeyPair)>) -> Client {
        let key = key_pair();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let certificate = match issuer {
            Some((ca, ca_key)) => params.signed_by(&key, ca, ca_key).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        Client {
            certificate_pem: certificate.pem(),
            key_pem: key.serialize_pem(),
            raw_key: key.public_key_raw().try_into().unwrap(),
        }
    }

    fn ca() -> (Certificate, KeyPair) {
        let key = key_pair();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        (params.self_signed(&key).unwrap(), key)
    }

    struct Agent {
        address: SocketAddr,
        server_certificate_pem: String,
    }

    async fn start_agent(portals: LivePortalKeys, validators: ValidatorAllowlist) -> Agent {
        install_default_crypto_provider();
        let key = key_pair();
        let certificate = CertificateParams::new(vec!["agent.local".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let incoming = serve_incoming(
            address,
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            portals.clone(),
            validators.clone(),
        )
        .await
        .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .layer(GateLayer::new(portals, validators))
                .add_service(Reached)
                .serve_with_incoming(incoming),
        );
        Agent {
            address,
            server_certificate_pem: certificate.pem(),
        }
    }

    fn channel(agent: &Agent, client: Option<&Client>) -> tonic::transport::Channel {
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(TlsCertificate::from_pem(&agent.server_certificate_pem))
            .domain_name("agent.local");
        if let Some(client) = client {
            tls = tls.identity(Identity::from_pem(&client.certificate_pem, &client.key_pem));
        }
        Endpoint::from_shared(format!("https://{}", agent.address))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect_lazy()
    }

    async fn call(channel: &tonic::transport::Channel, path: &str) -> Code {
        let mut grpc = tonic::client::Grpc::new(channel.clone());
        if grpc.ready().await.is_err() {
            return Code::Unavailable;
        }
        grpc.unary(
            tonic::Request::new(()),
            path.parse().unwrap(),
            ProstCodec::<(), ()>::default(),
        )
        .await
        .expect_err("the stand-in service never succeeds")
        .code()
    }

    #[tokio::test]
    async fn every_pinned_portal_key_reaches_every_rpc() {
        let (ca_certificate, ca_key) = ca();
        // Two keys pinned at once: a second Portal, or a rotation in progress.
        let self_signed = client("portal", None);
        let ca_issued = client("portal-next", Some((&ca_certificate, &ca_key)));
        let agent = start_agent(
            PortalKeys::from_iter([self_signed.raw_key, ca_issued.raw_key]).into(),
            ValidatorAllowlist::new(),
        )
        .await;
        for portal in [&self_signed, &ca_issued] {
            let channel = channel(&agent, Some(portal));
            for rpc in all_rpcs() {
                assert_eq!(call(&channel, &rpc).await, Code::Unimplemented, "{rpc}");
            }
        }
    }

    /// What a Portal relies on when it calls a newer RPC: this Agent refuses it
    /// before any handler, and never takes it for another one.
    #[tokio::test]
    async fn a_portal_is_refused_an_rpc_this_agent_does_not_know() {
        let portal = client("portal", None);
        let agent = start_agent(
            PortalKeys::from_iter([portal.raw_key]).into(),
            ValidatorAllowlist::new(),
        )
        .await;
        let channel = channel(&agent, Some(&portal));
        let rpc = format!("/{SERVICE}/StopSomeNewWay");
        assert_eq!(call(&channel, &rpc).await, Code::PermissionDenied);
    }

    #[tokio::test]
    async fn provider_certificate_unpinned_key_and_no_certificate_reach_no_rpc() {
        let (ca_certificate, ca_key) = ca();
        let portal = client("control-plane", Some((&ca_certificate, &ca_key)));
        // The shape of an enrollment leaf (ADR-027 §2): same CA, provider id
        // as the common name.
        let provider = client(&"ab".repeat(32), Some((&ca_certificate, &ca_key)));
        let unpinned = client("portal", None);
        let agent = start_agent(
            PortalKeys::from_iter([portal.raw_key]).into(),
            ValidatorAllowlist::new(),
        )
        .await;
        for caller in [Some(&provider), Some(&unpinned), None] {
            let channel = channel(&agent, caller);
            for rpc in all_rpcs() {
                let code = call(&channel, &rpc).await;
                assert_ne!(code, Code::Unimplemented, "{rpc} was reached");
            }
        }
    }

    /// The tenant port's gate holds its own, empty Portal key set (ADR-067 Amendment 2):
    /// a Portal key pinned on the Portal port is refused there, for every RPC.
    #[tokio::test]
    async fn a_portal_key_is_refused_on_the_tenant_port() {
        let portal = client("portal", None);
        let agent = start_agent(LivePortalKeys::default(), ValidatorAllowlist::new()).await;
        let channel = channel(&agent, Some(&portal));
        for rpc in all_rpcs() {
            let code = call(&channel, &rpc).await;
            assert_ne!(
                code,
                Code::Unimplemented,
                "{rpc} was reached by a Portal key"
            );
        }
    }

    /// The function RPC is the only one the tenant gate lists (ADR-067 Amendment 2).
    #[test]
    fn the_tenant_gate_lists_only_the_function_invoke() {
        assert_eq!(
            TENANT_RPCS,
            &["/openinfra.functions.v1.FunctionService/Invoke"]
        );
    }

    /// The gate inserts the type the function handler reads: the callerauth type,
    /// re-exported by invocation_service. A different type would fail to compile here.
    #[test]
    fn the_verified_tenant_is_the_type_the_handler_reads() {
        fn same(
            verified: agent_core::callerauth::VerifiedTenant,
        ) -> agent_core::invocation_service::VerifiedTenant {
            verified
        }
        let _ = same;
        // The gate inserts one type and the handler reads the other path: they must be one type.
        assert_eq!(
            std::any::TypeId::of::<agent_core::callerauth::VerifiedTenant>(),
            std::any::TypeId::of::<agent_core::invocation_service::VerifiedTenant>(),
        );
    }

    #[tokio::test]
    async fn validator_reaches_only_the_challenge_rpcs_while_active() {
        let validator = client("network-validator", None);
        let validators = ValidatorAllowlist::new();
        validators.set([validator.raw_key]);
        let agent = start_agent(LivePortalKeys::default(), validators.clone()).await;
        let channel = channel(&agent, Some(&validator));
        for rpc in all_rpcs() {
            let expected = if VALIDATOR_RPCS.contains(&rpc.as_str()) {
                Code::Unimplemented
            } else {
                Code::PermissionDenied
            };
            assert_eq!(call(&channel, &rpc).await, expected, "{rpc}");
        }
        // Dropped from the active set: the open connection stops working too.
        validators.set([]);
        for rpc in VALIDATOR_RPCS {
            assert_eq!(call(&channel, rpc).await, Code::PermissionDenied, "{rpc}");
        }
    }

    #[test]
    fn a_session_without_an_authorized_key_is_permitted_nothing() {
        // The layer stands on its own, whatever the TLS verifier let through.
        let layer = Authorized::new(
            (),
            PortalKeys::from_iter([[1; 32]]).into(),
            ValidatorAllowlist::new(),
        );
        for rpc in all_rpcs() {
            assert!(!layer.permits(None, &rpc), "{rpc}");
            assert!(!layer.permits(Some([2; 32]), &rpc), "{rpc}");
            assert!(layer.permits(Some([1; 32]), &rpc), "{rpc}");
        }
    }

    #[test]
    fn every_validator_rpc_exists_in_the_contract() {
        let rpcs = all_rpcs();
        for rpc in VALIDATOR_RPCS {
            assert!(rpcs.iter().any(|known| known == rpc), "{rpc}");
        }
    }

    fn config(chain_mode: ChainMode, portal_keys: &[&str]) -> AgentConfig {
        let mut config: AgentConfig = serde_yaml::from_str(
            "agent: {id: null, protocol_version: '1', agent_version: '0.1.0'}\n\
             security: {key_path: identity.key}\n\
             control_plane: {endpoint: 'https://127.0.0.1:50051'}\n",
        )
        .unwrap();
        config.chain.chain_mode = chain_mode;
        config.control_plane.portal_keys = portal_keys.iter().map(|k| k.to_string()).collect();
        config
    }

    #[test]
    fn key_groups_need_a_chain_and_no_vm_workloads() {
        let grouped = |mode| {
            let mut config = config(mode, &[]);
            config.control_plane.portals = vec![agent_core::PortalGroup {
                account: hex::encode([1; 32]),
                keys: vec![hex::encode([2; 32])],
                endpoints: Vec::new(),
                server_name: None,
                ca_file: None,
            }];
            config
        };
        assert!(startup_portal_keys(&grouped(ChainMode::Off)).is_err());
        assert!(startup_portal_keys(&grouped(ChainMode::Verify))
            .unwrap()
            .is_grouped());
        let mut with_vms = grouped(ChainMode::Pull);
        with_vms.executor.vm_enabled = true;
        assert!(startup_portal_keys(&with_vms).is_err());
    }

    #[test]
    fn the_dev_listener_is_not_held_to_pinned_keys() {
        let portals = LivePortalKeys::from(PortalKeys::default());
        assert!(keys_view(true, &portals).is_none());
        // Elsewhere the handlers see the set as it is, an empty one included.
        let view = keys_view(false, &portals).expect("keys");
        assert!(view().is_empty());
        portals.replace([[1; 32]].into_iter().collect());
        assert_eq!(view().len(), 1);
    }

    #[test]
    fn a_reread_is_held_to_what_the_agent_started_with() {
        let (a, b) = ("https://cp-a:50051", "https://cp-b:50051");
        let group = |account: u8, url: &str| agent_core::PortalGroup {
            account: hex::encode([account; 32]),
            keys: vec![hex::encode([account + 10; 32])],
            endpoints: vec![url.to_string()],
            server_name: Some(format!("cp-{account}")),
            ca_file: None,
        };
        let grouped = |portals| {
            let mut config = config(ChainMode::Verify, &[]);
            config.control_plane.endpoint = String::new();
            config.control_plane.endpoints = vec![a.to_string(), b.to_string()];
            config.control_plane.portals = portals;
            config
        };
        let running = grouped(vec![group(1, a), group(2, b)]);
        let reread = |next: &AgentConfig| reread_portal_keys(&running, next);

        assert_eq!(reread(&running).unwrap().len(), 2);
        // A Portal is removed without a restart.
        assert_eq!(reread(&grouped(vec![group(1, a)])).unwrap().len(), 1);
        // An address changes hands only at a restart.
        assert!(reread(&grouped(vec![group(1, b), group(2, a)])).is_err());
        assert!(reread(&grouped(vec![group(3, a), group(2, b)])).is_err());

        let key = "11".repeat(32);
        let flat = config(ChainMode::Verify, &[&key]);
        assert!(reread(&flat).is_err());
        assert!(reread_portal_keys(&flat, &running).is_err());
        assert!(reread_portal_keys(&flat, &flat).is_ok());
    }

    #[test]
    fn an_agent_without_a_portal_key_fails_closed() {
        // A config written before the field existed.
        for mode in [ChainMode::Off, ChainMode::Verify] {
            let error = startup_portal_keys(&config(mode, &[])).unwrap_err();
            assert!(error.to_string().contains("portal_keys"), "{error}");
        }
        assert!(startup_portal_keys(&config(ChainMode::Pull, &[]))
            .unwrap()
            .is_empty());
        let key = "11".repeat(32);
        assert_eq!(
            startup_portal_keys(&config(ChainMode::Off, &[&key]))
                .unwrap()
                .len(),
            1
        );
        assert!(startup_portal_keys(&config(ChainMode::Off, &["nonsense"])).is_err());
    }

    #[tokio::test]
    async fn a_removed_key_stops_working_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-keys");
        let old = client("portal", None);
        let new = client("portal-next", None);
        let mut settings = config(ChainMode::Off, &[]).control_plane;
        settings.portal_keys_file = Some(file.clone());
        let load = || settings.load_portal_keys().map_err(anyhow::Error::from);
        let write = |keys: &[&Client]| {
            let lines: Vec<String> = keys.iter().map(|c| hex::encode(c.raw_key)).collect();
            write_key_file(&file, &lines.join("\n"));
        };

        write(&[&old]);
        let portals = LivePortalKeys::from(load().unwrap());
        let agent = start_agent(portals.clone(), ValidatorAllowlist::new()).await;
        let old_channel = channel(&agent, Some(&old));
        let rpc = format!("/{SERVICE}/Stop");
        assert_eq!(call(&old_channel, &rpc).await, Code::Unimplemented);

        // Rotation: the next key is added, then the old one removed.
        let mut last_error = None;
        write(&[&old, &new]);
        apply_reload(&portals, load(), &mut last_error);
        let new_channel = channel(&agent, Some(&new));
        assert_eq!(call(&new_channel, &rpc).await, Code::Unimplemented);
        write(&[&new]);
        apply_reload(&portals, load(), &mut last_error);
        // Refused on the connection it already holds, and on a new one.
        assert_eq!(call(&old_channel, &rpc).await, Code::PermissionDenied);
        assert_ne!(
            call(&channel(&agent, Some(&old)), &rpc).await,
            Code::Unimplemented
        );
        assert_eq!(call(&new_channel, &rpc).await, Code::Unimplemented);

        // An unreadable source keeps nobody, and a repaired one restores.
        write_key_file(&file, "not a key");
        apply_reload(&portals, load(), &mut last_error);
        assert_eq!(call(&new_channel, &rpc).await, Code::PermissionDenied);
        assert!(last_error.is_some());
        write(&[&new]);
        apply_reload(&portals, load(), &mut last_error);
        assert_eq!(call(&new_channel, &rpc).await, Code::Unimplemented);
        assert!(last_error.is_none());
    }

    fn write_key_file(path: &std::path::Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, contents).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    async fn wait_until(what: &str, condition: impl Fn() -> bool) {
        for _ in 0..200 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting until {what}");
    }

    /// A read that hangs or panics must not leave the last key set in force.
    #[tokio::test]
    async fn a_read_that_hangs_or_panics_drops_the_keys_until_one_succeeds() {
        use std::sync::atomic::{AtomicU8, Ordering};
        const GOOD: u8 = 0;
        const HANG: u8 = 1;
        const PANIC: u8 = 2;
        let key = [5; 32];
        let mode = Arc::new(AtomicU8::new(GOOD));
        let portals = LivePortalKeys::from(PortalKeys::from_iter([key]));
        let read_mode = Arc::clone(&mode);
        let task = tokio::spawn(reload_loop(
            portals.clone(),
            Arc::new(move || {
                match read_mode.load(Ordering::SeqCst) {
                    HANG => {
                        while read_mode.load(Ordering::SeqCst) == HANG {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    PANIC => panic!("broken read"),
                    _ => {}
                }
                Ok(PortalKeys::from_iter([key]))
            }),
            Duration::from_millis(10),
            Duration::from_millis(100),
        ));

        for broken in [HANG, PANIC] {
            mode.store(broken, Ordering::SeqCst);
            wait_until("the keys are dropped", || !portals.contains(&key)).await;
            mode.store(GOOD, Ordering::SeqCst);
            wait_until("the keys are back", || portals.contains(&key)).await;
        }
        task.abort();
    }

    /// A body that never runs out, like a metrics stream.
    struct Endless;

    impl Body for Endless {
        type Data = <BoxBody as Body>::Data;
        type Error = <BoxBody as Body>::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(Some(Ok(Frame::data(Default::default()))))
        }
    }

    #[tokio::test]
    async fn an_open_stream_ends_when_its_key_is_removed() {
        let key = [9; 32];
        let portals = LivePortalKeys::from(PortalKeys::from_iter([key]));
        let validators = ValidatorAllowlist::new();
        let live = portals.clone();
        let mut body = WhileAuthorized {
            inner: tonic::body::boxed(Endless),
            permitted: Box::new(move || {
                key_permits(&live, &validators, Some(key), STREAMING_RPCS[0])
            }),
            ended: false,
        };
        for _ in 0..3 {
            assert!(next_frame(&mut body).await.unwrap().unwrap().is_data());
        }
        portals.replace(PortalKeys::default());
        let last = next_frame(&mut body).await.unwrap().unwrap();
        assert_eq!(last.into_trailers().unwrap()["grpc-status"], "7");
        assert!(next_frame(&mut body).await.is_none());
    }

    async fn next_frame(
        body: &mut WhileAuthorized,
    ) -> Option<Result<Frame<<BoxBody as Body>::Data>, Status>> {
        std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
    }

    #[test]
    fn every_streaming_rpc_of_the_contract_is_rechecked() {
        let streaming: Vec<String> =
            include_str!("../../../../protocol/proto/openinfra/agent/v1/agent.proto")
                .lines()
                .filter(|line| line.contains("returns (stream "))
                .filter_map(|line| line.trim().strip_prefix("rpc "))
                .filter_map(|rest| rest.split('(').next())
                .map(|name| format!("/{SERVICE}/{}", name.trim()))
                .collect();
        assert_eq!(streaming, STREAMING_RPCS);
    }
}

#[cfg(test)]
mod tenant_tests {
    use super::*;
    use agent_core::callerauth::CallerAuthConfig;

    const PATH: &str = "/openinfra.tenant.v1.Invoke/Call";

    struct NoLeases;
    #[async_trait::async_trait]
    impl FinalizedLeases for NoLeases {
        async fn authority(
            &self,
            _: u64,
        ) -> Result<Option<agent_core::callerauth::Authority>, CallerAuthError> {
            Ok(None)
        }
    }

    /// Answers OK to anything that gets past the check.
    #[derive(Clone)]
    struct Ok204;

    /// Stands in for ProviderAgentService (its real name, so the table applies).
    #[derive(Clone)]
    struct AgentStub;
    impl NamedService for AgentStub {
        const NAME: &'static str = "openinfra.agent.v1.ProviderAgentService";
    }
    impl Service<http::Request<BoxBody>> for AgentStub {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Infallible>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: http::Request<BoxBody>) -> Self::Future {
            std::future::ready(Ok(http::Response::new(tonic::body::empty_body())))
        }
    }

    /// Stands in for a second service registered on the router (FunctionService).
    #[derive(Clone)]
    struct OtherStub;
    impl NamedService for OtherStub {
        const NAME: &'static str = "openinfra.functions.v1.FunctionService";
    }
    impl Service<http::Request<BoxBody>> for OtherStub {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Infallible>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: http::Request<BoxBody>) -> Self::Future {
            std::future::ready(Ok(http::Response::new(tonic::body::empty_body())))
        }
    }

    fn portal_router() -> Authorized<tonic::service::Routes> {
        let routes = tonic::service::Routes::new(AgentStub).add_service(OtherStub);
        Authorized::new(
            routes,
            PortalKeys::from_iter([[1; 32]]).into(),
            ValidatorAllowlist::default(),
        )
    }

    #[tokio::test]
    async fn a_request_without_a_verified_caller_never_reaches_the_router() {
        // No TLS peer identity: every path on the router is refused, including a
        // second registered service. Registration grants nothing by itself.
        for path in [
            "/openinfra.functions.v1.FunctionService/Invoke",
            "/openinfra.agent.v1.ProviderAgentService/HealthCheck",
        ] {
            let mut svc = portal_router();
            let req = http::Request::builder()
                .uri(path)
                .body(tonic::body::empty_body())
                .unwrap();
            let res = svc.call(req).await.unwrap();
            assert_eq!(res.headers().get("grpc-status").unwrap(), "7", "{path}");
        }
    }

    #[test]
    fn a_portal_reaches_only_listed_agent_methods() {
        let svc = portal_router();
        let portal = Some([1; 32]);
        assert!(svc.permits(
            portal,
            "/openinfra.agent.v1.ProviderAgentService/HealthCheck"
        ));
        assert!(!svc.permits(portal, "/openinfra.agent.v1.ProviderAgentService/Unlisted"));
        assert!(!svc.permits(portal, "/openinfra.functions.v1.FunctionService/Invoke"));
        assert!(!svc.permits(None, "/openinfra.agent.v1.ProviderAgentService/HealthCheck"));
    }

    #[tokio::test]
    async fn the_router_dispatches_each_registered_service_by_name() {
        let mut router = tonic::service::Routes::new(AgentStub).add_service(OtherStub);
        for path in [
            "/openinfra.agent.v1.ProviderAgentService/HealthCheck",
            "/openinfra.functions.v1.FunctionService/Invoke",
        ] {
            let req = http::Request::builder()
                .uri(path)
                .body(tonic::body::empty_body())
                .unwrap();
            let res = router.call(req).await.unwrap();
            assert!(
                res.headers().get("grpc-status").is_none(),
                "{path} was not routed"
            );
        }
    }

    /// N2: one source holds at most PER_SOURCE_PENDING_READS pre-authentication
    /// reads, and each read is released when it ends.
    #[tokio::test]
    async fn one_source_cannot_hold_more_than_its_share_of_pending_reads() {
        let g = Arc::new(gate(&[PATH]));
        let source: SourceKey = [3; 16];
        let held: Vec<_> = (0..PER_SOURCE_PENDING_READS)
            .map(|_| g.reserve_source_read(source).expect("within the share"))
            .collect();
        assert!(
            g.reserve_source_read(source).is_none(),
            "the share is used up"
        );
        assert!(
            g.reserve_source_read([4; 16]).is_some(),
            "another source is not affected"
        );
        drop(held);
        assert!(
            g.reserve_source_read(source).is_some(),
            "released reads free the share"
        );
    }

    /// N4: unknown sources hold at most UNKNOWN_PRE_AUTH_READS read slots together,
    /// so a source that passed a full check keeps a free slot.
    #[tokio::test]
    async fn unknown_sources_cannot_take_every_read_slot() {
        let g = Arc::new(gate(&[PATH]));
        let now = now_secs();
        let mut held = Vec::new();
        for n in 0..=UNKNOWN_PRE_AUTH_READS as u8 {
            let source: SourceKey = [0x40 + n; 16];
            if let Some(read) = g.reserve_read(source, now) {
                held.push(read);
            }
        }
        assert_eq!(
            held.len(),
            UNKNOWN_PRE_AUTH_READS,
            "unknown sources hold only their share of the read slots"
        );
        let known: SourceKey = [0x90; 16];
        g.limiter.record_success(&known, now);
        assert!(
            g.reserve_read(known, now).is_some(),
            "a known source still gets a read slot"
        );
    }

    /// G7: with no read slot free, a tenant request is refused before its body is read.
    #[tokio::test]
    async fn a_request_with_no_read_slot_is_refused_before_its_body_is_read() {
        let mut g = gate(&[PATH]);
        g.pre_auth = Arc::new(tokio::sync::Semaphore::new(0));
        let mut svc = Authorized::new(
            Ok204,
            PortalKeys::default().into(),
            ValidatorAllowlist::default(),
        )
        .with_tenant_gate(g);
        let req = http::Request::builder()
            .uri(PATH)
            .body(tonic::body::empty_body())
            .unwrap();
        let res = svc.call(req).await.unwrap();
        assert_eq!(res.headers().get("grpc-status").unwrap(), "7");
    }

    #[test]
    fn no_tenant_rpc_shares_a_path_with_the_portal_or_validator_tables() {
        for path in TENANT_RPCS {
            assert!(!PORTAL_RPCS.contains(path), "{path} is in PORTAL_RPCS too");
            assert!(
                !VALIDATOR_RPCS.contains(path),
                "{path} is in VALIDATOR_RPCS too"
            );
        }
    }

    #[test]
    fn a_caller_header_sent_twice_is_refused() {
        let mut headers = http::HeaderMap::new();
        headers.append(CALLER_LEASE_ID, "7".parse().unwrap());
        headers.append(CALLER_LEASE_ID, "9".parse().unwrap());
        assert!(u64_field(&headers, CALLER_LEASE_ID).is_err());
    }

    #[test]
    fn a_lease_header_with_a_sign_or_spaces_is_refused() {
        for bad in ["+7", " 7", "7 ", "-7", ""] {
            let mut headers = http::HeaderMap::new();
            headers.insert(CALLER_LEASE_ID, bad.parse().unwrap());
            assert!(
                u64_field(&headers, CALLER_LEASE_ID).is_err(),
                "{bad:?} was accepted"
            );
        }
        let mut ok = http::HeaderMap::new();
        ok.insert(CALLER_LEASE_ID, "7".parse().unwrap());
        assert_eq!(u64_field(&ok, CALLER_LEASE_ID), Ok(7));
    }

    #[test]
    fn portal_rpcs_match_the_proto() {
        let proto: Vec<String> =
            include_str!("../../../../protocol/proto/openinfra/agent/v1/agent.proto")
                .lines()
                .filter_map(|line| line.trim().strip_prefix("rpc "))
                .filter_map(|rest| rest.split('(').next())
                .map(|name| format!("/openinfra.agent.v1.ProviderAgentService/{}", name.trim()))
                .collect();
        let mut listed: Vec<String> = PORTAL_RPCS.iter().map(|s| s.to_string()).collect();
        let mut proto = proto;
        listed.sort();
        proto.sort();
        assert_eq!(listed, proto);
    }
    impl Service<http::Request<BoxBody>> for Ok204 {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Infallible>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: http::Request<BoxBody>) -> Self::Future {
            std::future::ready(Ok(http::Response::new(tonic::body::empty_body())))
        }
    }

    fn gate(rpcs: &[&'static str]) -> TenantGate {
        TenantGate::new(
            CallerVerifier::new(
                CallerAuthConfig {
                    enabled: true,
                    ..CallerAuthConfig::default()
                },
                [0x55; 32],
                0,
            ),
            FailureLimiter::new(1, 60, 16),
            Arc::new(NoLeases),
            [0x11; 32],
            rpcs,
        )
        .unwrap()
    }

    fn headers(signature: &str) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        h.insert(CALLER_ACCOUNT, "aa".repeat(32).parse().unwrap());
        h.insert(CALLER_PROVIDER, "55".repeat(32).parse().unwrap());
        h.insert(CALLER_LEASE_ID, "7".parse().unwrap());
        h.insert(CALLER_NONCE, "33".repeat(16).parse().unwrap());
        h.insert(CALLER_EXPIRES_AT, "1000".parse().unwrap());
        h.insert(CALLER_SIGNATURE, signature.parse().unwrap());
        h
    }

    #[test]
    fn headers_parse_into_the_signed_fields_with_the_path_as_method() {
        let req = caller_request_from_headers(&headers(&"00".repeat(65)), PATH).unwrap();
        assert_eq!(req.account, [0xaa; 32]);
        assert_eq!(req.provider, [0x55; 32]);
        assert_eq!(req.method, PATH);
        assert_eq!(req.lease_id, 7);
        assert_eq!(req.expires_at, 1000);
        assert_eq!(req.signature.len(), 65);
    }

    #[test]
    fn a_missing_or_malformed_header_is_refused() {
        let mut missing = headers(&"00".repeat(65));
        missing.remove(CALLER_NONCE);
        assert!(caller_request_from_headers(&missing, PATH).is_err());
        assert!(caller_request_from_headers(&headers("zz"), PATH).is_err());
    }

    #[test]
    fn a_gate_refuses_a_duplicate_rpc_path_at_construction() {
        let result = TenantGate::new(
            CallerVerifier::new(CallerAuthConfig::default(), [0x55; 32], 0),
            FailureLimiter::new(1, 60, 16),
            Arc::new(NoLeases),
            [0x11; 32],
            &[PATH, PATH],
        );
        assert!(matches!(result, Err(PolicyError::Duplicate(_))));
    }

    #[tokio::test]
    async fn a_request_with_no_peer_address_is_refused() {
        let result = authorize_tenant_rpc(
            &gate(&[PATH]),
            None,
            &headers(&"00".repeat(65)),
            PATH,
            b"b",
            800,
        )
        .await;
        assert_eq!(result, Err(CallerAuthError::BadSignature));
    }

    #[tokio::test]
    async fn repeated_bad_signatures_from_one_source_are_rate_limited() {
        let g = gate(&[PATH]);
        let source = source_key("198.51.100.7".parse().unwrap());
        let h = headers(&"00".repeat(65));
        assert_eq!(
            authorize_tenant_rpc(&g, Some(source), &h, PATH, b"b", 800).await,
            Err(CallerAuthError::BadSignature)
        );
        assert_eq!(
            authorize_tenant_rpc(&g, Some(source), &h, PATH, b"b", 801).await,
            Err(CallerAuthError::RateLimited)
        );
    }

    #[tokio::test]
    async fn an_rpc_not_listed_is_refused_before_any_verification() {
        let g = gate(&[PATH]);
        let mut svc = Authorized::new(
            Ok204,
            PortalKeys::default().into(),
            ValidatorAllowlist::default(),
        )
        .with_tenant_gate(g);
        let req = http::Request::builder()
            .uri("/openinfra.tenant.v1.Invoke/Other")
            .body(tonic::body::empty_body())
            .unwrap();
        let res = svc.call(req).await.unwrap();
        // Not listed: the existing deny-by-default path refuses it.
        assert_eq!(res.headers().get("grpc-status").unwrap(), "7");
    }

    #[tokio::test]
    async fn a_listed_rpc_without_a_peer_address_is_refused() {
        let g = gate(&[PATH]);
        let mut svc = Authorized::new(
            Ok204,
            PortalKeys::default().into(),
            ValidatorAllowlist::default(),
        )
        .with_tenant_gate(g);
        let mut builder = http::Request::builder().uri(PATH);
        for (name, value) in headers(&"00".repeat(65)).iter() {
            builder = builder.header(name, value);
        }
        let req = builder
            .body(tonic::body::boxed(http_body_util::Full::new(
                tonic::codegen::Bytes::from_static(b"b"),
            )))
            .unwrap();
        let res = svc.call(req).await.unwrap();
        assert_eq!(res.headers().get("grpc-status").unwrap(), "7");
    }

    #[tokio::test]
    async fn without_a_gate_a_tenant_rpc_is_refused() {
        let mut svc = Authorized::new(
            Ok204,
            PortalKeys::default().into(),
            ValidatorAllowlist::default(),
        );
        let req = http::Request::builder()
            .uri(PATH)
            .body(tonic::body::empty_body())
            .unwrap();
        let res = svc.call(req).await.unwrap();
        assert_eq!(res.headers().get("grpc-status").unwrap(), "7");
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use agent_core::callerauth::{digest, CallerAuthConfig, LeaseView, LeaseViewState};
    use ed25519_dalek::{Signer, SigningKey};
    use std::net::SocketAddr;
    use tonic::codec::ProstCodec;
    use tonic::transport::Server;

    const SERVICE: &str = "test.TenantSvc";
    const PATH: &str = "/test.TenantSvc/Call";
    const AGENT: [u8; 32] = [0x55; 32];
    const GENESIS: [u8; 32] = [0x11; 32];
    /// A gRPC frame holding an empty message: compression flag, 4-byte length.
    const EMPTY_FRAME: [u8; 5] = [0, 0, 0, 0, 0];

    /// The empty protobuf message both sides exchange.
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct Empty {}

    /// Answers with an empty message, so a client sees success.
    #[derive(Clone)]
    struct TenantSvc;
    impl NamedService for TenantSvc {
        const NAME: &'static str = SERVICE;
    }
    impl Service<http::Request<BoxBody>> for TenantSvc {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Infallible>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: http::Request<BoxBody>) -> Self::Future {
            let body = tonic::body::boxed(http_body_util::Full::new(
                tonic::codegen::Bytes::from_static(&EMPTY_FRAME),
            ));
            let mut response = http::Response::new(body);
            response
                .headers_mut()
                .insert("grpc-status", http::HeaderValue::from_static("0"));
            std::future::ready(Ok(response))
        }
    }

    /// One lease: provider `AGENT`, consumer the test caller, active.
    struct OneLease(LeaseView, [u8; 32]);
    #[async_trait::async_trait]
    impl FinalizedLeases for OneLease {
        async fn authority(
            &self,
            lease_id: u64,
        ) -> Result<Option<agent_core::callerauth::Authority>, CallerAuthError> {
            Ok(
                (lease_id == 7).then_some(agent_core::callerauth::Authority {
                    lease: self.0,
                    key_in_force: Some(self.1),
                }),
            )
        }
    }

    fn caller() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Signs the exact gRPC frame the wire carries, as a real caller would.
    fn sign(frame: &[u8], nonce: [u8; 16], expires_at: u64) -> String {
        let d = digest(&GENESIS, &AGENT, PATH, 7, &nonce, expires_at, frame);
        let mut sig = vec![0u8];
        sig.extend_from_slice(&caller().sign(&d).to_bytes());
        hex::encode(sig)
    }

    async fn serve() -> SocketAddr {
        serve_gate(Arc::new(serving_gate())).await
    }

    fn serving_gate() -> TenantGate {
        gate_for(caller().verifying_key().to_bytes())
    }

    /// A gate whose lease belongs to `consumer`; the test caller's key is the one in force for it.
    fn gate_for(consumer: [u8; 32]) -> TenantGate {
        let key_in_force = caller().verifying_key().to_bytes();
        TenantGate::new(
            CallerVerifier::new(
                CallerAuthConfig {
                    enabled: true,
                    ..CallerAuthConfig::default()
                },
                AGENT,
                0,
            ),
            FailureLimiter::new(100, 60, 64),
            Arc::new(OneLease(
                LeaseView::new(AGENT, consumer, LeaseViewState::Active),
                key_in_force,
            )),
            GENESIS,
            &[PATH],
        )
        .unwrap()
    }

    #[tokio::test]
    async fn the_handler_of_a_rotated_customer_gets_the_lease_consumer_not_the_signing_key() {
        let (consumer, nonce, expires) = ([0x77; 32], [9; 16], now_secs() + 60);
        let mut headers = http::HeaderMap::new();
        for (name, value) in [
            (
                CALLER_ACCOUNT,
                hex::encode(caller().verifying_key().to_bytes()),
            ),
            (CALLER_PROVIDER, hex::encode(AGENT)),
            (CALLER_LEASE_ID, "7".to_string()),
            (CALLER_NONCE, hex::encode(nonce)),
            (CALLER_EXPIRES_AT, expires.to_string()),
            (CALLER_SIGNATURE, sign(&EMPTY_FRAME, nonce, expires)),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        let gate = gate_for(consumer);
        let source = Some([1; 16]);
        let verified =
            authorize_tenant_rpc(&gate, source, &headers, PATH, &EMPTY_FRAME, now_secs())
                .await
                .expect("the key in force is accepted");
        assert_eq!(verified.account, consumer);
        assert_eq!(verified.lease_id, 7);
    }

    async fn serve_gate(gate: Arc<TenantGate>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let layer = GateLayer::new(PortalKeys::default().into(), ValidatorAllowlist::default())
            .with_shared_tenant_gate(gate);
        tokio::spawn(
            Server::builder()
                .layer(layer)
                .add_service(TenantSvc)
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
        );
        addr
    }

    // Test helper: the error is the gRPC Status the gate returns, unboxed on purpose.
    #[allow(clippy::result_large_err)]
    async fn call(
        addr: SocketAddr,
        account: [u8; 32],
        nonce: [u8; 16],
        expires_at: u64,
        signature: &str,
    ) -> Result<(), tonic::Status> {
        let channel = tonic::transport::Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        call_on(channel, account, nonce, expires_at, signature).await
    }

    /// Opens a connection from a chosen local address, so the gate sees that source.
    async fn connect_from(addr: SocketAddr, local: std::net::IpAddr) -> tonic::transport::Channel {
        let connector = tower::service_fn(move |_uri: http::Uri| async move {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind(std::net::SocketAddr::new(local, 0))?;
            let stream = socket.connect(addr).await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
        });
        tonic::transport::Endpoint::from_static("http://agent.test")
            .connect_with_connector(connector)
            .await
            .unwrap()
    }

    /// A tenant call whose body never ends: headers are sent, the body is not.
    // Test helper: the error is the gRPC Status the gate returns, unboxed on purpose.
    #[allow(clippy::result_large_err)]
    async fn stalled_call(
        channel: tonic::transport::Channel,
        nonce: [u8; 16],
        expires_at: u64,
    ) -> Result<(), tonic::Status> {
        let account = caller().verifying_key().to_bytes();
        let signature = sign(&EMPTY_FRAME, nonce, expires_at);
        let mut grpc = tonic::client::Grpc::new(channel);
        grpc.ready().await.unwrap();
        let mut request = tonic::Request::new(tokio_stream::pending::<Empty>());
        let metadata = request.metadata_mut();
        metadata.insert(CALLER_ACCOUNT, hex::encode(account).parse().unwrap());
        metadata.insert(CALLER_PROVIDER, hex::encode(AGENT).parse().unwrap());
        metadata.insert(CALLER_LEASE_ID, "7".parse().unwrap());
        metadata.insert(CALLER_NONCE, hex::encode(nonce).parse().unwrap());
        metadata.insert(CALLER_EXPIRES_AT, expires_at.to_string().parse().unwrap());
        metadata.insert(CALLER_SIGNATURE, signature.parse().unwrap());
        grpc.client_streaming(
            request,
            http::uri::PathAndQuery::from_static(PATH),
            ProstCodec::<Empty, Empty>::default(),
        )
        .await
        .map(|_| ())
    }

    // Test helper: the error is the gRPC Status the gate returns, unboxed on purpose.
    #[allow(clippy::result_large_err)]
    async fn call_on(
        channel: tonic::transport::Channel,
        account: [u8; 32],
        nonce: [u8; 16],
        expires_at: u64,
        signature: &str,
    ) -> Result<(), tonic::Status> {
        let mut grpc = tonic::client::Grpc::new(channel);
        grpc.ready().await.unwrap();
        let mut request = tonic::Request::new(Empty {});
        let metadata = request.metadata_mut();
        metadata.insert(CALLER_ACCOUNT, hex::encode(account).parse().unwrap());
        metadata.insert(CALLER_PROVIDER, hex::encode(AGENT).parse().unwrap());
        metadata.insert(CALLER_LEASE_ID, "7".parse().unwrap());
        metadata.insert(CALLER_NONCE, hex::encode(nonce).parse().unwrap());
        metadata.insert(CALLER_EXPIRES_AT, expires_at.to_string().parse().unwrap());
        metadata.insert(CALLER_SIGNATURE, signature.parse().unwrap());
        grpc.unary(
            request,
            http::uri::PathAndQuery::from_static(PATH),
            ProstCodec::<Empty, Empty>::default(),
        )
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn a_valid_signed_request_over_tcp_is_served_once_and_then_refused_as_a_replay() {
        let addr = serve().await;
        let account = caller().verifying_key().to_bytes();
        let nonce = [0x42u8; 16];
        let expires = now_secs() + 60;
        let signature = sign(&EMPTY_FRAME, nonce, expires);
        call(addr, account, nonce, expires, &signature)
            .await
            .expect("a valid signed request is served");
        let replay = call(addr, account, nonce, expires, &signature).await;
        assert_eq!(replay.unwrap_err().code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn a_signature_over_a_different_body_is_refused_over_tcp() {
        let addr = serve().await;
        let account = caller().verifying_key().to_bytes();
        let nonce = [0x43u8; 16];
        let expires = now_secs() + 60;
        // Signed over a different frame than the one sent.
        let signature = sign(&[1, 0, 0, 0, 0], nonce, expires);
        let result = call(addr, account, nonce, expires, &signature).await;
        assert_eq!(result.unwrap_err().code(), tonic::Code::PermissionDenied);
    }

    /// N1 and N2 over a real connection: 32 stalled bodies from one source (the whole
    /// pre-authentication pool before the fix) must not stop a legitimate tenant from
    /// another source, and every read slot is free once the calls are over.
    /// Answers after a delay and counts the requests that reached it.
    #[derive(Clone)]
    struct SlowTenantSvc {
        entered: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl NamedService for SlowTenantSvc {
        const NAME: &'static str = SERVICE;
    }
    impl Service<http::Request<BoxBody>> for SlowTenantSvc {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Self::Response, Infallible>> + Send>,
        >;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: http::Request<BoxBody>) -> Self::Future {
            let entered = Arc::clone(&self.entered);
            Box::pin(async move {
                entered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                let body = tonic::body::boxed(http_body_util::Full::new(
                    tonic::codegen::Bytes::from_static(&EMPTY_FRAME),
                ));
                let mut response = http::Response::new(body);
                response
                    .headers_mut()
                    .insert("grpc-status", http::HeaderValue::from_static("0"));
                Ok(response)
            })
        }
    }

    /// N1: a read slot is released once its body is read, not held by the handler.
    /// 32 admitted calls sit in a slow handler: every read slot is free while they
    /// run, and a call from another known source is served.
    #[tokio::test]
    async fn read_slots_are_free_while_admitted_calls_run_in_the_handler() {
        let gate = Arc::new(serving_gate());
        let now = now_secs();
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let addr = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let layer = GateLayer::new(PortalKeys::default().into(), ValidatorAllowlist::default())
                .with_shared_tenant_gate(Arc::clone(&gate));
            let svc = SlowTenantSvc {
                entered: Arc::clone(&entered),
            };
            tokio::spawn(
                Server::builder()
                    .layer(layer)
                    .add_service(svc)
                    .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
            );
            addr
        };
        let expires = now_secs() + 60;
        let sources: Vec<std::net::IpAddr> = (2..=34u8)
            .map(|n| format!("127.0.0.{n}").parse().unwrap())
            .collect();
        for ip in &sources {
            gate.limiter.record_success(&source_key(*ip), now);
        }
        let mut calls = Vec::new();
        for (n, ip) in sources[..32].iter().enumerate() {
            let channel = connect_from(addr, *ip).await;
            let nonce = [0x80 + n as u8; 16];
            let signature = sign(&EMPTY_FRAME, nonce, expires);
            let account = caller().verifying_key().to_bytes();
            calls.push(tokio::spawn(async move {
                call_on(channel, account, nonce, expires, &signature).await
            }));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while entered.load(std::sync::atomic::Ordering::SeqCst) < 32 {
            assert!(
                std::time::Instant::now() < deadline,
                "the admitted calls did not reach the handler"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            gate.pre_auth.available_permits(),
            PRE_AUTH_READS,
            "no read slot is held by a call that is in the handler"
        );
        let other = connect_from(addr, sources[32]).await;
        let nonce = [0xc0u8; 16];
        let signature = sign(&EMPTY_FRAME, nonce, expires);
        call_on(
            other,
            caller().verifying_key().to_bytes(),
            nonce,
            expires,
            &signature,
        )
        .await
        .expect("another source is served while 32 calls run in the handler");
        for call in calls {
            call.await.unwrap().expect("each admitted call is served");
        }
    }

    #[tokio::test]
    async fn a_stalled_source_does_not_block_a_legitimate_tenant_over_tcp() {
        let gate = Arc::new(serving_gate());
        let addr = serve_gate(Arc::clone(&gate)).await;
        let expires = now_secs() + 60;

        let stalled_from = connect_from(addr, "127.0.0.1".parse().unwrap()).await;
        let mut stalls = Vec::new();
        for n in 0..32u8 {
            stalls.push(tokio::spawn(stalled_call(
                stalled_from.clone(),
                [0x60 + n; 16],
                expires,
            )));
        }
        // Let the stalled requests reach the gate before the legitimate one.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let legit_from = connect_from(addr, "127.0.0.2".parse().unwrap()).await;
        let account = caller().verifying_key().to_bytes();
        let nonce = [0x70u8; 16];
        let signature = sign(&EMPTY_FRAME, nonce, expires);
        let started = std::time::Instant::now();
        call_on(legit_from, account, nonce, expires, &signature)
            .await
            .expect("a legitimate tenant is served while another source stalls");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "served at once, not after the stalls end"
        );

        for stall in stalls {
            assert_eq!(
                stall.await.unwrap().unwrap_err().code(),
                tonic::Code::PermissionDenied,
                "a stalled body is refused at its deadline"
            );
        }
        assert_eq!(
            gate.pre_auth.available_permits(),
            PRE_AUTH_READS,
            "every read slot is free again"
        );
    }
}
