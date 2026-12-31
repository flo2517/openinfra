//! Caller-to-Agent request verification (ADR-067), the Agent side.
//!
//! The signed message and the wire shape are defined once, in the Go package
//! `control-plane/internal/callerauth`, and checked here against the shared
//! vectors in `control-plane/internal/callerauth/testdata/`. A caller signs
//!
//! ```text
//! digest = sha256("openinfra-caller-request-v1\0" || genesis_hash || provider || method_len || method || lease_id || nonce || expires_at || sha256(body))
//! ```
//!
//! with the key of its chain account: Ed25519 (tag 0) or Sr25519 (tag 1,
//! verified under Substrate's `substrate` signing context). The account's 32
//! bytes are the public key, so the lease's recorded `consumer` verifies the
//! signature directly (ADR-045 §1).
//!
//! Scope: this authenticates tenant callers only. Control Plane authentication
//! is unchanged.
//!
//! The verifier is OFF by default (`CallerAuthConfig::enabled = false`). It
//! reads finalized lease state only through the [`FinalizedLeases`] trait. The
//! production implementation is the adapter in `agent-chain`
//! (`callerauth_leases`).

use std::collections::HashMap;
use std::sync::Mutex;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest as _, Sha256};

/// NUL-terminated domain prefix of the caller-request digest.
/// Largest request body the gate reads before it can refuse a request
/// (ADR-067 Amendment 2, L1). A larger body is refused unread past this point.
pub const TENANT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// The tenant account and lease the tenant gate verified for a request. The
/// gate inserts it into the request's extensions before the handler runs, so a
/// handler never trusts an account or lease the caller states in the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedTenant {
    /// The lease's consumer, for whom the verified signing key acts. Not the signing key: a rotation changes it.
    pub account: [u8; 32],
    /// The lease the signed header named and the consumer holds.
    pub lease_id: u64,
}

pub const DOMAIN_PREFIX: &[u8] = b"openinfra-caller-request-v1\0";
/// Length of a request nonce.
pub const NONCE_LEN: usize = 16;
/// Longest method name a request may carry.
pub const MAX_METHOD_LEN: usize = 64;
/// Scheme tag for Ed25519.
pub const SCHEME_ED25519: u8 = 0;
/// Scheme tag for Sr25519.
pub const SCHEME_SR25519: u8 = 1;
/// Substrate's signing context, which wallets and Polkadot.js sign with.
pub const SR25519_CONTEXT: &[u8] = b"substrate";
/// Hard ceiling on the request TTL. The restart fence uses this constant, not
/// the configured TTL, so lowering the configuration cannot widen the fence.
pub const MAX_TTL_CEILING_SECS: u64 = 300;
/// Wire length of the signature: one scheme tag byte and 64 signature bytes.
pub const SIGNATURE_WIRE_LEN: usize = 65;

/// The signed fields of one request, as the Agent receives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerRequest {
    /// The caller's chain account (its public key).
    pub account: [u8; 32],
    /// The receiving Agent's provider account (the audience).
    pub provider: [u8; 32],
    /// The RPC or method the request is for.
    pub method: String,
    pub lease_id: u64,
    pub nonce: [u8; NONCE_LEN],
    /// Unix seconds after which the request is refused.
    pub expires_at: u64,
    /// Scheme tag byte followed by the signature.
    pub signature: Vec<u8>,
}

/// The digest a caller signs for these fields and this body.
pub fn digest(
    genesis_hash: &[u8; 32],
    provider: &[u8; 32],
    method: &str,
    lease_id: u64,
    nonce: &[u8; NONCE_LEN],
    expires_at: u64,
    body: &[u8],
) -> [u8; 32] {
    let body_hash = Sha256::digest(body);
    let mut h = Sha256::new();
    h.update(DOMAIN_PREFIX);
    h.update(genesis_hash);
    h.update(provider);
    h.update([method.len() as u8]);
    h.update(method.as_bytes());
    h.update(lease_id.to_le_bytes());
    h.update(nonce);
    h.update(expires_at.to_le_bytes());
    h.update(body_hash);
    h.finalize().into()
}

/// The lifecycle state of a finalized lease, as the Agent reads it. `Ended` covers every
/// state after Active (completed, expired, disputed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseViewState {
    Created,
    Active,
    Ended,
}

/// The finalized state the verifier needs for one lease. `active` is derived from `state`
/// (true only for Active), so caller authorization answers exactly as it did before `state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseView {
    pub provider: [u8; 32],
    pub consumer: [u8; 32],
    pub state: LeaseViewState,
    pub active: bool,
}

impl LeaseView {
    /// Builds the view from its state, deriving `active` from it.
    pub fn new(provider: [u8; 32], consumer: [u8; 32], state: LeaseViewState) -> Self {
        Self {
            provider,
            consumer,
            state,
            active: state == LeaseViewState::Active,
        }
    }
}

/// What the caller check reads at one finalized head (ADR-044 Amendment 9): the lease, and the key
/// in force for its consumer (the consumer's own account when it never rotated). `None` is a key that was not
/// read, because the lease is not active or names another provider: no caller matches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authority {
    pub lease: LeaseView,
    pub key_in_force: Option<[u8; 32]>,
}

/// Read access to finalized lease state. The Agent's implementation is the
/// adapter in `agent-chain` (`callerauth_leases`), which reads
/// `pallet-lease::Leases` at the verified finalized head (ADR-044 §2).
#[async_trait::async_trait]
pub trait FinalizedLeases: Send + Sync {
    /// The lease and the consumer's key in force, read at one finalized head.
    /// `Ok(None)` when no lease with this id is finalized.
    async fn authority(&self, lease_id: u64) -> Result<Option<Authority>, CallerAuthError>;
}

/// Runtime settings for the verifier. Off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerAuthConfig {
    pub enabled: bool,
    /// Largest allowed `expires_at - now`, which bounds nonce retention. Capped
    /// at [`MAX_TTL_CEILING_SECS`].
    pub max_ttl_secs: u64,
    /// Upper bound on remembered nonces, across all callers.
    pub max_nonces: usize,
    /// Upper bound on remembered nonces for one caller account, so one caller
    /// cannot fill the cache and refuse the others.
    pub max_nonces_per_account: usize,
}

impl Default for CallerAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_ttl_secs: MAX_TTL_CEILING_SECS,
            max_nonces: 100_000,
            max_nonces_per_account: 1_000,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CallerAuthError {
    #[error("caller authentication is disabled")]
    Disabled,
    #[error("signature has the wrong length")]
    MalformedSignature,
    #[error("method name is empty or longer than {MAX_METHOD_LEN} bytes")]
    MalformedMethod,
    #[error("scheme tag {0} is not accepted")]
    UnsupportedScheme(u8),
    #[error("signature does not verify")]
    BadSignature,
    #[error("request is for another method")]
    WrongMethod,
    #[error("request is for another provider")]
    WrongProvider,
    #[error("request has expired")]
    Expired,
    #[error("request expires too far in the future")]
    TtlTooLong,
    #[error("request may have been issued before this Agent started")]
    PredatesStart,
    #[error("lease is not in finalized state")]
    UnknownLease,
    #[error("lease is not active")]
    LeaseNotActive,
    #[error("caller is not the lease's consumer")]
    NotConsumer,
    #[error("request nonce was already used")]
    Replay,
    #[error("nonce cache is full")]
    NonceCacheFull,
    #[error("this caller has too many outstanding requests")]
    AccountNonceLimit,
    #[error("finalized lease read failed: {0}")]
    ChainRead(String),
    #[error("too many refused requests from this caller; try again later")]
    RateLimited,
}

/// Checks only the signature over the signed fields and the body, with no
/// audience, lease, expiry or nonce logic. Shared with the cross-language
/// vectors.
pub fn verify_signature(
    req: &CallerRequest,
    body: &[u8],
    genesis_hash: &[u8; 32],
) -> Result<(), CallerAuthError> {
    if req.method.is_empty() || req.method.len() > MAX_METHOD_LEN {
        return Err(CallerAuthError::MalformedMethod);
    }
    if req.signature.len() != SIGNATURE_WIRE_LEN {
        return Err(CallerAuthError::MalformedSignature);
    }
    let d = digest(
        genesis_hash,
        &req.provider,
        &req.method,
        req.lease_id,
        &req.nonce,
        req.expires_at,
        body,
    );
    match req.signature[0] {
        SCHEME_ED25519 => {
            let key = VerifyingKey::from_bytes(&req.account)
                .map_err(|_| CallerAuthError::BadSignature)?;
            let sig = Signature::from_slice(&req.signature[1..])
                .map_err(|_| CallerAuthError::BadSignature)?;
            key.verify(&d, &sig)
                .map_err(|_| CallerAuthError::BadSignature)
        }
        SCHEME_SR25519 => {
            let key = schnorrkel::PublicKey::from_bytes(&req.account)
                .map_err(|_| CallerAuthError::BadSignature)?;
            let sig = schnorrkel::Signature::from_bytes(&req.signature[1..])
                .map_err(|_| CallerAuthError::BadSignature)?;
            key.verify_simple(SR25519_CONTEXT, &d, &sig)
                .map_err(|_| CallerAuthError::BadSignature)
        }
        tag => Err(CallerAuthError::UnsupportedScheme(tag)),
    }
}

/// A remembered request: (account, provider, method, lease, nonce).
type NonceKey = ([u8; 32], [u8; 32], String, u64, [u8; NONCE_LEN]);

/// Remembered nonces: key -> expiry, plus a count per caller account.
#[derive(Default)]
struct NonceCache {
    seen: HashMap<NonceKey, u64>,
    per_account: HashMap<[u8; 32], usize>,
}

/// The Agent-side verifier. Holds the Agent's provider account, the time it
/// started, and the nonce cache.
///
/// Restart safety: a request whose latest possible issue time (its expiry
/// minus `max_ttl_secs`) is before `started_at` is refused. The nonce cache is
/// in memory, so after a restart it no longer remembers earlier nonces; this
/// fence refuses every request that could have been issued before the restart.
/// The cost is that requests issued in the `max_ttl_secs` window just before a
/// restart are refused too, and the caller retries.
///
/// Clock: the verifier keeps the highest `now` it has seen, so a clock that
/// steps back cannot revive an expired request. The Agent's clock must be
/// synced (NTP or equivalent); a clock that starts behind the real time widens
/// the window that the fence covers.
pub struct CallerVerifier {
    config: CallerAuthConfig,
    agent_account: [u8; 32],
    started_at: u64,
    high_water: std::sync::atomic::AtomicU64,
    nonces: Mutex<NonceCache>,
}

impl CallerVerifier {
    pub fn new(mut config: CallerAuthConfig, agent_account: [u8; 32], started_at: u64) -> Self {
        config.max_ttl_secs = config.max_ttl_secs.min(MAX_TTL_CEILING_SECS);
        Self {
            config,
            agent_account,
            started_at,
            high_water: std::sync::atomic::AtomicU64::new(started_at),
            nonces: Mutex::new(NonceCache::default()),
        }
    }

    pub fn config(&self) -> CallerAuthConfig {
        self.config
    }

    /// Verifies one request for the method this endpoint serves. Checks run in
    /// this order and stop at the first failure: enabled, method, audience,
    /// signature shape, expiry and TTL, restart fence, signature, lease
    /// finalized, active and owned by this Agent, caller is the consumer,
    /// nonce not replayed.
    ///
    /// A nonce is recorded only when every check passes, so a refused request
    /// cannot use up a nonce that a valid request still needs.
    pub async fn verify(
        &self,
        req: &CallerRequest,
        body: &[u8],
        genesis_hash: &[u8; 32],
        expected_method: &str,
        now: u64,
        leases: &dyn FinalizedLeases,
    ) -> Result<[u8; 32], CallerAuthError> {
        if !self.config.enabled {
            return Err(CallerAuthError::Disabled);
        }
        if req.method != expected_method {
            return Err(CallerAuthError::WrongMethod);
        }
        if req.provider != self.agent_account {
            return Err(CallerAuthError::WrongProvider);
        }
        let prev = self
            .high_water
            .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
        let now = prev.max(now);
        if now >= req.expires_at {
            return Err(CallerAuthError::Expired);
        }
        if req.expires_at - now > self.config.max_ttl_secs {
            return Err(CallerAuthError::TtlTooLong);
        }
        // Latest possible issue time is expires_at - ceiling. At or before the
        // start, the request may predate it, so it is refused.
        if req.expires_at.saturating_sub(MAX_TTL_CEILING_SECS) <= self.started_at {
            return Err(CallerAuthError::PredatesStart);
        }
        verify_signature(req, body, genesis_hash)?;

        let authority = leases
            .authority(req.lease_id)
            .await?
            .ok_or(CallerAuthError::UnknownLease)?;
        let lease = authority.lease;
        if !lease.active {
            return Err(CallerAuthError::LeaseNotActive);
        }
        if lease.provider != self.agent_account {
            return Err(CallerAuthError::WrongProvider);
        }
        // The signing key must be the key in force for the lease's consumer, so a
        // rotated customer signs with the new key and the replaced one is refused.
        if authority.key_in_force != Some(req.account) {
            return Err(CallerAuthError::NotConsumer);
        }

        let mut guard = self.nonces.lock().unwrap_or_else(|p| p.into_inner());
        let NonceCache { seen, per_account } = &mut *guard;
        seen.retain(|key, expires_at| {
            let keep = *expires_at > now;
            if !keep {
                release(per_account, &key.0);
            }
            keep
        });
        let key = (
            req.account,
            req.provider,
            req.method.clone(),
            req.lease_id,
            req.nonce,
        );
        if seen.contains_key(&key) {
            return Err(CallerAuthError::Replay);
        }
        if seen.len() >= self.config.max_nonces {
            return Err(CallerAuthError::NonceCacheFull);
        }
        let count = per_account.get(&req.account).copied().unwrap_or(0);
        if count >= self.config.max_nonces_per_account {
            return Err(CallerAuthError::AccountNonceLimit);
        }
        seen.insert(key, req.expires_at);
        *per_account.entry(req.account).or_insert(0) += 1;
        Ok(lease.consumer)
    }
}

/// Decrements an account's remembered-nonce count, dropping the entry at zero.
fn release(per_account: &mut HashMap<[u8; 32], usize>, account: &[u8; 32]) {
    if let Some(count) = per_account.get_mut(account) {
        *count -= 1;
        if *count == 0 {
            per_account.remove(account);
        }
    }
}

/// How one RPC is authorized (ADR-027 Amendment 1, ADR-067). Anything not in
/// the table is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorizer {
    /// A pinned Portal key on the connection (the gRPC layer's check).
    Portal,
    /// An active Network Validator key on the connection, for challenge RPCs.
    Validator,
    /// A tenant caller's signed request (this module's verifier).
    TenantSignedRequest,
}

/// A table entry is invalid: its path is malformed or listed twice.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("rpc path {0:?} must be /<service>/<method>")]
    BadPath(String),
    #[error("rpc path {0:?} is listed more than once")]
    Duplicate(String),
}

/// Checks an RPC policy table once at start-up, failing closed. Paths are full
/// gRPC paths (`/package.Service/Method`), so they are unique across services
/// (ADR-067 condition C5).
pub fn validate_rpc_policy(entries: &[(&str, Authorizer)]) -> Result<(), PolicyError> {
    let mut seen = std::collections::HashSet::new();
    for (path, _) in entries {
        let well_formed = path
            .strip_prefix('/')
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(service, method)| {
                !service.is_empty() && !method.is_empty() && !method.contains('/')
            });
        if !well_formed {
            return Err(PolicyError::BadPath((*path).to_string()));
        }
        if !seen.insert(*path) {
            return Err(PolicyError::Duplicate((*path).to_string()));
        }
    }
    Ok(())
}

/// The authorizer for a path, or `None` (deny) when the path is not listed.
pub fn authorizer_for(entries: &[(&str, Authorizer)], path: &str) -> Option<Authorizer> {
    entries
        .iter()
        .find(|(listed, _)| *listed == path)
        .map(|(_, auth)| *auth)
}

/// A rate-limit key for the source of a request: the IPv6 /64 prefix, or the
/// IPv4 address mapped into 16 bytes. The storage listener uses the same
/// granularity, so one host cannot escape by changing its interface suffix.
pub type SourceKey = [u8; 16];

/// The limiter key for a peer address (IPv6 truncated to its /64).
pub fn source_key(ip: std::net::IpAddr) -> SourceKey {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v6) => {
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&v6.octets()[..8]);
            out
        }
    }
}

/// Failed checks one prefix may hold a record for before its further sources
/// share one record (the prefix is then limited as a whole).
pub const PER_PREFIX_RECORDS: usize = 4;

/// Failed checks per second the whole listener may count while the table is
/// full or a source is unknown. Past it, unknown sources are refused unread.
pub const GLOBAL_FAILURES_PER_SECOND: u32 = 200;

/// How long a source that passed a full check stays known (N6). A known source
/// reads while the global budget is spent and is not held by its prefix record (N5).
pub const KNOWN_SOURCE_SECS: u64 = 4 * 60 * 60;

/// The /24 (IPv4) or /48 (IPv6) bucket of a source, so one prefix cannot fill
/// the table with its own records.
type Bucket = (bool, [u8; 6]);

fn bucket_of(source: &SourceKey) -> Bucket {
    if source[10..12] == [0xff, 0xff] {
        // IPv4 mapped: the /24 is the first three octets.
        (true, [source[12], source[13], source[14], 0, 0, 0])
    } else {
        // IPv6 (already /64-truncated): the /48 is the first six bytes.
        (
            false,
            [
                source[0], source[1], source[2], source[3], source[4], source[5],
            ],
        )
    }
}

#[derive(Clone, Copy)]
struct Window {
    start: u64,
    count: u32,
}

#[derive(Default)]
struct LimiterState {
    records: HashMap<SourceKey, Window>,
    per_bucket: HashMap<Bucket, usize>,
    bucket_windows: HashMap<Bucket, Window>,
    known: HashMap<SourceKey, u64>,
    budget_second: u64,
    budget_used: u32,
    /// The second of the last prune, so a prune runs at most once a second (N5, N7).
    pruned_at: u64,
}

/// Drops one source's record and its share of the prefix count.
fn forget(state: &mut LimiterState, key: &SourceKey) {
    if state.records.remove(key).is_some() {
        let b = bucket_of(key);
        if let Some(n) = state.per_bucket.get_mut(&b) {
            *n -= 1;
            if *n == 0 {
                state.per_bucket.remove(&b);
            }
        }
    }
}

fn known_at(state: &LimiterState, source: &SourceKey, now: u64) -> bool {
    state
        .known
        .get(source)
        .is_some_and(|at| now.saturating_sub(*at) < KNOWN_SOURCE_SECS)
}

/// Fixed-window limit on refused requests, keyed by source address. Only a
/// refused request counts, so a forged request cannot lock out the account it
/// names: a per-account count is kept only after a signature verifies (see the
/// per-account nonce limit in [`CallerVerifier`]).
///
/// The table decides only about a source it holds a record for. A source with
/// no record is never refused by the table itself (rule 1). Unauthenticated
/// cost is bounded elsewhere: a global budget of failed checks per second, and
/// the read slots in the gate. A source that passed a full check is recorded as
/// known and keeps going while the budget is spent. One prefix holds at most
/// [`PER_PREFIX_RECORDS`] records, then shares one prefix-wide record. When the
/// table is full, the oldest record outside lockout is evicted; when none can
/// be, a new failure counts only against the global budget.
pub struct FailureLimiter {
    max_failures: u32,
    window_secs: u64,
    max_keys: usize,
    state: Mutex<LimiterState>,
}

impl FailureLimiter {
    pub fn new(max_failures: u32, window_secs: u64, max_keys: usize) -> Self {
        Self {
            max_failures,
            window_secs,
            max_keys,
            state: Mutex::new(LimiterState::default()),
        }
    }

    fn in_lockout(&self, window: &Window, now: u64) -> bool {
        now.saturating_sub(window.start) < self.window_secs && window.count >= self.max_failures
    }

    /// Whether `source` may make another attempt at `now`: not in lockout,
    /// itself or, for an unknown source, through its prefix. A known source is
    /// held only by its own record (N5).
    pub fn allows(&self, source: &SourceKey, now: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .records
            .get(source)
            .is_some_and(|w| self.in_lockout(w, now))
        {
            return false;
        }
        if known_at(&state, source, now) {
            return true;
        }
        !state
            .bucket_windows
            .get(&bucket_of(source))
            .is_some_and(|w| self.in_lockout(w, now))
    }

    /// Whether `source` passed a full check within the last [`KNOWN_SOURCE_SECS`].
    pub fn is_known(&self, source: &SourceKey, now: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        known_at(&state, source, now)
    }

    /// Whether the gate may read the body of a request from `source` before
    /// checking it: a known source always may; any other source only while the
    /// global budget of failed checks has room this second.
    pub fn may_read(&self, source: &SourceKey, now: u64) -> bool {
        if !self.allows(source, now) {
            return false;
        }
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if known_at(&state, source, now) {
            return true;
        }
        let used = if state.budget_second == now {
            state.budget_used
        } else {
            0
        };
        used < GLOBAL_FAILURES_PER_SECOND
    }

    /// Records a source that passed a full check (signature and live lease).
    /// Only a real tenant can create this record.
    pub fn record_success(&self, source: &SourceKey, now: u64) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.known.contains_key(source) && state.known.len() >= self.max_keys {
            state
                .known
                .retain(|_, at| now.saturating_sub(*at) < KNOWN_SOURCE_SECS);
        }
        if !state.known.contains_key(source) && state.known.len() >= self.max_keys {
            if let Some(oldest) = state
                .known
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| *k)
            {
                state.known.remove(&oldest);
            }
        }
        state.known.insert(*source, now);
    }

    /// Drops what no longer counts: records and shared windows whose window has
    /// closed, and known sources past their lifetime (N5, N6, N7). Runs at most
    /// once a second, so a record never counts toward a prefix after its window.
    fn prune(&self, state: &mut LimiterState, now: u64) {
        if state.pruned_at == now {
            return;
        }
        state.pruned_at = now;
        let window_secs = self.window_secs;
        let closed: Vec<SourceKey> = state
            .records
            .iter()
            .filter(|(_, w)| now.saturating_sub(w.start) >= window_secs)
            .map(|(k, _)| *k)
            .collect();
        for key in &closed {
            forget(state, key);
        }
        state
            .bucket_windows
            .retain(|_, w| now.saturating_sub(w.start) < window_secs);
        state
            .known
            .retain(|_, at| now.saturating_sub(*at) < KNOWN_SOURCE_SECS);
    }

    /// Records one refused attempt from `source` at `now`.
    pub fn record_failure(&self, source: &SourceKey, now: u64) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        // A known source is limited by its own record only (N9): it never shares a
        // prefix record, and its failures do not spend the budget that protects
        // unknown sources, since its own record bounds them.
        let known = known_at(&state, source, now);
        if !known {
            if state.budget_second != now {
                state.budget_second = now;
                state.budget_used = 0;
            }
            state.budget_used = state.budget_used.saturating_add(1);
        }
        self.prune(&mut state, now);
        let window_secs = self.window_secs;
        let fresh = |w: &Window| now.saturating_sub(w.start) < window_secs;

        if let Some(w) = state.records.get_mut(source) {
            if !fresh(w) {
                *w = Window {
                    start: now,
                    count: 0,
                };
            }
            w.count = w.count.saturating_add(1);
            return;
        }

        let bucket = bucket_of(source);
        if !known && state.per_bucket.get(&bucket).copied().unwrap_or(0) >= PER_PREFIX_RECORDS {
            // The prefix is limited as a whole, through one shared record. The
            // shared records are bounded by the table too (N7): past the bound a
            // failure counts only against the global budget.
            if !state.bucket_windows.contains_key(&bucket)
                && state.bucket_windows.len() >= self.max_keys
            {
                return;
            }
            let w = state.bucket_windows.entry(bucket).or_insert(Window {
                start: now,
                count: 0,
            });
            if !fresh(w) {
                *w = Window {
                    start: now,
                    count: 0,
                };
            }
            w.count = w.count.saturating_add(1);
            return;
        }

        if state.records.len() >= self.max_keys {
            // Evict the oldest record that is not in lockout.
            let victim = state
                .records
                .iter()
                .filter(|(_, w)| !self.in_lockout(w, now))
                .min_by_key(|(_, w)| w.start)
                .map(|(k, _)| *k);
            match victim {
                Some(key) => forget(&mut state, &key),
                // Everything is in lockout: the failure counts only against the budget.
                None => return,
            }
        }
        state.records.insert(
            *source,
            Window {
                start: now,
                count: 1,
            },
        );
        *state.per_bucket.entry(bucket).or_insert(0) += 1;
    }
}

/// Authorizes one tenant-signed request for `expected_method`. The source
/// limit is checked first; a refused request counts against its source only.
/// The claimed account is never counted here, so a forged request naming a
/// victim cannot block the victim.
#[allow(clippy::too_many_arguments)]
pub async fn authorize_tenant(
    verifier: &CallerVerifier,
    limiter: &FailureLimiter,
    source: &SourceKey,
    req: &CallerRequest,
    body: &[u8],
    genesis_hash: &[u8; 32],
    expected_method: &str,
    now: u64,
    leases: &dyn FinalizedLeases,
) -> Result<[u8; 32], CallerAuthError> {
    if !limiter.allows(source, now) {
        return Err(CallerAuthError::RateLimited);
    }
    let outcome = verifier
        .verify(req, body, genesis_hash, expected_method, now, leases)
        .await;
    match &outcome {
        // The chain view is at fault, not the caller: an honest source must not be locked out when it returns.
        // A full nonce cache is the Agent's own state, so it is not the caller's fault either.
        Err(CallerAuthError::ChainRead(_)) | Err(CallerAuthError::NonceCacheFull) => {}
        Err(_) => limiter.record_failure(source, now),
        Ok(_) => limiter.record_success(source, now),
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Vectors written by the Go side (`callerauth.TestVectorsMatchCheckedInFile`).
    const VECTORS: &str =
        include_str!("../../../../control-plane/internal/callerauth/testdata/vectors.json");
    /// Written by the Go side (`callerauth.TestSr25519VectorsVerifyInGo`).
    const SR25519_VECTORS: &str =
        include_str!("../../../../control-plane/internal/callerauth/testdata/vectors-sr25519.json");

    const AGENT: [u8; 32] = [0x55; 32];
    const METHOD: &str = "invoke";

    struct Table(HashMap<u64, LeaseView>);
    #[async_trait::async_trait]
    impl FinalizedLeases for Table {
        async fn authority(&self, lease_id: u64) -> Result<Option<Authority>, CallerAuthError> {
            Ok(self.0.get(&lease_id).map(|lease| Authority {
                lease: *lease,
                key_in_force: Some(lease.consumer),
            }))
        }
    }

    /// Runs the async verifier to completion on a small runtime.
    fn check(
        v: &CallerVerifier,
        req: &CallerRequest,
        body: &[u8],
        genesis: &[u8; 32],
        now: u64,
        leases: &dyn FinalizedLeases,
    ) -> Result<(), CallerAuthError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
            .block_on(v.verify(req, body, genesis, METHOD, now, leases))
            .map(|_| ())
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[1u8; 32])
    }

    fn genesis() -> [u8; 32] {
        [0x11; 32]
    }

    /// Signs a request to this Agent for `METHOD`, the way the Go `Sign` does.
    fn signed(
        lease_id: u64,
        nonce: [u8; NONCE_LEN],
        expires_at: u64,
        body: &[u8],
    ) -> CallerRequest {
        let account = key().verifying_key().to_bytes();
        let d = digest(
            &genesis(),
            &AGENT,
            METHOD,
            lease_id,
            &nonce,
            expires_at,
            body,
        );
        let mut sig = vec![SCHEME_ED25519];
        sig.extend_from_slice(&key().sign(&d).to_bytes());
        CallerRequest {
            account,
            provider: AGENT,
            method: METHOD.to_string(),
            lease_id,
            nonce,
            expires_at,
            signature: sig,
        }
    }

    fn table(consumer: [u8; 32], active: bool) -> Table {
        table_with_provider(consumer, active, AGENT)
    }

    fn table_with_provider(consumer: [u8; 32], active: bool, provider: [u8; 32]) -> Table {
        let mut m = HashMap::new();
        m.insert(
            7,
            LeaseView::new(
                provider,
                consumer,
                if active {
                    LeaseViewState::Active
                } else {
                    LeaseViewState::Ended
                },
            ),
        );
        Table(m)
    }

    fn enabled() -> CallerVerifier {
        CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                ..CallerAuthConfig::default()
            },
            AGENT,
            0,
        )
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex in vectors")
    }

    fn account_of(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&unhex(s));
        out
    }

    /// Reads one shared vector into a request, the digest inputs, and the body.
    fn parse_case(c: &serde_json::Value) -> (CallerRequest, [u8; 32], Vec<u8>) {
        let g: [u8; 32] = unhex(c["genesis_hash"].as_str().unwrap())
            .try_into()
            .unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&unhex(c["nonce"].as_str().unwrap()));
        let req = CallerRequest {
            account: account_of(c["account"].as_str().unwrap()),
            provider: account_of(c["provider"].as_str().unwrap()),
            method: c["method"].as_str().unwrap().to_string(),
            lease_id: c["lease_id"].as_u64().unwrap(),
            nonce,
            expires_at: c["expires_at"].as_u64().unwrap(),
            signature: unhex(c["signature"].as_str().unwrap()),
        };
        (req, g, unhex(c["body"].as_str().unwrap()))
    }

    #[test]
    fn shared_ed25519_vectors_match_the_digest_and_the_verdict() {
        let doc: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors parse");
        let cases = doc["cases"].as_array().expect("cases array");
        assert_eq!(cases.len(), 9);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let (req, g, body) = parse_case(c);
            let d = digest(
                &g,
                &req.provider,
                &req.method,
                req.lease_id,
                &req.nonce,
                req.expires_at,
                &body,
            );
            assert_eq!(
                hex::encode(d),
                c["digest"].as_str().unwrap(),
                "digest for {name}"
            );
            let valid = c["valid"].as_bool().unwrap();
            assert_eq!(
                verify_signature(&req, &body, &g).is_ok(),
                valid,
                "verdict for {name}"
            );
        }
    }

    #[test]
    fn shared_sr25519_vectors_match_the_go_signer() {
        let doc: serde_json::Value = serde_json::from_str(SR25519_VECTORS).expect("vectors parse");
        let cases = doc["cases"].as_array().expect("cases array");
        assert_eq!(cases.len(), 5);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let (req, g, body) = parse_case(c);
            let d = digest(
                &g,
                &req.provider,
                &req.method,
                req.lease_id,
                &req.nonce,
                req.expires_at,
                &body,
            );
            assert_eq!(
                hex::encode(d),
                c["digest"].as_str().unwrap(),
                "digest for {name}"
            );
            let valid = c["valid"].as_bool().unwrap();
            assert_eq!(
                verify_signature(&req, &body, &g).is_ok(),
                valid,
                "sr25519 verdict for {name}"
            );
        }
    }

    #[test]
    fn disabled_by_default_refuses_even_a_good_request() {
        let v = CallerVerifier::new(CallerAuthConfig::default(), AGENT, 0);
        let req = signed(7, [3; NONCE_LEN], 1_000, b"body");
        let leases = table(req.account, true);
        assert_eq!(
            check(&v, &req, b"body", &genesis(), 800, &leases),
            Err(CallerAuthError::Disabled)
        );
    }

    /// A lease whose consumer rotated: `key_in_force` is the key that now acts for the consumer (ADR-044 A9).
    struct Rotated {
        consumer: [u8; 32],
        key_in_force: [u8; 32],
    }
    #[async_trait::async_trait]
    impl FinalizedLeases for Rotated {
        async fn authority(&self, _lease_id: u64) -> Result<Option<Authority>, CallerAuthError> {
            Ok(Some(Authority {
                lease: LeaseView::new(AGENT, self.consumer, LeaseViewState::Active),
                key_in_force: Some(self.key_in_force),
            }))
        }
    }

    const OLD_CONSUMER_KEY: [u8; 32] = [0x77; 32];

    #[test]
    fn a_rotated_customer_signs_with_the_key_in_force_and_gets_the_consumer_back() {
        // The consumer's account is the old key's; the request is signed by the key in force.
        let v = enabled();
        let req = signed(7, [21; NONCE_LEN], 1_000, b"body");
        let leases = Rotated {
            consumer: OLD_CONSUMER_KEY,
            key_in_force: req.account,
        };
        let consumer = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
            .block_on(v.verify(&req, b"body", &genesis(), METHOD, 800, &leases));
        assert_eq!(consumer, Ok(OLD_CONSUMER_KEY));
    }

    #[test]
    fn the_replaced_key_is_refused_once_the_consumer_has_rotated() {
        let v = enabled();
        let req = signed(7, [22; NONCE_LEN], 1_000, b"body");
        let leases = Rotated {
            consumer: OLD_CONSUMER_KEY,
            key_in_force: [0x88; 32],
        };
        assert_eq!(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime")
                .block_on(v.verify(&req, b"body", &genesis(), METHOD, 800, &leases)),
            Err(CallerAuthError::NotConsumer)
        );
    }

    #[test]
    fn valid_request_from_the_consumer_is_accepted_once() {
        let v = enabled();
        let req = signed(7, [3; NONCE_LEN], 1_000, b"body");
        let leases = table(req.account, true);
        assert_eq!(check(&v, &req, b"body", &genesis(), 800, &leases), Ok(()));
        assert_eq!(
            check(&v, &req, b"body", &genesis(), 801, &leases),
            Err(CallerAuthError::Replay)
        );
    }

    #[test]
    fn a_request_for_another_method_is_refused() {
        let v = enabled();
        let mut req = signed(7, [12; NONCE_LEN], 1_000, b"body");
        req.method = "queue.send".to_string();
        let leases = table(req.account, true);
        assert_eq!(
            check(&v, &req, b"body", &genesis(), 800, &leases),
            Err(CallerAuthError::WrongMethod)
        );
    }

    #[test]
    fn a_request_for_another_provider_is_refused_before_any_read() {
        let v = enabled();
        let mut req = signed(7, [13; NONCE_LEN], 1_000, b"body");
        req.provider = [0x66; 32];
        let leases = table(req.account, true);
        assert_eq!(
            check(&v, &req, b"body", &genesis(), 800, &leases),
            Err(CallerAuthError::WrongProvider)
        );
    }

    #[test]
    fn a_lease_owned_by_another_provider_is_refused() {
        let v = enabled();
        let req = signed(7, [14; NONCE_LEN], 1_000, b"body");
        let leases = table_with_provider(req.account, true, [0x66; 32]);
        assert_eq!(
            check(&v, &req, b"body", &genesis(), 800, &leases),
            Err(CallerAuthError::WrongProvider)
        );
    }

    #[test]
    fn a_request_that_may_predate_this_agent_start_is_refused() {
        let v = CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                ..CallerAuthConfig::default()
            },
            AGENT,
            600,
        );
        // Expires at 800 with a 300 s TTL: it could have been issued at 500,
        // before the Agent started at 600.
        let old = signed(7, [15; NONCE_LEN], 800, b"body");
        let leases = table(old.account, true);
        assert_eq!(
            check(&v, &old, b"body", &genesis(), 700, &leases),
            Err(CallerAuthError::PredatesStart)
        );
        // Expires at 1000: it could only have been issued at 700 or later.
        let fresh = signed(7, [16; NONCE_LEN], 1_000, b"body");
        assert_eq!(check(&v, &fresh, b"body", &genesis(), 800, &leases), Ok(()));
    }

    #[test]
    fn expired_and_overlong_requests_are_refused() {
        let v = enabled();
        let leases = table(key().verifying_key().to_bytes(), true);
        let expired = signed(7, [1; NONCE_LEN], 1_000, b"b");
        assert_eq!(
            check(&v, &expired, b"b", &genesis(), 1_000, &leases),
            Err(CallerAuthError::Expired)
        );
        let long = signed(7, [2; NONCE_LEN], 10_000, b"b");
        assert_eq!(
            check(&v, &long, b"b", &genesis(), 800, &leases),
            Err(CallerAuthError::TtlTooLong)
        );
    }

    #[test]
    fn unknown_inactive_and_foreign_leases_are_refused() {
        let v = enabled();
        let req = signed(7, [4; NONCE_LEN], 1_000, b"b");

        let empty = Table(HashMap::new());
        assert_eq!(
            check(&v, &req, b"b", &genesis(), 800, &empty),
            Err(CallerAuthError::UnknownLease)
        );

        let inactive = table(req.account, false);
        assert_eq!(
            check(&v, &req, b"b", &genesis(), 800, &inactive),
            Err(CallerAuthError::LeaseNotActive)
        );

        let other = table([9u8; 32], true);
        assert_eq!(
            check(&v, &req, b"b", &genesis(), 800, &other),
            Err(CallerAuthError::NotConsumer)
        );
    }

    #[test]
    fn bad_signature_and_wrong_body_or_genesis_are_refused() {
        let v = enabled();
        let req = signed(7, [5; NONCE_LEN], 1_000, b"b");
        let leases = table(req.account, true);
        assert_eq!(
            check(&v, &req, b"other", &genesis(), 800, &leases),
            Err(CallerAuthError::BadSignature)
        );
        assert_eq!(
            check(&v, &req, b"b", &[0x22; 32], 800, &leases),
            Err(CallerAuthError::BadSignature)
        );
    }

    #[test]
    fn ed25519_signature_under_the_sr25519_tag_is_refused() {
        let mut req = signed(7, [6; NONCE_LEN], 1_000, b"b");
        req.signature[0] = SCHEME_SR25519;
        assert_eq!(
            verify_signature(&req, b"b", &genesis()),
            Err(CallerAuthError::BadSignature)
        );
    }

    #[test]
    fn unknown_scheme_tag_is_refused_explicitly() {
        let mut req = signed(7, [6; NONCE_LEN], 1_000, b"b");
        req.signature[0] = 9;
        assert_eq!(
            verify_signature(&req, b"b", &genesis()),
            Err(CallerAuthError::UnsupportedScheme(9))
        );
    }

    #[test]
    fn refused_request_does_not_consume_its_nonce() {
        let v = enabled();
        let good = signed(7, [7; NONCE_LEN], 1_000, b"b");
        let leases = table(good.account, true);
        assert_eq!(
            check(&v, &good, b"x", &genesis(), 800, &leases),
            Err(CallerAuthError::BadSignature)
        );
        assert_eq!(check(&v, &good, b"b", &genesis(), 800, &leases), Ok(()));
    }

    #[test]
    fn full_nonce_cache_refuses_instead_of_growing() {
        let v = CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                max_nonces: 1,
                ..CallerAuthConfig::default()
            },
            AGENT,
            0,
        );
        let first = signed(7, [8; NONCE_LEN], 1_000, b"b");
        let second = signed(7, [9; NONCE_LEN], 1_000, b"b");
        let leases = table(first.account, true);
        assert_eq!(check(&v, &first, b"b", &genesis(), 800, &leases), Ok(()));
        assert_eq!(
            check(&v, &second, b"b", &genesis(), 800, &leases),
            Err(CallerAuthError::NonceCacheFull)
        );
    }

    #[test]
    fn nonces_are_forgotten_after_their_expiry() {
        let v = CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                max_nonces: 1,
                ..CallerAuthConfig::default()
            },
            AGENT,
            0,
        );
        let first = signed(7, [10; NONCE_LEN], 600, b"b");
        let second = signed(7, [11; NONCE_LEN], 1_000, b"b");
        let leases = table(first.account, true);
        assert_eq!(check(&v, &first, b"b", &genesis(), 500, &leases), Ok(()));
        // After the first expires at 600, its slot is free again.
        assert_eq!(check(&v, &second, b"b", &genesis(), 700, &leases), Ok(()));
    }

    #[test]
    fn a_request_expiring_exactly_at_the_fence_is_refused() {
        let v = CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                ..CallerAuthConfig::default()
            },
            AGENT,
            600,
        );
        // Expires at 900: the latest issue time is 600, the start itself.
        let edge = signed(7, [17; NONCE_LEN], 900, b"body");
        let leases = table(edge.account, true);
        assert_eq!(
            check(&v, &edge, b"body", &genesis(), 700, &leases),
            Err(CallerAuthError::PredatesStart)
        );
    }

    #[test]
    fn lowering_the_configured_ttl_does_not_narrow_the_fence() {
        let v = CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                max_ttl_secs: 60,
                ..CallerAuthConfig::default()
            },
            AGENT,
            600,
        );
        // Could have been issued at 400 with the full ceiling TTL, before start.
        let old = signed(7, [18; NONCE_LEN], 700, b"body");
        let leases = table(old.account, true);
        assert_eq!(
            check(&v, &old, b"body", &genesis(), 650, &leases),
            Err(CallerAuthError::PredatesStart)
        );
    }

    #[test]
    fn a_clock_that_steps_back_cannot_revive_an_expired_request() {
        let v = enabled();
        let fresh = signed(7, [19; NONCE_LEN], 1_000, b"b");
        let leases = table(fresh.account, true);
        assert_eq!(check(&v, &fresh, b"b", &genesis(), 900, &leases), Ok(()));
        // The clock now reads 800, but the verifier has seen 900.
        let late = signed(7, [20; NONCE_LEN], 900, b"b");
        assert_eq!(
            check(&v, &late, b"b", &genesis(), 800, &leases),
            Err(CallerAuthError::Expired)
        );
    }

    #[test]
    fn one_caller_cannot_fill_the_cache_for_others() {
        let v = CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                max_nonces_per_account: 1,
                ..CallerAuthConfig::default()
            },
            AGENT,
            0,
        );
        let first = signed(7, [21; NONCE_LEN], 1_000, b"b");
        let second = signed(7, [22; NONCE_LEN], 1_000, b"b");
        let leases = table(first.account, true);
        assert_eq!(check(&v, &first, b"b", &genesis(), 800, &leases), Ok(()));
        assert_eq!(
            check(&v, &second, b"b", &genesis(), 800, &leases),
            Err(CallerAuthError::AccountNonceLimit)
        );
        // A different caller on another lease is not affected.
        let other_key = SigningKey::from_bytes(&[2u8; 32]);
        let other_account = other_key.verifying_key().to_bytes();
        let d = digest(&genesis(), &AGENT, METHOD, 8, &[23; NONCE_LEN], 1_000, b"b");
        let mut sig = vec![SCHEME_ED25519];
        sig.extend_from_slice(&other_key.sign(&d).to_bytes());
        let other = CallerRequest {
            account: other_account,
            provider: AGENT,
            method: METHOD.to_string(),
            lease_id: 8,
            nonce: [23; NONCE_LEN],
            expires_at: 1_000,
            signature: sig,
        };
        let mut m = HashMap::new();
        m.insert(
            8,
            LeaseView::new(AGENT, other_account, LeaseViewState::Active),
        );
        assert_eq!(check(&v, &other, b"b", &genesis(), 800, &Table(m)), Ok(()));
    }

    const POLICY: [(&str, Authorizer); 2] = [
        (
            "/openinfra.agent.v1.ProviderAgentService/Deploy",
            Authorizer::Portal,
        ),
        (
            "/openinfra.tenant.v1.Invoke/Call",
            Authorizer::TenantSignedRequest,
        ),
    ];

    #[test]
    fn a_well_formed_policy_validates() {
        assert_eq!(validate_rpc_policy(&POLICY), Ok(()));
    }

    #[test]
    fn a_duplicate_or_malformed_path_fails_closed() {
        let dup = [POLICY[0], POLICY[0]];
        assert!(matches!(
            validate_rpc_policy(&dup),
            Err(PolicyError::Duplicate(_))
        ));
        for bad in ["Deploy", "/only-service", "//Deploy", "/a/b/c", "/svc/"] {
            assert!(
                matches!(
                    validate_rpc_policy(&[(bad, Authorizer::Portal)]),
                    Err(PolicyError::BadPath(_))
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_unlisted_path_is_denied() {
        assert_eq!(
            authorizer_for(&POLICY, "/openinfra.agent.v1.ProviderAgentService/Deploy"),
            Some(Authorizer::Portal)
        );
        assert_eq!(
            authorizer_for(&POLICY, "/openinfra.agent.v1.ProviderAgentService/Stop"),
            None
        );
        assert_eq!(authorizer_for(&POLICY, "Deploy"), None);
    }

    #[test]
    fn repeated_failures_lock_a_claimed_key_for_the_window_only() {
        let limiter = FailureLimiter::new(2, 60, 16);
        let key: SourceKey = [4u8; 16];
        assert!(limiter.allows(&key, 100));
        limiter.record_failure(&key, 100);
        limiter.record_failure(&key, 101);
        assert!(!limiter.allows(&key, 102));
        assert!(limiter.allows(&key, 160));
    }

    #[test]
    fn a_full_table_never_refuses_a_source_without_a_record() {
        let limiter = FailureLimiter::new(1, 60, 1);
        limiter.record_failure(&[5u8; 16], 100);
        limiter.record_failure(&[6u8; 16], 100);
        // Rule 1: the table decides only about a source it holds a record for.
        assert!(limiter.allows(&[6u8; 16], 100));
        // The record in lockout is not evicted, so the table did not grow.
        assert!(!limiter.allows(&[5u8; 16], 100));
        assert_eq!(limiter.state.lock().unwrap().records.len(), 1);
    }

    #[test]
    fn one_prefix_holds_a_fixed_number_of_records_then_shares_one() {
        let limiter = FailureLimiter::new(2, 60, 1_000);
        for host in 1..=10u8 {
            limiter.record_failure(
                &source_key(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    192, 0, 2, host,
                ))),
                100,
            );
        }
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.records.len(), PER_PREFIX_RECORDS);
        assert_eq!(state.bucket_windows.len(), 1);
        drop(state);
        // Once the shared prefix record is in lockout, a new host of that prefix is refused.
        let fresh = source_key(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            192, 0, 2, 200,
        )));
        assert!(!limiter.allows(&fresh, 100));
        // A host of another prefix is not.
        let other = source_key(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            198, 51, 100, 1,
        )));
        assert!(limiter.allows(&other, 100));
    }

    #[test]
    fn an_unknown_source_is_read_only_while_the_global_budget_has_room() {
        let limiter = FailureLimiter::new(1_000, 60, 1_000);
        let unknown: SourceKey = [9; 16];
        assert!(limiter.may_read(&unknown, 100));
        for n in 0..GLOBAL_FAILURES_PER_SECOND {
            limiter.record_failure(&[(n % 250) as u8 + 1; 16], 100);
        }
        assert!(
            !limiter.may_read(&unknown, 100),
            "budget spent: unknown refused unread"
        );
        limiter.record_success(&[7; 16], 100);
        assert!(
            limiter.may_read(&[7; 16], 100),
            "a known source still goes on"
        );
        assert!(
            limiter.may_read(&unknown, 101),
            "the budget resets each second"
        );
    }

    #[tokio::test]
    async fn a_full_nonce_cache_does_not_lock_the_source_out() {
        let v = CallerVerifier::new(
            CallerAuthConfig {
                enabled: true,
                max_nonces: 1,
                ..CallerAuthConfig::default()
            },
            AGENT,
            0,
        );
        let limiter = FailureLimiter::new(1, 60, 16);
        let source: SourceKey = [41; 16];
        let filled = signed(7, [8; NONCE_LEN], 1_000, b"b");
        let refused = signed(7, [9; NONCE_LEN], 1_000, b"b");
        let leases = table(filled.account, true);
        let genesis_hash = genesis();
        let first = authorize_tenant(
            &v,
            &limiter,
            &source,
            &filled,
            b"b",
            &genesis_hash,
            METHOD,
            800,
            &leases,
        )
        .await;
        assert!(first.is_ok());
        // The cache is full: the call is refused, and so is every later call while it stays full.
        let second = authorize_tenant(
            &v,
            &limiter,
            &source,
            &refused,
            b"b",
            &genesis_hash,
            METHOD,
            801,
            &leases,
        )
        .await;
        assert_eq!(second, Err(CallerAuthError::NonceCacheFull));
        let third = authorize_tenant(
            &v,
            &limiter,
            &source,
            &refused,
            b"b",
            &genesis_hash,
            METHOD,
            802,
            &leases,
        )
        .await;
        assert_eq!(
            third,
            Err(CallerAuthError::NonceCacheFull),
            "a full cache is not the caller's failure: the source is not locked out"
        );
    }

    #[tokio::test]
    async fn authorize_tenant_limits_repeated_bad_signatures_from_one_source() {
        let v = enabled();
        let limiter = FailureLimiter::new(1, 60, 16);
        let source: SourceKey = [40; 16];
        let mut bad = signed(7, [30; NONCE_LEN], 1_000, b"b");
        bad.signature[1] ^= 1;
        let leases = table(bad.account, true);
        let first = authorize_tenant(
            &v,
            &limiter,
            &source,
            &bad,
            b"b",
            &genesis(),
            METHOD,
            800,
            &leases,
        )
        .await;
        assert_eq!(first, Err(CallerAuthError::BadSignature));
        let second = authorize_tenant(
            &v,
            &limiter,
            &source,
            &bad,
            b"b",
            &genesis(),
            METHOD,
            801,
            &leases,
        )
        .await;
        assert_eq!(second, Err(CallerAuthError::RateLimited));
    }

    #[tokio::test]
    async fn forged_requests_naming_a_victim_do_not_lock_the_victim_out() {
        let v = enabled();
        let limiter = FailureLimiter::new(2, 60, 16);
        let victim = signed(7, [50; NONCE_LEN], 1_000, b"b");
        let leases = table(victim.account, true);
        // An attacker, from one source, sends many forged requests naming the victim's account.
        let attacker: SourceKey = source_key("2001:db8:1::1".parse().unwrap());
        for n in 0..5u8 {
            let mut forged = signed(7, [60 + n; NONCE_LEN], 1_000, b"b");
            forged.signature[1] ^= 1;
            let _ = authorize_tenant(
                &v,
                &limiter,
                &attacker,
                &forged,
                b"b",
                &genesis(),
                METHOD,
                800,
                &leases,
            )
            .await;
        }
        // The attacker's source is now limited.
        let again = signed(7, [70; NONCE_LEN], 1_000, b"b");
        assert_eq!(
            authorize_tenant(
                &v,
                &limiter,
                &attacker,
                &again,
                b"b",
                &genesis(),
                METHOD,
                800,
                &leases
            )
            .await,
            Err(CallerAuthError::RateLimited)
        );
        // The victim, from its own source, is not affected and is accepted.
        let real_source: SourceKey = source_key("2001:db8:2::9".parse().unwrap());
        assert_eq!(
            authorize_tenant(
                &v,
                &limiter,
                &real_source,
                &victim,
                b"b",
                &genesis(),
                METHOD,
                800,
                &leases
            )
            .await
            .map(|_| ()),
            Ok(())
        );
    }

    #[test]
    fn ipv6_sources_share_a_slash_64() {
        let a = source_key("2001:db8:1:2::1".parse().unwrap());
        let b = source_key("2001:db8:1:2:ffff::7".parse().unwrap());
        let other = source_key("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, other);
    }

    #[tokio::test]
    async fn a_chain_view_that_cannot_be_read_never_locks_out_its_callers() {
        struct NoView;
        #[async_trait::async_trait]
        impl FinalizedLeases for NoView {
            async fn authority(&self, _: u64) -> Result<Option<Authority>, CallerAuthError> {
                Err(CallerAuthError::ChainRead("stalled".to_string()))
            }
        }
        let v = enabled();
        let limiter = FailureLimiter::new(1, 60, 16);
        let source: SourceKey = [42; 16];
        let req = signed(7, [32; NONCE_LEN], 1_000, b"b");
        for _ in 0..3 {
            let outcome = authorize_tenant(
                &v,
                &limiter,
                &source,
                &req,
                b"b",
                &genesis(),
                METHOD,
                800,
                &NoView,
            )
            .await;
            assert!(
                matches!(outcome, Err(CallerAuthError::ChainRead(_))),
                "{outcome:?}"
            );
        }
        // The view is back: the same signed request passes.
        let leases = table(req.account, true);
        let outcome = authorize_tenant(
            &v,
            &limiter,
            &source,
            &req,
            b"b",
            &genesis(),
            METHOD,
            800,
            &leases,
        )
        .await;
        assert_eq!(outcome, Ok(req.account));
    }

    #[tokio::test]
    async fn authorize_tenant_accepts_a_good_request_and_counts_nothing() {
        let v = enabled();
        let limiter = FailureLimiter::new(1, 60, 16);
        let source: SourceKey = [41; 16];
        let good = signed(7, [31; NONCE_LEN], 1_000, b"b");
        let leases = table(good.account, true);
        assert_eq!(
            authorize_tenant(
                &v,
                &limiter,
                &source,
                &good,
                b"b",
                &genesis(),
                METHOD,
                800,
                &leases
            )
            .await
            .map(|_| ()),
            Ok(())
        );
        assert!(limiter.allows(&source, 801));
    }

    #[test]
    fn a_full_table_admits_a_new_source_and_evicts_the_oldest_record_outside_lockout() {
        let limiter = FailureLimiter::new(3, 60, 2);
        limiter.record_failure(&[1; 16], 100);
        limiter.record_failure(&[2; 16], 101);
        // Rule 5: the table is full, so the oldest record outside lockout makes room.
        assert!(limiter.allows(&[3; 16], 102));
        limiter.record_failure(&[3; 16], 102);
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.records.len(), 2);
        assert!(!state.records.contains_key(&[1; 16]));
    }
}

#[cfg(test)]
mod prefix_and_lifetime_tests {
    use super::*;
    use std::net::IpAddr;

    fn v4(s: &str) -> SourceKey {
        source_key(s.parse::<IpAddr>().unwrap())
    }

    /// N5: a known source of a prefix is not refused by the prefix's shared record
    /// while the prefix is in lockout.
    #[test]
    fn a_prefix_record_does_not_refuse_a_known_source() {
        let l = FailureLimiter::new(20, 60, 64);
        for last in 1..=4u8 {
            l.record_failure(&v4(&format!("10.0.0.{last}")), 1000);
        }
        let known = v4("10.0.0.9");
        l.record_success(&known, 1000);
        for _ in 0..20 {
            l.record_failure(&v4("10.0.0.5"), 1000);
        }
        assert!(
            l.allows(&known, 1000),
            "a known source of the prefix is not refused by the prefix record"
        );
        assert!(
            !l.allows(&v4("10.0.0.7"), 1000),
            "an unknown source of the prefix is held by the prefix record"
        );
    }

    /// N5: records whose window has closed do not count toward their prefix, so
    /// an old failure does not keep a prefix shared for ever.
    #[test]
    fn closed_records_do_not_count_toward_a_prefix() {
        let l = FailureLimiter::new(20, 60, 64);
        for last in 1..=4u8 {
            l.record_failure(&v4(&format!("192.0.2.{last}")), 100);
        }
        l.record_failure(&v4("192.0.2.5"), 5000);
        let state = l.state.lock().unwrap();
        assert!(
            state
                .per_bucket
                .get(&bucket_of(&v4("192.0.2.5")))
                .copied()
                .unwrap_or(0)
                <= 1,
            "closed records do not count toward the prefix"
        );
        assert!(
            state.bucket_windows.is_empty(),
            "no shared window for a closed prefix"
        );
    }

    /// N6: a known source expires after its lifetime, so it is no longer read
    /// while the global budget is spent.
    #[test]
    fn a_known_source_expires_after_its_lifetime() {
        let l = FailureLimiter::new(1, 60, 64);
        let known = v4("192.0.2.1");
        l.record_success(&known, 0);
        assert!(l.is_known(&known, 1), "known within its lifetime");
        let other = v4("198.51.100.1");
        let now = 4 * 60 * 60 + 1;
        for _ in 0..GLOBAL_FAILURES_PER_SECOND {
            l.record_failure(&other, now);
        }
        assert!(!l.is_known(&known, now), "known sources expire");
        assert!(
            !l.may_read(&known, now),
            "an expired source reads only while the budget has room"
        );
    }

    /// N7: the shared prefix windows are bounded by the table, not by the number
    /// of prefixes. Each prefix takes its records at its own time, so the earlier
    /// prefixes' records are evicted and each later prefix reaches a shared window.
    #[test]
    fn the_shared_prefix_windows_are_bounded_by_the_table() {
        let l = FailureLimiter::new(20, 60, 8);
        for p in 0..50u8 {
            let now = 1000 + u64::from(p);
            for a in 1..=5u8 {
                l.record_failure(&v4(&format!("10.{p}.0.{a}")), now);
            }
        }
        let state = l.state.lock().unwrap();
        assert!(
            state.bucket_windows.len() <= 8,
            "{} shared windows for a table of 8",
            state.bucket_windows.len()
        );
        assert!(state.records.len() <= 8);
    }
}

#[cfg(test)]
mod known_source_tests {
    use super::*;
    use std::net::IpAddr;

    fn v4(s: &str) -> SourceKey {
        source_key(s.parse::<IpAddr>().unwrap())
    }

    /// N9: a known source of a prefix that already holds four records is still
    /// locked out by its own failures, and its neighbours stay allowed.
    #[test]
    fn a_known_source_in_a_full_prefix_is_locked_out_by_its_own_failures() {
        let l = FailureLimiter::new(20, 60, 64);
        for last in 1..=4u8 {
            l.record_failure(&v4(&format!("192.0.2.{last}")), 1000);
        }
        let known = v4("192.0.2.9");
        l.record_success(&known, 1000);
        for _ in 0..20 {
            l.record_failure(&known, 1000);
        }
        assert!(
            !l.allows(&known, 1000),
            "the known source is refused after 20 failures"
        );
        assert!(
            l.allows(&v4("192.0.2.50"), 1000),
            "a neighbour that is not known is not held by the known source's failures"
        );
    }

    /// N9: a known source's failures do not spend the global budget that protects
    /// unknown sources.
    #[test]
    fn a_known_sources_failures_do_not_spend_the_unknown_budget() {
        let l = FailureLimiter::new(20, 60, 64);
        let known = v4("198.51.100.9");
        l.record_success(&known, 1000);
        for _ in 0..(GLOBAL_FAILURES_PER_SECOND * 5) {
            l.record_failure(&known, 1000);
        }
        assert!(
            l.may_read(&v4("203.0.113.1"), 1000),
            "an unknown source is still read while the budget has room"
        );
    }
}
