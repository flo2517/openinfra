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

/// The finalized state the verifier needs for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseView {
    pub provider: [u8; 32],
    pub consumer: [u8; 32],
    pub active: bool,
}

/// Read access to finalized lease state. The Agent's implementation is the
/// adapter in `agent-chain` (`callerauth_leases`), which reads
/// `pallet-lease::Leases` at the verified finalized head (ADR-044 §2).
#[async_trait::async_trait]
pub trait FinalizedLeases: Send + Sync {
    /// `Ok(None)` when no lease with this id is finalized.
    async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError>;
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
    ) -> Result<(), CallerAuthError> {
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

        let lease = leases
            .lease(req.lease_id)
            .await?
            .ok_or(CallerAuthError::UnknownLease)?;
        if !lease.active {
            return Err(CallerAuthError::LeaseNotActive);
        }
        if lease.provider != self.agent_account {
            return Err(CallerAuthError::WrongProvider);
        }
        if lease.consumer != req.account {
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
        Ok(())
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
        async fn lease(&self, lease_id: u64) -> Result<Option<LeaseView>, CallerAuthError> {
            Ok(self.0.get(&lease_id).copied())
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
            LeaseView {
                provider,
                consumer,
                active,
            },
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
            LeaseView {
                provider: AGENT,
                consumer: other_account,
                active: true,
            },
        );
        assert_eq!(check(&v, &other, b"b", &genesis(), 800, &Table(m)), Ok(()));
    }
}
