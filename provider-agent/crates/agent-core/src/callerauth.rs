//! Caller-to-Agent request verification (ADR-067), the Agent side.
//!
//! The signed message and the wire shape are defined once, in the Go package
//! `control-plane/internal/callerauth`, and checked here against the shared
//! vectors in `control-plane/internal/callerauth/testdata/vectors.json`. A
//! caller signs
//!
//! ```text
//! digest = sha256("openinfra-caller-request-v1\0" || genesis_hash || lease_id || nonce || expires_at || sha256(body))
//! ```
//!
//! with the key of its chain account: Ed25519 (tag 0) or Sr25519 (tag 1,
//! verified under Substrate's `substrate` signing context). The account's 32
//! bytes are the public key, so the lease's recorded `consumer` verifies the
//! signature directly (ADR-045 §1).
//!
//! The verifier is OFF by default (`CallerAuthConfig::enabled = false`). It
//! reads finalized lease state only through the [`FinalizedLeases`] trait. The
//! production implementation over the chain read path is not wired here (see
//! ADR-067 and ADR-044 §2 for the `pallet-lease::Leases` read it would use).

use std::collections::HashMap;
use std::sync::Mutex;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest as _, Sha256};

/// NUL-terminated domain prefix of the caller-request digest.
pub const DOMAIN_PREFIX: &[u8] = b"openinfra-caller-request-v1\0";
/// Length of a request nonce.
pub const NONCE_LEN: usize = 16;
/// Scheme tag for Ed25519.
pub const SCHEME_ED25519: u8 = 0;
/// Scheme tag for Sr25519.
pub const SCHEME_SR25519: u8 = 1;
/// Substrate's signing context, which wallets and Polkadot.js sign with.
pub const SR25519_CONTEXT: &[u8] = b"substrate";
/// Wire length of the signature: one scheme tag byte and 64 signature bytes.
pub const SIGNATURE_WIRE_LEN: usize = 65;

/// The signed fields of one request, as the Agent receives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerRequest {
    /// The caller's chain account, which is its Ed25519 public key.
    pub account: [u8; 32],
    pub lease_id: u64,
    pub nonce: [u8; NONCE_LEN],
    /// Unix seconds after which the request is refused.
    pub expires_at: u64,
    /// Scheme tag byte followed by the 64-byte signature.
    pub signature: Vec<u8>,
}

/// The digest a caller signs for these fields and this body.
pub fn digest(
    genesis_hash: &[u8; 32],
    lease_id: u64,
    nonce: &[u8; NONCE_LEN],
    expires_at: u64,
    body: &[u8],
) -> [u8; 32] {
    let body_hash = Sha256::digest(body);
    let mut h = Sha256::new();
    h.update(DOMAIN_PREFIX);
    h.update(genesis_hash);
    h.update(lease_id.to_le_bytes());
    h.update(nonce);
    h.update(expires_at.to_le_bytes());
    h.update(body_hash);
    h.finalize().into()
}

/// The finalized state the verifier needs for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseView {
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
    /// Largest allowed `expires_at - now`, which bounds nonce retention.
    pub max_ttl_secs: u64,
    /// Upper bound on remembered nonces.
    pub max_nonces: usize,
}

impl Default for CallerAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_ttl_secs: 300,
            max_nonces: 100_000,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CallerAuthError {
    #[error("caller authentication is disabled")]
    Disabled,
    #[error("signature has the wrong length")]
    MalformedSignature,
    #[error("scheme tag {0} is not accepted")]
    UnsupportedScheme(u8),
    #[error("signature does not verify")]
    BadSignature,
    #[error("request has expired")]
    Expired,
    #[error("request expires too far in the future")]
    TtlTooLong,
    #[error("lease is not in finalized state")]
    UnknownLease,
    #[error("lease is not active")]
    LeaseNotActive,
    #[error("caller is not the lease's consumer")]
    NotConsumer,
    #[error("finalized lease read failed: {0}")]
    ChainRead(String),
    #[error("request nonce was already used")]
    Replay,
    #[error("nonce cache is full")]
    NonceCacheFull,
}

/// Checks only the signature over the signed fields and the body, with no
/// lease, expiry or nonce logic. Shared with the cross-language vectors.
pub fn verify_signature(
    req: &CallerRequest,
    body: &[u8],
    genesis_hash: &[u8; 32],
) -> Result<(), CallerAuthError> {
    if req.signature.len() != SIGNATURE_WIRE_LEN {
        return Err(CallerAuthError::MalformedSignature);
    }
    let d = digest(genesis_hash, req.lease_id, &req.nonce, req.expires_at, body);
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

/// Remembered nonces: (account, lease, nonce) -> expiry.
#[derive(Default)]
struct NonceCache {
    seen: HashMap<([u8; 32], u64, [u8; NONCE_LEN]), u64>,
}

/// The Agent-side verifier. Cheap to construct; holds only the nonce cache.
pub struct CallerVerifier {
    config: CallerAuthConfig,
    nonces: Mutex<NonceCache>,
}

impl CallerVerifier {
    pub fn new(config: CallerAuthConfig) -> Self {
        Self {
            config,
            nonces: Mutex::new(NonceCache::default()),
        }
    }

    pub fn config(&self) -> CallerAuthConfig {
        self.config
    }

    /// Verifies one request. Checks run in this order and stop at the first
    /// failure: enabled, signature shape and scheme, expiry, signature, lease
    /// finalized and active, caller is the consumer, nonce not replayed.
    ///
    /// A nonce is recorded only when every check passes, so a refused request
    /// cannot use up a nonce that a valid request still needs.
    pub async fn verify(
        &self,
        req: &CallerRequest,
        body: &[u8],
        genesis_hash: &[u8; 32],
        now: u64,
        leases: &dyn FinalizedLeases,
    ) -> Result<(), CallerAuthError> {
        if !self.config.enabled {
            return Err(CallerAuthError::Disabled);
        }
        if now >= req.expires_at {
            return Err(CallerAuthError::Expired);
        }
        if req.expires_at - now > self.config.max_ttl_secs {
            return Err(CallerAuthError::TtlTooLong);
        }
        verify_signature(req, body, genesis_hash)?;

        let lease = leases
            .lease(req.lease_id)
            .await?
            .ok_or(CallerAuthError::UnknownLease)?;
        if !lease.active {
            return Err(CallerAuthError::LeaseNotActive);
        }
        if lease.consumer != req.account {
            return Err(CallerAuthError::NotConsumer);
        }

        let mut cache = self.nonces.lock().unwrap_or_else(|p| p.into_inner());
        cache.seen.retain(|_, expires_at| *expires_at > now);
        let key = (req.account, req.lease_id, req.nonce);
        if cache.seen.contains_key(&key) {
            return Err(CallerAuthError::Replay);
        }
        if cache.seen.len() >= self.config.max_nonces {
            return Err(CallerAuthError::NonceCacheFull);
        }
        cache.seen.insert(key, req.expires_at);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Vectors written by the Go side (`callerauth.TestVectorsMatchCheckedInFile`).
    const VECTORS: &str =
        include_str!("../../../../control-plane/internal/callerauth/testdata/vectors.json");

    const SR25519_VECTORS: &str =
        include_str!("../../../../control-plane/internal/callerauth/testdata/vectors-sr25519.json");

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
            .block_on(v.verify(req, body, genesis, now, leases))
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[1u8; 32])
    }

    fn genesis() -> [u8; 32] {
        [0x11; 32]
    }

    /// Signs with the test key, the same way the Go `Sign` does.
    fn signed(
        lease_id: u64,
        nonce: [u8; NONCE_LEN],
        expires_at: u64,
        body: &[u8],
    ) -> CallerRequest {
        let account = key().verifying_key().to_bytes();
        let d = digest(&genesis(), lease_id, &nonce, expires_at, body);
        let mut sig = vec![SCHEME_ED25519];
        sig.extend_from_slice(&key().sign(&d).to_bytes());
        CallerRequest {
            account,
            lease_id,
            nonce,
            expires_at,
            signature: sig,
        }
    }

    fn table(consumer: [u8; 32], active: bool) -> Table {
        let mut m = HashMap::new();
        m.insert(7, LeaseView { consumer, active });
        Table(m)
    }

    fn enabled() -> CallerVerifier {
        CallerVerifier::new(CallerAuthConfig {
            enabled: true,
            ..CallerAuthConfig::default()
        })
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex in vectors")
    }

    #[test]
    fn shared_vectors_match_the_digest_and_the_verdict() {
        let doc: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors parse");
        let cases = doc["cases"].as_array().expect("cases array");
        assert_eq!(cases.len(), 7);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let g: [u8; 32] = unhex(c["genesis_hash"].as_str().unwrap())
                .try_into()
                .unwrap();
            let mut account = [0u8; 32];
            account.copy_from_slice(&unhex(c["account"].as_str().unwrap()));
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&unhex(c["nonce"].as_str().unwrap()));
            let lease_id = c["lease_id"].as_u64().unwrap();
            let expires_at = c["expires_at"].as_u64().unwrap();
            let body = unhex(c["body"].as_str().unwrap());
            let req = CallerRequest {
                account,
                lease_id,
                nonce,
                expires_at,
                signature: unhex(c["signature"].as_str().unwrap()),
            };

            let d = digest(&g, lease_id, &nonce, expires_at, &body);
            assert_eq!(
                hex::encode(d),
                c["digest"].as_str().unwrap(),
                "digest for {name}"
            );

            let valid = c["valid"].as_bool().unwrap();
            let got = verify_signature(&req, &body, &g).is_ok();
            assert_eq!(got, valid, "verdict for {name}");
        }
    }

    #[test]
    fn disabled_by_default_refuses_even_a_good_request() {
        let v = CallerVerifier::new(CallerAuthConfig::default());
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
    fn bad_signature_and_wrong_body_are_refused() {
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
    fn shared_sr25519_vectors_match_the_go_signer() {
        let doc: serde_json::Value = serde_json::from_str(SR25519_VECTORS).expect("vectors parse");
        let cases = doc["cases"].as_array().expect("cases array");
        assert_eq!(cases.len(), 3);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let g: [u8; 32] = unhex(c["genesis_hash"].as_str().unwrap())
                .try_into()
                .unwrap();
            let mut account = [0u8; 32];
            account.copy_from_slice(&unhex(c["account"].as_str().unwrap()));
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&unhex(c["nonce"].as_str().unwrap()));
            let lease_id = c["lease_id"].as_u64().unwrap();
            let expires_at = c["expires_at"].as_u64().unwrap();
            let body = unhex(c["body"].as_str().unwrap());
            let req = CallerRequest {
                account,
                lease_id,
                nonce,
                expires_at,
                signature: unhex(c["signature"].as_str().unwrap()),
            };
            let d = digest(&g, lease_id, &nonce, expires_at, &body);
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
    fn refused_request_does_not_consume_its_nonce() {
        let v = enabled();
        let good = signed(7, [7; NONCE_LEN], 1_000, b"b");
        let leases = table(good.account, true);
        // Same nonce, wrong body: fails the signature, must not be recorded.
        assert_eq!(
            check(&v, &good, b"x", &genesis(), 800, &leases),
            Err(CallerAuthError::BadSignature)
        );
        assert_eq!(check(&v, &good, b"b", &genesis(), 800, &leases), Ok(()));
    }

    #[test]
    fn full_nonce_cache_refuses_instead_of_growing() {
        let v = CallerVerifier::new(CallerAuthConfig {
            enabled: true,
            max_nonces: 1,
            ..CallerAuthConfig::default()
        });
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
        let v = CallerVerifier::new(CallerAuthConfig {
            enabled: true,
            max_nonces: 1,
            ..CallerAuthConfig::default()
        });
        let first = signed(7, [10; NONCE_LEN], 600, b"b");
        let second = signed(7, [11; NONCE_LEN], 1_000, b"b");
        let leases = table(first.account, true);
        assert_eq!(check(&v, &first, b"b", &genesis(), 500, &leases), Ok(()));
        // After the first expires, its slot is free again.
        assert_eq!(check(&v, &second, b"b", &genesis(), 700, &leases), Ok(()));
    }
}
