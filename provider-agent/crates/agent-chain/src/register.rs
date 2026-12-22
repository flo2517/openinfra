//! ADR-049 stage D (issue #337) -- the Agent registers itself.
//!
//! `pallet-provider-registry::register_provider(public_key)` (call_index 0) is
//! the provider's own registration: `ensure_signed`, one `[u8; 32]` argument.
//! The Control Plane's sudo-wrapped `register_provider_for` (call_index 2,
//! `RegistrationOrigin`) is gone, so this call is the ONLY way a provider
//! enters the registry. Registration confers nothing by itself: the provider
//! stays `Registered` until the Control Plane attests its off-chain identity
//! (`Registered -> Verified`, transitional, ADR-049 §3), then bonds and
//! activates with its own key.
//!
//! **Decision as a pure function.** [`decide_register`] reads the finalized
//! `Providers[self]` record: absent means submit, present means nothing to do.
//!
//! **One submitter.** [`register_once`] signs through the same
//! [`crate::submit::sign_and_submit`] as the bond and the activation, then
//! waits (bounded, [`SubmitTiming`]) for the record to appear in verified
//! finalized state -- the relay's acknowledgement is never the evidence.

use agent_core::identity::IdentityManager;
use tracing::info;

use crate::activate::decode_provider_status;
use crate::bond::providers_storage_key;
use crate::codec::{self, CodecError};
use crate::submit::{sign_and_submit, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// `register_provider`'s `call_index` in `pallet-provider-registry`. Pinned by
/// the golden-byte test and by the pallet-source drift test below.
pub const REGISTER_PROVIDER_CALL_INDEX: u8 = 0;

/// Builds the `register_provider(public_key)` call bytes: pallet index ++ call
/// index ++ the raw 32-byte key (a fixed-size array is not length-prefixed).
pub fn register_provider_call(public_key: &[u8; 32]) -> Vec<u8> {
    let mut call = vec![
        codec::PROVIDER_REGISTRY_PALLET_INDEX,
        REGISTER_PROVIDER_CALL_INDEX,
    ];
    call.extend_from_slice(public_key);
    call
}

/// What [`decide_register`] concluded from the finalized facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterPlan {
    /// `Providers[self]` is absent: submit `register_provider`.
    Submit,
    /// Already registered (any status): nothing to submit.
    AlreadyRegistered,
}

/// The decision as a pure function over the finalized record's presence.
pub fn decide_register(provider_record_present: bool) -> RegisterPlan {
    if provider_record_present {
        RegisterPlan::AlreadyRegistered
    } else {
        RegisterPlan::Submit
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Chain(#[from] ChainError),
}

/// What [`register_once`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// `register_provider` was submitted AND the record was re-read from
    /// verified finalized state.
    Registered,
    /// The finalized state already carried the record; nothing was submitted.
    AlreadyRegistered,
}

async fn provider_record_present(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
) -> Result<bool, RegisterError> {
    match verifier
        .read_storage_finalized(&providers_storage_key(account))
        .await?
    {
        None => Ok(false),
        // Fail-closed on a layout drift: a record that does not decode is not
        // evidence of registration.
        Some(bytes) => {
            decode_provider_status(&bytes)?;
            Ok(true)
        }
    }
}

/// Check runtime compatibility and finality lag before reading the provider record.
/// If the record is absent, sign and submit registration with the Agent's own key,
/// then wait for the record to appear in verified finalized state. The transaction
/// can still land after a timeout, so retries re-read the record before submitting.
pub async fn register_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) -> Result<RegisterOutcome, RegisterError> {
    verifier.readiness().await?;
    if decide_register(provider_record_present(verifier, account).await?)
        == RegisterPlan::AlreadyRegistered
    {
        return Ok(RegisterOutcome::AlreadyRegistered);
    }

    sign_and_submit(
        verifier,
        identity,
        account,
        &register_provider_call(account),
    )
    .await?;
    info!(
        "register_provider submitted (provider-signed, ADR-049 stage D); waiting for the record in \
         verified finalized state -- the relay's acknowledgement is never the evidence"
    );

    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        match provider_record_present(verifier, account).await {
            Ok(true) => {
                info!("provider is registered on chain (Providers re-read from verified finalized state)");
                return Ok(RegisterOutcome::Registered);
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%error, "register finality wait: the provider record read failed; polling on")
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(RegisterError::Chain(ChainError::Timeout));
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;
    use std::sync::Arc;
    use std::time::Duration;

    fn test_identity(seed_byte: u8) -> (Arc<dyn IdentityManager>, [u8; 32], tempfile::TempDir) {
        let seed = [seed_byte; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity from seed");
        let account = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        (Arc::new(identity), account, dir)
    }

    fn provider_record(account: &[u8; 32], status: u8) -> Vec<u8> {
        let mut value = Vec::with_capacity(65);
        value.extend_from_slice(account);
        value.extend_from_slice(account);
        value.push(status);
        value
    }

    fn fast_timing() -> SubmitTiming {
        SubmitTiming {
            finality_wait: Duration::from_millis(300),
            poll_interval: Duration::from_millis(10),
            max_attempts: 1,
            retry_backoff: Duration::from_millis(1),
        }
    }

    fn set_provider(chain: &TestChain, account: &[u8; 32], status: u8) {
        chain.storage.lock().unwrap().insert(
            providers_storage_key(account),
            provider_record(account, status),
        );
    }

    #[test]
    fn register_provider_call_is_pallet_10_call_index_0_then_the_raw_key() {
        let key = [7u8; 32];
        let call = register_provider_call(&key);
        assert_eq!(&call[..2], &[0x0a, 0x00]);
        assert_eq!(&call[2..], &key);
        assert_eq!(call.len(), 34, "a [u8; 32] argument has no length prefix");
    }

    #[test]
    fn register_provider_call_index_matches_the_pallet_source() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../blockchain/pallets/provider-registry/src/lib.rs");
        let contents = std::fs::read_to_string(&path).expect("read pallet source");
        let mut last_index: Option<u8> = None;
        let mut declared: Option<u8> = None;
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[pallet::call_index(") {
                last_index = value.trim_end_matches(")]").trim().parse().ok();
            }
            if trimmed.starts_with("pub fn register_provider(") {
                declared = last_index;
                break;
            }
        }
        assert_eq!(
            declared,
            Some(REGISTER_PROVIDER_CALL_INDEX),
            "pallet-provider-registry's `register_provider` call_index drifted"
        );
        assert!(
            !contents.contains("pub fn register_provider_for("),
            "register_provider_for is retired (ADR-049 stage D): the Agent's own call is the only registration"
        );
    }

    #[test]
    fn decide_register_submits_only_when_the_record_is_absent() {
        assert_eq!(decide_register(false), RegisterPlan::Submit);
        assert_eq!(decide_register(true), RegisterPlan::AlreadyRegistered);
    }

    #[tokio::test]
    async fn an_unregistered_provider_submits_once_and_waits_for_the_record() {
        let (identity, account, _dir) = test_identity(0x41);
        let chain = Arc::new(TestChain::new());

        let landing = Arc::clone(&chain);
        tokio::spawn(async move {
            loop {
                if landing.submission_count() > 0 {
                    set_provider(&landing, &account, 0);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let outcome = register_once(&*chain, &*identity, &account, &fast_timing())
            .await
            .expect("register");
        assert_eq!(outcome, RegisterOutcome::Registered);
        let extrinsics = chain.submitted_extrinsics();
        assert_eq!(extrinsics.len(), 1, "exactly one submission");
        assert!(
            extrinsics[0].ends_with(&register_provider_call(&account)),
            "the extrinsic's call is pallet 10 ++ call 0 ++ the Agent's own key"
        );

        let again = register_once(&*chain, &*identity, &account, &fast_timing())
            .await
            .expect("repeat");
        assert_eq!(again, RegisterOutcome::AlreadyRegistered);
        assert_eq!(
            chain.submission_count(),
            1,
            "a registered provider never resubmits"
        );
    }

    #[tokio::test]
    async fn a_provider_in_any_status_is_never_re_registered() {
        let (identity, account, _dir) = test_identity(0x42);
        let chain = TestChain::new();
        for status in 0u8..=4 {
            set_provider(&chain, &account, status);
            let outcome = register_once(&chain, &*identity, &account, &fast_timing())
                .await
                .expect("already registered");
            assert_eq!(outcome, RegisterOutcome::AlreadyRegistered);
        }
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn incompatible_runtime_is_refused_before_reading_or_submitting() {
        let (identity, account, _dir) = test_identity(0x44);
        let mut chain = TestChain::new();
        let expected = chain.expected_runtime_version().spec_version;
        chain.spec_version = expected + 1;
        chain
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let error = register_once(&chain, &*identity, &account, &fast_timing())
            .await
            .expect_err("refuse an incompatible runtime");
        assert!(matches!(
            error,
            RegisterError::Chain(ChainError::Readiness(
                crate::verifier::ReadinessRefusal::SpecVersionMismatch {
                    expected: wanted,
                    actual,
                }
            )) if wanted == expected && actual == chain.spec_version
        ));
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn excessive_finality_lag_is_refused_before_reading_or_submitting() {
        let (identity, account, _dir) = test_identity(0x45);
        let chain = TestChain::new();
        chain
            .not_ready
            .store(true, std::sync::atomic::Ordering::SeqCst);
        chain
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let error = register_once(&chain, &*identity, &account, &fast_timing())
            .await
            .expect_err("refuse excessive finality lag");
        assert!(matches!(
            error,
            RegisterError::Chain(ChainError::Readiness(
                crate::verifier::ReadinessRefusal::FinalityLag { lag: 99, max: 20 }
            ))
        ));
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn a_submission_that_never_lands_is_a_timeout_not_a_success() {
        let (identity, account, _dir) = test_identity(0x43);
        let chain = TestChain::new();
        let error = register_once(&chain, &*identity, &account, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(error, RegisterError::Chain(ChainError::Timeout)));
        assert_eq!(chain.submission_count(), 1);
    }
}
