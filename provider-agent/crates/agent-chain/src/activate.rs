//! ADR-049 stage C (issue #401) -- the Agent activates itself.
//!
//! `pallet-provider-registry::activate()` (call_index 7) is the provider's own
//! `Verified -> Active` edge: `ensure_signed`, no arguments, refused by the
//! runtime unless the caller is `Verified` and holds a finalized bond of at
//! least `MinProviderStake` (ADR-036 §1, issue #192). Since the Control Plane's
//! sudo-wrapped `set_status(Active)` was removed, this call is the ONLY way a
//! provider becomes Active: the bridge can register and verify (transitional,
//! ADR-049 §3) but never activates.
//!
//! **Decision as a pure function.** [`decide_activate`] reads the finalized
//! facts (`Providers[self].status`, `ProviderBonds[self].stake`) and submits
//! only when the provider is `Verified` and bonded. `Registered` waits for the
//! Control Plane's verification, a missing/short bond waits for the bond loop,
//! and `Suspended`/`Removed` are adjudicated states the Agent never fights.
//!
//! **One submitter.** [`activate_once`] signs through the same
//! [`crate::submit::sign_and_submit`] as the bond and the confirmations, then
//! waits (bounded, [`SubmitTiming`]) for `Active` to appear in verified
//! finalized state -- the relay's acknowledgement is never the evidence.
//! [`spawn_activate_loop`] is the daemon's bounded 30 s loop; it ends once the
//! provider is Active.
//!
//! The write set stays minimal: this adds exactly one argument-less call and
//! nothing that releases collateral.

use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use tracing::{info, warn};

use crate::bond::providers_storage_key;
use crate::bond::{decode_provider_bond, provider_bonds_storage_key, MIN_PROVIDER_STAKE};
use crate::codec::{self, CodecError};
use crate::submit::{sign_and_submit, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// `activate`'s `call_index` in `pallet-provider-registry`. Pinned by the
/// golden-byte test and by the pallet-source drift test below; a runtime
/// upgrade that moves it changes `spec_version`/`transaction_version` and is
/// refused by the exact-match version gate before any call is encoded.
pub const ACTIVATE_CALL_INDEX: u8 = 7;

/// Builds the `activate()` call bytes: pallet index ++ call index (the call has
/// no arguments).
pub fn activate_call() -> Vec<u8> {
    vec![codec::PROVIDER_REGISTRY_PALLET_INDEX, ACTIVATE_CALL_INDEX]
}

/// `pallet_provider_registry::ProviderStatus`, in declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderStatus {
    Registered,
    Verified,
    Active,
    Suspended,
    Removed,
}

/// `Providers[account]` is `Provider { owner: AccountId (32), public_key:
/// [u8; 32], status: ProviderStatus (1 byte) }`: the status is the 65th byte.
const PROVIDER_RECORD_LEN: usize = 65;

/// Decodes the status out of a finalized `Providers` value (fail-closed on a
/// wrong length or an unknown discriminant, the codec's rule).
pub fn decode_provider_status(bytes: &[u8]) -> Result<ProviderStatus, CodecError> {
    if bytes.len() != PROVIDER_RECORD_LEN {
        return Err(CodecError::InvalidFormat(format!(
            "Providers value is {} bytes, expected exactly {PROVIDER_RECORD_LEN} \
             (owner + public_key + status): runtime layout drift?",
            bytes.len()
        )));
    }
    match bytes[PROVIDER_RECORD_LEN - 1] {
        0 => Ok(ProviderStatus::Registered),
        1 => Ok(ProviderStatus::Verified),
        2 => Ok(ProviderStatus::Active),
        3 => Ok(ProviderStatus::Suspended),
        4 => Ok(ProviderStatus::Removed),
        other => Err(CodecError::InvalidFormat(format!(
            "ProviderStatus discriminant {other} outside 0..=4: runtime layout drift?"
        ))),
    }
}

/// What [`decide_activate`] concluded from the finalized facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivatePlan {
    /// Verified and bonded: submit `activate()`.
    Submit,
    /// Already Active: nothing to do.
    AlreadyActive,
    /// `Providers[self]` is absent: the join flow registers.
    NotRegistered,
    /// Registered but not yet Verified: the Control Plane's (transitional)
    /// verification step is pending.
    AwaitingVerification,
    /// Verified, but the finalized bond is absent or below `MinProviderStake`
    /// (the runtime would refuse `InsufficientBondForActive`): the bond loop
    /// places it first.
    AwaitingBond { stake: u64 },
    /// Suspended or Removed: adjudicated by governance, never re-activated by
    /// the Agent itself.
    Adjudicated(ProviderStatus),
}

/// The decision as a pure function over finalized facts.
pub fn decide_activate(
    status: Option<ProviderStatus>,
    bonded_stake: Option<u64>,
    min_stake: u64,
) -> ActivatePlan {
    match status {
        None => ActivatePlan::NotRegistered,
        Some(ProviderStatus::Active) => ActivatePlan::AlreadyActive,
        Some(ProviderStatus::Registered) => ActivatePlan::AwaitingVerification,
        Some(adjudicated @ (ProviderStatus::Suspended | ProviderStatus::Removed)) => {
            ActivatePlan::Adjudicated(adjudicated)
        }
        Some(ProviderStatus::Verified) => match bonded_stake {
            Some(stake) if stake >= min_stake => ActivatePlan::Submit,
            other => ActivatePlan::AwaitingBond {
                stake: other.unwrap_or(0),
            },
        },
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ActivateError {
    #[error("this account is not a registered provider on chain yet (Providers[self] is absent); the join flow registers it")]
    NotRegistered,
    #[error("the provider is Registered but not yet Verified; waiting for the Control Plane's verification (ADR-049 §3, transitional)")]
    AwaitingVerification,
    #[error("the provider is Verified but its finalized bond ({stake}) is below MinProviderStake; waiting for the bond (ADR-036 §1)")]
    AwaitingBond { stake: u64 },
    #[error(
        "the provider is {0:?} (adjudicated by governance); the Agent never re-activates itself"
    )]
    Adjudicated(ProviderStatus),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Chain(#[from] ChainError),
}

/// What [`activate_once`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivateOutcome {
    /// `activate()` was submitted AND `Active` was re-read from verified
    /// finalized state.
    Activated,
    /// The finalized state already said Active; nothing was submitted.
    AlreadyActive,
}

async fn read_facts(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
) -> Result<(Option<ProviderStatus>, Option<u64>), ActivateError> {
    let status = verifier
        .read_storage_finalized(&providers_storage_key(account))
        .await?
        .map(|bytes| decode_provider_status(&bytes))
        .transpose()?;
    let stake = verifier
        .read_storage_finalized(&provider_bonds_storage_key(account))
        .await?
        .map(|bytes| decode_provider_bond(&bytes))
        .transpose()?
        .map(|bond| bond.stake);
    Ok((status, stake))
}

/// One activation attempt: read the finalized facts, decide, and -- only when
/// the provider is Verified and bonded -- sign and submit `activate()` with the
/// Agent's own key, then wait (bounded) for `Active` in verified finalized
/// state. A timeout is an error and the effect may still land; every caller's
/// retry is safe because the decision re-reads the status first.
pub async fn activate_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) -> Result<ActivateOutcome, ActivateError> {
    verifier.readiness().await?;
    let (status, stake) = read_facts(verifier, account).await?;
    match decide_activate(status, stake, MIN_PROVIDER_STAKE) {
        ActivatePlan::AlreadyActive => return Ok(ActivateOutcome::AlreadyActive),
        ActivatePlan::NotRegistered => return Err(ActivateError::NotRegistered),
        ActivatePlan::AwaitingVerification => return Err(ActivateError::AwaitingVerification),
        ActivatePlan::AwaitingBond { stake } => return Err(ActivateError::AwaitingBond { stake }),
        ActivatePlan::Adjudicated(status) => return Err(ActivateError::Adjudicated(status)),
        ActivatePlan::Submit => {}
    }

    sign_and_submit(verifier, identity, account, &activate_call()).await?;
    info!(
        "activate submitted (provider-signed, ADR-049 stage C); waiting for Active in verified \
         finalized state -- the relay's acknowledgement is never the evidence"
    );

    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        match verifier
            .read_storage_finalized(&providers_storage_key(account))
            .await
        {
            Ok(Some(bytes)) => match decode_provider_status(&bytes) {
                Ok(ProviderStatus::Active) => {
                    info!("provider is Active on chain (Providers re-read from verified finalized state)");
                    return Ok(ActivateOutcome::Activated);
                }
                Ok(_) => {}
                Err(error) => {
                    warn!(%error, "activate finality wait: the provider record decode failed; polling on")
                }
            },
            Ok(None) => {}
            Err(error) => {
                warn!(%error, "activate finality wait: the provider record read failed; polling on")
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(ActivateError::Chain(ChainError::Timeout));
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

/// The loop's reading cadence: 30 s, the bond loop's exact shape (bounded,
/// never an unbounded backoff).
pub const ACTIVATE_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// The daemon's automatic activation loop (`verify` and `pull` modes, wired in
/// agent-cli next to the bond loop): ticks every [`ACTIVATE_CHECK_INTERVAL`]
/// until the provider is Active. The normal waiting states (not registered,
/// awaiting verification, awaiting bond) log on transition only; an
/// adjudicated status ends the loop (governance decides, not the Agent); a
/// chain failure logs every tick.
///
/// Must be constructed from within a Tokio runtime context.
pub fn spawn_activate_loop(
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
) {
    tokio::spawn(async move {
        let timing = SubmitTiming::default();
        let mut last_quiet: Option<&'static str> = None;
        loop {
            match activate_once(&*verifier, &*identity, &account, &timing).await {
                Ok(ActivateOutcome::Activated) => {
                    info!("provider activated by the Agent's own key (activate, ADR-049 stage C)");
                    return;
                }
                Ok(ActivateOutcome::AlreadyActive) => {
                    info!(
                        "the finalized chain already shows this provider Active; nothing to submit"
                    );
                    return;
                }
                Err(ActivateError::Adjudicated(status)) => {
                    warn!(
                        ?status,
                        "the provider is adjudicated by governance; the activation loop ends and \
                         the Agent never re-activates itself"
                    );
                    return;
                }
                Err(
                    error @ (ActivateError::NotRegistered
                    | ActivateError::AwaitingVerification
                    | ActivateError::AwaitingBond { .. }),
                ) => {
                    let class = match error {
                        ActivateError::NotRegistered => "not_registered",
                        ActivateError::AwaitingVerification => "awaiting_verification",
                        _ => "awaiting_bond",
                    };
                    if last_quiet != Some(class) {
                        info!(%error, "activation is waiting on a prerequisite");
                        last_quiet = Some(class);
                    }
                }
                Err(error) => {
                    warn!(%error, "activation attempt failed; retrying on the bounded cadence");
                    last_quiet = None;
                }
            }
            tokio::time::sleep(ACTIVATE_CHECK_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;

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
        let mut value = Vec::with_capacity(PROVIDER_RECORD_LEN);
        value.extend_from_slice(account);
        value.extend_from_slice(account);
        value.push(status);
        value
    }

    fn bond_record(stake: u64) -> Vec<u8> {
        let mut value = stake.to_le_bytes().to_vec();
        value.push(0);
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

    fn set_bond(chain: &TestChain, account: &[u8; 32], stake: u64) {
        chain
            .storage
            .lock()
            .unwrap()
            .insert(provider_bonds_storage_key(account), bond_record(stake));
    }

    #[test]
    fn activate_call_is_pallet_10_call_index_7_with_no_arguments() {
        // Golden bytes: ProviderRegistry is pallet 10, `activate` is call 7,
        // and the call carries no arguments. The Go side never encodes this
        // call (the bridge cannot activate), so the pallet-source test below
        // is the cross-stack pin.
        assert_eq!(activate_call(), vec![0x0a, 0x07]);
    }

    #[test]
    fn activate_call_index_matches_the_pallet_source() {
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
            if trimmed.starts_with("pub fn activate(") {
                declared = last_index;
                break;
            }
        }
        assert_eq!(
            declared,
            Some(ACTIVATE_CALL_INDEX),
            "pallet-provider-registry's `activate` call_index drifted from ACTIVATE_CALL_INDEX"
        );
    }

    #[test]
    fn the_provider_status_decoder_matches_the_pallet_declaration_order() {
        let account = [3u8; 32];
        for (byte, expected) in [
            (0u8, ProviderStatus::Registered),
            (1, ProviderStatus::Verified),
            (2, ProviderStatus::Active),
            (3, ProviderStatus::Suspended),
            (4, ProviderStatus::Removed),
        ] {
            assert_eq!(
                decode_provider_status(&provider_record(&account, byte)).unwrap(),
                expected
            );
        }
        assert!(decode_provider_status(&provider_record(&account, 5)).is_err());
        assert!(decode_provider_status(&[0u8; 64]).is_err());

        // The pallet declares the variants in the same order.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../blockchain/pallets/provider-registry/src/lib.rs");
        let contents = std::fs::read_to_string(&path).expect("read pallet source");
        let start = contents
            .find("pub enum ProviderStatus {")
            .expect("ProviderStatus enum");
        let body: Vec<&str> = contents[start..]
            .lines()
            .skip(1)
            .map(str::trim)
            .take_while(|line| *line != "}")
            .collect();
        assert_eq!(
            body,
            [
                "Registered,",
                "Verified,",
                "Active,",
                "Suspended,",
                "Removed,"
            ],
            "ProviderStatus variant order drifted from the Agent's decoder"
        );
    }

    #[test]
    fn decide_activate_submits_only_for_a_verified_bonded_provider() {
        use ProviderStatus::*;
        let min = MIN_PROVIDER_STAKE;
        assert_eq!(
            decide_activate(None, None, min),
            ActivatePlan::NotRegistered
        );
        assert_eq!(
            decide_activate(Some(Registered), Some(min), min),
            ActivatePlan::AwaitingVerification
        );
        assert_eq!(
            decide_activate(Some(Verified), None, min),
            ActivatePlan::AwaitingBond { stake: 0 }
        );
        assert_eq!(
            decide_activate(Some(Verified), Some(min - 1), min),
            ActivatePlan::AwaitingBond { stake: min - 1 }
        );
        assert_eq!(
            decide_activate(Some(Verified), Some(min), min),
            ActivatePlan::Submit
        );
        assert_eq!(
            decide_activate(Some(Active), None, min),
            ActivatePlan::AlreadyActive
        );
        assert_eq!(
            decide_activate(Some(Suspended), Some(min), min),
            ActivatePlan::Adjudicated(Suspended)
        );
        assert_eq!(
            decide_activate(Some(Removed), Some(min), min),
            ActivatePlan::Adjudicated(Removed)
        );
    }

    #[tokio::test]
    async fn a_verified_bonded_provider_submits_activate_once_and_waits_for_active() {
        let (identity, account, _dir) = test_identity(0x11);
        let chain = Arc::new(TestChain::new());
        set_provider(&chain, &account, 1);
        set_bond(&chain, &account, MIN_PROVIDER_STAKE);

        // The mock's "inclusion": flip the record to Active shortly after the
        // submission appears.
        let landing = Arc::clone(&chain);
        tokio::spawn(async move {
            loop {
                if landing.submission_count() > 0 {
                    set_provider(&landing, &account, 2);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let outcome = activate_once(&*chain, &*identity, &account, &fast_timing())
            .await
            .expect("activate");
        assert_eq!(outcome, ActivateOutcome::Activated);
        let extrinsics = chain.submitted_extrinsics();
        assert_eq!(extrinsics.len(), 1, "exactly one submission");
        assert!(
            extrinsics[0].ends_with(&activate_call()),
            "the extrinsic's call is pallet 10 ++ call 7"
        );

        // A second attempt is a no-op: the finalized status already says Active.
        let again = activate_once(&*chain, &*identity, &account, &fast_timing())
            .await
            .expect("repeat");
        assert_eq!(again, ActivateOutcome::AlreadyActive);
        assert_eq!(chain.submission_count(), 1);
    }

    #[tokio::test]
    async fn the_agent_submits_nothing_until_verified_and_bonded() {
        let (identity, account, _dir) = test_identity(0x22);
        let chain = TestChain::new();

        let error = activate_once(&chain, &*identity, &account, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(error, ActivateError::NotRegistered));

        set_provider(&chain, &account, 0);
        let error = activate_once(&chain, &*identity, &account, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(error, ActivateError::AwaitingVerification));

        set_provider(&chain, &account, 1);
        let error = activate_once(&chain, &*identity, &account, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(error, ActivateError::AwaitingBond { stake: 0 }));

        set_bond(&chain, &account, MIN_PROVIDER_STAKE - 1);
        let error = activate_once(&chain, &*identity, &account, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(error, ActivateError::AwaitingBond { .. }));

        set_provider(&chain, &account, 3);
        set_bond(&chain, &account, MIN_PROVIDER_STAKE);
        let error = activate_once(&chain, &*identity, &account, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ActivateError::Adjudicated(ProviderStatus::Suspended)
        ));

        assert_eq!(chain.submission_count(), 0, "no waiting state ever submits");
    }

    #[tokio::test]
    async fn a_submission_that_never_lands_is_a_timeout_not_a_success() {
        let (identity, account, _dir) = test_identity(0x33);
        let chain = TestChain::new();
        set_provider(&chain, &account, 1);
        set_bond(&chain, &account, MIN_PROVIDER_STAKE);

        let error = activate_once(&chain, &*identity, &account, &fast_timing())
            .await
            .unwrap_err();
        assert!(matches!(error, ActivateError::Chain(ChainError::Timeout)));
        assert_eq!(chain.submission_count(), 1);
    }
}
