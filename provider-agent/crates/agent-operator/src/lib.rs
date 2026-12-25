//! ADR-036 §1: a provider takes its bond back.
//!
//! pallet-provider-registry has two provider-signed calls for this:
//!
//! - `request_unbond` (call index 4) starts the withdrawal. The stake stays
//!   reserved until the chain's `UnbondingPeriod` has passed. An Active provider
//!   returns to Verified at once, so the chain gives it no new lease. The call
//!   does not end the leases the provider already holds.
//! - `withdraw_unbonded` (call index 5) releases the stake once the block
//!   `available_at` has passed, and removes the bond record.
//!
//! This crate is an operator tool, run by hand on the provider's machine. The
//! Agent never depends on it and never starts it: the Agent's automatic write
//! set stays without these two calls (ADR-044 amendment). Each step reads the
//! finalized state before and after it; the relay's acknowledgement is never
//! the evidence.

use agent_chain::bond::{decode_provider_bond, provider_bonds_storage_key, ProviderBond};
use agent_chain::codec::{
    build_signed_extrinsic, extrinsic_extra, extrinsic_signing_payload, RuntimeVersionPair,
    PROVIDER_REGISTRY_PALLET_INDEX, RUNTIME_EXTRINSIC_VERSION,
};
use agent_chain::submit::SubmitTiming;
use agent_chain::{ChainError, ChainVerifier};
use agent_core::identity::IdentityManager;
use tracing::{info, warn};

/// pallet-provider-registry's `request_unbond` call index.
pub const REQUEST_UNBOND_CALL_INDEX: u8 = 4;
/// pallet-provider-registry's `withdraw_unbonded` call index.
pub const WITHDRAW_UNBONDED_CALL_INDEX: u8 = 5;

/// The encoded `request_unbond` call: the pallet index, the call index, and no
/// argument (the call takes none).
pub fn request_unbond_call() -> Vec<u8> {
    vec![PROVIDER_REGISTRY_PALLET_INDEX, REQUEST_UNBOND_CALL_INDEX]
}

/// The encoded `withdraw_unbonded` call: the pallet index, the call index, and no
/// argument.
pub fn withdraw_unbonded_call() -> Vec<u8> {
    vec![PROVIDER_REGISTRY_PALLET_INDEX, WITHDRAW_UNBONDED_CALL_INDEX]
}

/// The finalized bond record, if the account has one.
pub async fn read_bond_record(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
) -> Result<Option<ProviderBond>, ChainError> {
    verifier
        .read_storage_finalized(&provider_bonds_storage_key(account))
        .await?
        .as_deref()
        .map(decode_provider_bond)
        .transpose()
        .map_err(ChainError::Decode)
}

/// A bond the chain shows as leaving, from the finalized record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnbondOutcome {
    /// The stake that is leaving, reserved until it can be collected.
    pub stake: u64,
    /// The first block from which `withdraw_unbonded` succeeds.
    pub available_at: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum UnbondError {
    #[error("this account has no bond on chain, so there is nothing to take back")]
    NotBonded,
    #[error(
        "the bond of {stake} units is already leaving; it can be collected from block {available_at}"
    )]
    AlreadyLeaving { stake: u64, available_at: u64 },
    #[error(
        "the bond of {stake} units is not leaving; start taking it back with `agent-operator unbond` first"
    )]
    NotLeaving { stake: u64 },
    #[error(
        "the bond of {stake} units can be collected from block {available_at}; the finalized head \
         is at block {head}, so it is {blocks} blocks too early"
    )]
    NotYetCollectable {
        stake: u64,
        available_at: u64,
        head: u64,
        blocks: u64,
    },
    #[error("the chain did not accept the call or could not be read: {0}")]
    Chain(#[from] ChainError),
}

/// Whether `request_unbond` may be submitted for this bond, and the stake it
/// would take out. Decided from the finalized record only.
pub fn plan_request_unbond(bond: Option<&ProviderBond>) -> Result<u64, UnbondError> {
    let bond = bond.ok_or(UnbondError::NotBonded)?;
    if bond.exiting {
        return Err(UnbondError::AlreadyLeaving {
            stake: bond.stake,
            available_at: u64::from(bond.available_at.unwrap_or(u32::MAX)),
        });
    }
    Ok(bond.stake)
}

/// Whether `withdraw_unbonded` may be submitted now, given the finalized head's
/// block number, and the stake it would release.
pub fn plan_withdraw(bond: Option<&ProviderBond>, head: u64) -> Result<u64, UnbondError> {
    let bond = bond.ok_or(UnbondError::NotBonded)?;
    if !bond.exiting {
        return Err(UnbondError::NotLeaving { stake: bond.stake });
    }
    let available_at = u64::from(bond.available_at.unwrap_or(u32::MAX));
    if head < available_at {
        return Err(UnbondError::NotYetCollectable {
            stake: bond.stake,
            available_at,
            head,
            blocks: available_at - head,
        });
    }
    Ok(bond.stake)
}

/// Signs `call` with the provider's identity key and submits it through the
/// chain source's public submission channel. Nonce, genesis, runtime version
/// and the era anchor are read from the finalized state, the same as the
/// Agent's own submissions. Only the signature, not the account, changes here.
pub async fn submit_call(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    call: &[u8],
) -> Result<(), ChainError> {
    let genesis = verifier.signing_genesis_hash().await?;
    let version = verifier.runtime_version().await?;
    let nonce = verifier.account_nonce(account).await?;
    let head = verifier.finalized_head().await?;
    let extra = extrinsic_extra(nonce, 0, head.number);
    let payload = extrinsic_signing_payload(
        call,
        &extra,
        &RuntimeVersionPair {
            spec_version: version.spec_version,
            transaction_version: version.transaction_version,
        },
        &genesis,
        &head.hash,
    );
    let signature = identity.sign(&payload).await.map_err(|error| {
        ChainError::Source(format!(
            "identity signing failed for the extrinsic: {error}"
        ))
    })?;
    let signature: [u8; 64] = signature.as_slice().try_into().map_err(|_| {
        ChainError::Source(format!(
            "identity signature is {} bytes, expected 64",
            signature.len()
        ))
    })?;
    let extrinsic =
        build_signed_extrinsic(account, call, &extra, &signature, RUNTIME_EXTRINSIC_VERSION);
    verifier.submit_extrinsic(&extrinsic).await
}

/// Starts the withdrawal, and returns once the finalized record shows the bond
/// leaving. One submission; the wait is bounded by `timing.finality_wait`.
pub async fn request_unbond_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) -> Result<UnbondOutcome, UnbondError> {
    let bond = read_bond_record(verifier, account).await?;
    plan_request_unbond(bond.as_ref())?;
    submit_call(verifier, identity, account, &request_unbond_call()).await?;
    info!(
        "request_unbond submitted (provider-signed, ADR-036 §1); waiting for the finalized record"
    );
    let leaving = wait_for_record(verifier, account, timing, |bond| {
        bond.as_ref().is_some_and(|bond| bond.exiting)
    })
    .await?
    .ok_or(UnbondError::NotBonded)?;
    Ok(UnbondOutcome {
        stake: leaving.stake,
        available_at: u64::from(leaving.available_at.unwrap_or(u32::MAX)),
    })
}

/// Collects a bond that has finished leaving, and returns once the finalized
/// record is gone. One submission; the wait is bounded by `timing.finality_wait`.
/// Returns the stake released.
pub async fn withdraw_unbonded_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    timing: &SubmitTiming,
) -> Result<u64, UnbondError> {
    let bond = read_bond_record(verifier, account).await?;
    let head = verifier.finalized_head().await?.number;
    let stake = plan_withdraw(bond.as_ref(), head)?;
    submit_call(verifier, identity, account, &withdraw_unbonded_call()).await?;
    info!("withdraw_unbonded submitted (provider-signed, ADR-036 §1); waiting for the finalized record");
    wait_for_record(verifier, account, timing, |bond| bond.is_none()).await?;
    Ok(stake)
}

/// Polls the finalized bond record until `done` holds, or the wait is over.
/// A read that fails is logged and polled through: the wall clock is the bound.
async fn wait_for_record(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    timing: &SubmitTiming,
    done: impl Fn(&Option<ProviderBond>) -> bool,
) -> Result<Option<ProviderBond>, UnbondError> {
    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        match read_bond_record(verifier, account).await {
            Ok(bond) if done(&bond) => return Ok(bond),
            Ok(_) => {}
            Err(error) => warn!(%error, "finality wait: the bond record read failed; polling on"),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(UnbondError::Chain(ChainError::Timeout));
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active(stake: u64) -> ProviderBond {
        ProviderBond {
            stake,
            exiting: false,
            available_at: None,
        }
    }

    fn leaving(stake: u64, available_at: u32) -> ProviderBond {
        ProviderBond {
            stake,
            exiting: true,
            available_at: Some(available_at),
        }
    }

    #[test]
    fn the_calls_are_the_pallets_request_and_withdraw() {
        assert_eq!(
            request_unbond_call(),
            vec![PROVIDER_REGISTRY_PALLET_INDEX, 4]
        );
        assert_eq!(
            withdraw_unbonded_call(),
            vec![PROVIDER_REGISTRY_PALLET_INDEX, 5]
        );
    }

    #[test]
    fn a_request_needs_a_bond_that_is_not_already_leaving() {
        assert!(matches!(
            plan_request_unbond(None),
            Err(UnbondError::NotBonded)
        ));
        assert_eq!(plan_request_unbond(Some(&active(500))).unwrap(), 500);
        match plan_request_unbond(Some(&leaving(500, 1200))) {
            Err(UnbondError::AlreadyLeaving {
                stake,
                available_at,
            }) => assert_eq!((stake, available_at), (500, 1200)),
            other => panic!("a bond already leaving must be refused, got {other:?}"),
        }
    }

    #[test]
    fn a_withdrawal_needs_a_bond_that_is_leaving_and_past_its_block() {
        assert!(matches!(
            plan_withdraw(None, 10),
            Err(UnbondError::NotBonded)
        ));
        assert!(matches!(
            plan_withdraw(Some(&active(500)), 10),
            Err(UnbondError::NotLeaving { stake: 500 })
        ));
        match plan_withdraw(Some(&leaving(500, 1200)), 1100) {
            Err(UnbondError::NotYetCollectable {
                stake,
                available_at,
                head,
                blocks,
            }) => assert_eq!((stake, available_at, head, blocks), (500, 1200, 1100, 100)),
            other => panic!("a withdrawal before its block must be refused, got {other:?}"),
        }
        // At the block itself the stake is collectable, and the stake released is the bond's.
        assert_eq!(plan_withdraw(Some(&leaving(500, 1200)), 1200).unwrap(), 500);
        assert_eq!(plan_withdraw(Some(&leaving(500, 1200)), 1300).unwrap(), 500);
    }
}
