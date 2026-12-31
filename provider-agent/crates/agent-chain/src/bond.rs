//! ADR-044 Amendment 1 -- the Agent places its own bond.
//!
//! The gap this closes (Amendment 1's own words): ADR-036 §1 makes the
//! provider bond self-service -- `bond_stake` is `ensure_signed`, the bridge
//! must never front collateral, and `set_status(Active)` is refused
//! (`InsufficientBondForActive`) until `ProviderBonds[provider].stake >=
//! MinProviderStake` -- but no production code path ever called `bond_stake`,
//! so on a fresh chain every provider stayed `Verified` forever. This module
//! is the Agent half of the amendment: the `bond_stake` write, the
//! auto-bond loop, and the one-shot the operator (or the join retry) runs.
//!
//! **The rule, mapped (Amendment 1 rules 1-6):**
//!
//! 1. **Write set.** [`bond_stake_call`] encodes
//!    `pallet-provider-registry::bond_stake(amount)` (pallet index
//!    [`codec::PROVIDER_REGISTRY_PALLET_INDEX`], call index
//!    [`BOND_STAKE_CALL_INDEX`], `amount` as the fixed 8-byte little-endian
//!    u64 the pallet declares -- `BalanceOf<Runtime>` is a plain `u64`, no
//!    `#[codec(compact)]` on the argument). It rides the SAME submitter as
//!    the deploy confirmations ([`crate::submit::sign_and_submit`]:
//!    finalized nonce, genesis- and runtime-version-bound payload, the
//!    Agent's own identity key, the configured source's own channel; the
//!    era is that submitter's shared decision -- Immortal on main today --
//!    so any era change there applies to this call too). `unbond` and
//!    `withdraw_unbonded` stay OUT of the Agent's write set -- releasing
//!    collateral is an operator decision, never a daemon reflex (required
//!    test 6 pins this).
//! 2. **When and how much.** [`decide_bond`] is the pure decision over
//!    finalized state: bond only when the account is registered
//!    (`Providers[self]` exists -- `bond_stake` refuses otherwise), the bond
//!    is absent or below `MinProviderStake`, and the free balance covers the
//!    bond amount PLUS the ADR-046 §2 fee float. The amount is the
//!    operator-configured `chain.bond_amount` (default `MinProviderStake`,
//!    resolved by [`resolve_bond_amount`], which REFUSES anything below the
//!    minimum -- required test 4); a first bond places exactly that amount,
//!    a post-slash top-up places exactly `MinProviderStake - stake` (never
//!    more than configured, never a top-up beyond reaching `MinProviderStake`).
//!    A short balance yields [`BondError::Shortfall`] NAMING the missing
//!    amount -- the degraded state, reported on a bounded cadence, never
//!    silent (required test 3).
//! 3. **Two entry points, one submitter.** [`spawn_bond_loop`] is the
//!    automatic path (agent-cli wires it in `verify` and `pull` modes --
//!    the encryption-publication loop's exact shape: bounded 30 s cadence,
//!    loud logging, ends when the bond is satisfied); [`bond_once`] is the
//!    one-shot BOTH `agent-cli bond` (any mode, `off` included -- the
//!    operator's explicit action keeps `off`'s daemon promise: the daemon
//!    itself still builds no chain connection in `off` mode) and the join
//!    flow's bond retry (Amendment 1 rule 4) run through.
//! 4. **The join flow** lives in agent-cli (bond on the bond-reason
//!    `FailedPrecondition`, then a bounded join retry); the Control Plane's
//!    Reconciler (PR #303) completes activation without a new join. Nothing
//!    Control-Plane-side changes here.
//! 5. **Funding** is `deployments/scripts/fund-dev-providers.sh` (dev/E2E
//!    only, refuses any chain spec other than `openinfra-dev` /
//!    `openinfra-local`); no code in this module -- or any Control Plane
//!    path -- ever transfers funds to a provider.
//! 6. **Fees.** `bond_stake` is not a duty in ADR-046 §2's table, so it
//!    pays its fee like any signed call; rule 2's float covers it.
//!
//! **MinProviderStake on the Agent side: a build constant with a drift
//! guard.** [`MIN_PROVIDER_STAKE`] mirrors the runtime's
//! `MinProviderStake` the same way `EXPECTED_SPEC_VERSION` mirrors
//! `spec_version` (verifier.rs, issue #276's decision): a hand-maintained
//! build constant, NOT chain metadata and NOT config -- the Agent's call
//! encodings and storage layouts are valid for exactly one runtime, and an
//! operator-editable minimum would be a defence bypass, not a setting. The
//! drift test below parses `blockchain/runtime/src/lib.rs` and fails the
//! build when the constant falls behind (the Rust mirror of control-plane's
//! `minProviderStake` drift discipline from #303).
//!
//! **Bond shortfall vs #298's FloatState (named dependency).** PR #298 (in
//! review) adds `agent_core::float::FloatState` + an agent-cli monitor for
//! ADR-046 §2's operational float -- the free balance that prices block
//! space. This module's shortfall report is the SAME ADR-046 §2 rule
//! (named, bounded cadence, never silent) applied to the BOND decision, and
//! is deliberately standalone until #298's shape settles: after it merges,
//! the two reports should be unified (one monitor, one degraded-state
//! surface). `chain.bond_fee_float` and #298's `chain.float_threshold` are
//! likewise deliberately separate fields for now.
//!
//! **Owner directive 2026-12-09 -- no re-bond after operator release.**
//! « il ne doit pas redéposer la caution après la sortie de l'opérateur »:
//! `unbond`/`withdraw_unbonded` are operator decisions (Amendment 1 rule 1)
//! and the daemon must not override one with an automatic re-bond. Rule 2's
//! literal text ("it has no bond, or its bond is below MinProviderStake")
//! would re-bond ANY released bond -- the directive REFINES it: the Agent
//! distinguishes "never bonded / fresh chain" (auto-bond OK) from "a bond
//! satisfying `MinProviderStake` was observed at least once and is now
//! gone" (NO automatic re-bond -- the named degraded state
//! [`BondPlan::ReleasedAfterSatisfaction`], and only an explicit
//! `agent-cli bond` / the join flow's explicit bond step re-places). The
//! marker is this Agent's own durable memory
//! ([`agent_core::local_state::LocalState::bond_satisfied_observed`], sled,
//! survives restarts) because the chain carries NO trace of a withdrawn
//! bond (the pallet removes the record) -- finalized storage alone cannot
//! tell the two "no bond" states apart. Semantics chosen: the BROADER one
//! (a satisfied bond observed at least once, whoever placed it -- the
//! directive says "after the OPERATOR's release", without qualifying who
//! placed the bond; a marker that only covered Agent-placed bonds would
//! leave operator-placed-then-released bonds re-bondable). A slash is NOT
//! a release: a bond present but below the minimum (post-slash) is still
//! topped up (the directive is about the operator's sortie, not the
//! protocol's penalty). The accepted ADR text may need an amendment line
//! for this refinement -- the owner's decision (docs/adr/ untouched here).
//!
//! **Named residuals (honest, bounded):**
//!
//! - **Cross-process double-bond window.** The daemon's loop and a
//!   concurrent `agent-cli bond` / join-retry bond are two processes signing
//!   for one account, each with its own submission ledger. [`bond_once`]
//!   therefore sends nothing while the account's next nonce is above its
//!   finalized one: the transaction on its way may be a bond_stake. What is
//!   left is the moment between that read and the signature's own nonce
//!   read, and a node that answers with a nonce that leaves its pool out.
//!   Both are recoverable (the over-reservation is visible in
//!   `ProviderBonds` and releasable by the operator's own client; the Agent
//!   itself never unbonds). Full elimination needs an idempotent bond call
//!   (chain-side, out of this amendment's scope).
//! - **Post-slash re-bond needs the loop alive.** The loop ends once the
//!   bond is satisfied (the publish loop's shape); a later slash dropping
//!   the stake below the minimum is recovered by a restart, a join retry,
//!   or `agent-cli bond` -- not by a still-running loop. Slashing is rare
//!   (ADR-036) and the recovery paths are all loud.
//! - **An `Exiting` bond is operator territory.** The pallet refuses a
//!   top-up while the bond is `Exiting` (`AlreadyExiting`), so the loop
//!   names that state and waits. Once the operator's unbonding completes and
//!   the record is removed, the durable marker decides (owner directive
//!   2026-12-09): a bond that had satisfied the minimum is NOT
//!   auto-re-bonded -- the loop reports `ReleasedAfterSatisfaction` and only
//!   an explicit `agent-cli bond` re-places.
//! - **The marker is this Agent's memory, not the chain's.** A release
//!   completing entirely outside every observation window of this Agent
//!   (the bond satisfied and withdrawn while no Agent process of this
//!   provider ran, and no explicit `agent-cli bond`/join placed it through
//!   this Agent's state) leaves no marker -- finalized storage cannot
//!   distinguish it from a fresh chain, and a later daemon would auto-bond
//!   it. The UnbondingPeriod (28,800 blocks ≈ 1 day at 3 s blocks) makes the
//!   in-life race impossible (the loop's 30 s cadence observes the satisfied
//!   state long before any release can complete); the residual is the
//!   daemon-down-whole-window case only, and an operator wiping the state
//!   directory is the one deliberate reset (documented on the marker API).
//! - **The readiness gate comes first.** [`bond_once`] signs only for the
//!   runtime this build knows and from a fresh, synchronized view. The
//!   signature binds the versions the chain reports, so `CheckSpecVersion`
//!   alone would accept a call built for another runtime.

use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use agent_core::local_state::LocalStateError;
use tracing::{info, warn};

use crate::codec::{self, CodecError};
use crate::submit::{sign_and_submit_noting, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// ADR-036 §1/§3's minimum bonded stake, mirrored from the runtime's
/// `MinProviderStake` (blockchain/runtime/src/lib.rs) as a BUILD CONSTANT --
/// the same discipline as [`crate::verifier::EXPECTED_SPEC_VERSION`]
/// (issue #276 item 1): the Agent's call encodings and storage layouts are
/// valid for exactly one runtime, so this is not config. The drift test
/// below fails the build when the runtime's constant moves and this one does
/// not; the runtime's own gate remains authoritative (a stale mirror here
/// can only make the Agent's decision conservative or name a stale number).
pub const MIN_PROVIDER_STAKE: u64 = 1_000;

/// `bond_stake`'s `call_index` in `pallet-provider-registry` (the pallet's
/// call ordering: register_provider 0, set_status 1, register_provider_for
/// 2, bond_stake 3, request_unbond 4, withdraw_unbonded 5, set_encryption_key
/// 6). Pinned by [`bond_stake_call`'s golden-byte test] and by the
/// pallet-source drift test below; guarded at runtime by the same exact-match
/// version gate as the other call indices -- a runtime upgrade that reorders
/// calls changes `spec_version` and is refused before any call is encoded
/// against it.
pub const BOND_STAKE_CALL_INDEX: u8 = 3;

/// Builds the `bond_stake(amount)` call bytes: pallet index ++ call index ++
/// `amount` as the fixed 8-byte little-endian u64. The pallet's argument is
/// `BalanceOf<Runtime>` = `u64` with NO `#[codec(compact)]` (unlike
/// pallet-balances' own `transfer` amount, which IS compact -- the Go
/// bridge's `encodeTransferAllowDeathCall` documents that distinction), so
/// the fixed-width encoding applies here exactly as it does for
/// `confirm_deployed_by_provider`'s lease_id.
pub fn bond_stake_call(amount: u64) -> Vec<u8> {
    let mut call = Vec::with_capacity(10);
    call.push(codec::PROVIDER_REGISTRY_PALLET_INDEX);
    call.push(BOND_STAKE_CALL_INDEX);
    call.extend_from_slice(&amount.to_le_bytes());
    call
}

// ---------------------------------------------------------------------------
// Finalized-state reads (the three facts rule 2's conditions need)
// ---------------------------------------------------------------------------

/// `pallet-provider-registry`'s runtime pallet name in storage keys, for the
/// two maps below (the constant itself lives in codec.rs).
const PROVIDER_REGISTRY_PALLET: &str = codec::PROVIDER_REGISTRY_PALLET_NAME;

/// `pallet-provider-registry::Providers[account]` -- the registration map.
/// The Agent only needs EXISTENCE (`bond_stake` requires
/// `Providers::contains_key`; the value's owner/public_key/status are the
/// Control Plane's business), so this is a point read whose `None` IS the
/// "not registered" answer.
pub fn providers_storage_key(account: &[u8; 32]) -> Vec<u8> {
    codec::map_storage_key(PROVIDER_REGISTRY_PALLET, "Providers", account)
}

/// `pallet-provider-registry::ProviderBonds[account]` -- ADR-036 §1's bond
/// map. Value: `BondRecord<Balance, BlockNumber>` = `stake` (u64 LE, the
/// runtime's `Balance` is u64, fixed-width) ++ `status` (`BondStatus` enum:
/// one discriminant byte, `Active` = 0; `Exiting` = 1 followed by the
/// `available_at` block number, u32 LE -- the runtime's BlockNumber). The
/// Go bridge's `finalizedProviderBond` (#303) parses the same shape from the
/// other side; this decoder is the Agent's mirror of it.
pub fn provider_bonds_storage_key(account: &[u8; 32]) -> Vec<u8> {
    codec::map_storage_key(PROVIDER_REGISTRY_PALLET, "ProviderBonds", account)
}

/// A decoded `ProviderBonds[account]` record. `exiting` + `available_at`
/// carry the `BondStatus::Exiting` variant; the decision only branches on
/// them to avoid a top-up the pallet would refuse (`AlreadyExiting`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderBond {
    pub stake: u64,
    pub exiting: bool,
    pub available_at: Option<u32>,
}

/// Minimum decoded size: stake (8) + the status discriminant (1). An
/// `Exiting` record is 13 bytes (stake + discriminant + the u32
/// `available_at`).
const PROVIDER_BOND_MIN_LEN: usize = 9;
const PROVIDER_BOND_EXITING_LEN: usize = 13;

/// Decodes a finalized `ProviderBonds` value. Refuses (fail-closed, the
/// codec's rule) any input shorter than the 9-byte minimum, any unknown
/// status discriminant, or an `Exiting` record that is not exactly 13 bytes
/// -- a mis-decoded bond would mis-decide the amendment's central condition.
pub fn decode_provider_bond(bytes: &[u8]) -> Result<ProviderBond, CodecError> {
    if bytes.len() < PROVIDER_BOND_MIN_LEN {
        return Err(CodecError::InvalidFormat(format!(
            "ProviderBonds value is {} bytes, expected at least {PROVIDER_BOND_MIN_LEN} \
             (stake u64 + BondStatus discriminant)",
            bytes.len()
        )));
    }
    let mut stake_bytes = [0u8; 8];
    stake_bytes.copy_from_slice(&bytes[..8]);
    let stake = u64::from_le_bytes(stake_bytes);
    match bytes[8] {
        0 => Ok(ProviderBond {
            stake,
            exiting: false,
            available_at: None,
        }),
        1 => {
            if bytes.len() != PROVIDER_BOND_EXITING_LEN {
                return Err(CodecError::InvalidFormat(format!(
                    "ProviderBonds Exiting record is {} bytes, expected exactly \
                     {PROVIDER_BOND_EXITING_LEN} (stake + discriminant + u32 available_at)",
                    bytes.len()
                )));
            }
            let mut available_at = [0u8; 4];
            available_at.copy_from_slice(&bytes[9..13]);
            Ok(ProviderBond {
                stake,
                exiting: true,
                available_at: Some(u32::from_le_bytes(available_at)),
            })
        }
        other => Err(CodecError::InvalidFormat(format!(
            "BondStatus discriminant {other} outside 0..=1: runtime layout drift?"
        ))),
    }
}

/// `frame_system::Account[account]` -- the storage key of the account entry
/// that carries this runtime's balance data. The runtime wires
/// `pallet_balances::Config::AccountStore = System`
/// (blockchain/runtime/src/lib.rs), so the balances `AccountData` lives
/// INSIDE frame_system's account record, under the `System` prefix -- NOT
/// under a `Balances`-prefixed map (which this runtime never writes). The
/// value's SCALE layout is `frame_system::AccountInfo`: `nonce` (u32 LE --
/// the runtime's Index) ++ `consumers`/`providers`/`sufficients` (RefCount,
/// a plain u32 each in frame-system 48) ++ `data` (the
/// `pallet_balances::AccountData<u64>`: free, reserved, frozen, flags). The
/// `free` balance therefore sits at byte offset 16. Verified empirically
/// against the live dev chain's sudo account (56 bytes, nonce at 0, free =
/// the 1,000,000 genesis balance at 16) and cross-checked against the Go
/// bridge's live-proven nonce read (`finalizedAccountNonce` parses the u32
/// at offset 0 of the same key). PR #298's float monitor (in review) reads
/// a `Balances`-prefixed key -- that map does not exist on this runtime, so
/// its reads would always come back empty; named in this PR's body as
/// coordination for that review.
pub fn account_storage_key(account: &[u8; 32]) -> Vec<u8> {
    codec::map_storage_key("System", "Account", account)
}

/// Decodes the `free` balance out of a `frame_system::Account` value: the
/// `AccountInfo` prefix is `nonce` (u32) + three `RefCount` u32s = 16 bytes,
/// then `AccountData`'s `free` (u64 LE) -- so `free` is at byte offset 16.
/// A value shorter than offset 16 + 8 is a malformed read, refused loudly --
/// never decoded as zero. A missing storage entry is a zero balance (the
/// `ValueQuery` semantic), handled by the caller, not here.
pub fn decode_account_free_balance(value: &[u8]) -> Result<u64, CodecError> {
    const FREE_OFFSET: usize = 16; // nonce(4) + consumers(4) + providers(4) + sufficients(4)
    if value.len() < FREE_OFFSET + 8 {
        return Err(CodecError::InvalidFormat(format!(
            "frame_system Account value is {} bytes, expected at least {} \
             (nonce + 3 RefCounts + AccountData.free)",
            value.len(),
            FREE_OFFSET + 8
        )));
    }
    let mut free = [0u8; 8];
    free.copy_from_slice(&value[FREE_OFFSET..FREE_OFFSET + 8]);
    Ok(u64::from_le_bytes(free))
}

/// The signing key's next nonce and its finalized nonce, when they differ: a transaction it signed is
/// in the pool, or in a block that is not final yet.
async fn in_flight_nonces(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
) -> Result<Option<(u64, u64)>, ChainError> {
    let signer = crate::submit::signing_account(identity, account).await?;
    let next = verifier.account_nonce(&signer).await?;
    // `nonce` (u32) comes first in a frame_system Account value; an absent entry has nonce 0.
    let finalized = match verifier
        .read_storage_finalized(&account_storage_key(&signer))
        .await?
    {
        None => 0,
        Some(value) => match value.first_chunk::<4>() {
            Some(nonce) => u64::from(u32::from_le_bytes(*nonce)),
            None => {
                return Err(ChainError::Decode(CodecError::InvalidFormat(
                    "frame_system Account value is shorter than its nonce".into(),
                )));
            }
        },
    };
    Ok((next > finalized).then_some((next, finalized)))
}

/// Reads the three finalized facts rule 2 decides on: registration
/// (`Providers[self]` exists), the bond (`ProviderBonds[self]`), and the free
/// balance (`Account[self].free`, zero when the entry is absent -- the
/// `ValueQuery` semantic).
async fn read_bond_facts(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
) -> Result<(bool, Option<ProviderBond>, u64), ChainError> {
    let registered = verifier
        .read_storage_finalized(&providers_storage_key(account))
        .await?
        .is_some();
    let bond = verifier
        .read_storage_finalized(&provider_bonds_storage_key(account))
        .await?
        .as_deref()
        .map(decode_provider_bond)
        .transpose()
        .map_err(ChainError::Decode)?;
    let free = match verifier
        .read_storage_finalized(&account_storage_key(account))
        .await?
    {
        None => 0,
        Some(value) => decode_account_free_balance(&value).map_err(ChainError::Decode)?,
    };
    Ok((registered, bond, free))
}

// ---------------------------------------------------------------------------
// The decision (rule 2, as a pure function -- required tests 1-3's brain)
// ---------------------------------------------------------------------------

/// What [`decide_bond`] concluded from the finalized facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BondPlan {
    /// Submit `bond_stake(amount)`: a first bond of the configured amount,
    /// or a post-slash top-up of exactly `MinProviderStake - stake`.
    Submit { amount: u64 },
    /// The bond already satisfies ADR-036 §1's gate (stake >=
    /// MinProviderStake): nothing to submit (required test 2).
    AlreadyBonded { stake: u64 },
    /// `Providers[self]` is absent: `bond_stake` refuses an unregistered
    /// account (`ProviderNotFound`). The join flow registers; the loop waits.
    NotRegistered,
    /// The free balance covers less than bond + fee float: the DEGRADED
    /// state -- `missing` is the exact amount named in the report (required
    /// test 3). Never a submission.
    Shortfall {
        free: u64,
        needed: u64,
        missing: u64,
    },
    /// The bond record exists but is `Exiting`: the pallet refuses a top-up
    /// (`AlreadyExiting`). The Agent never unbonds and will not fight the
    /// operator's exit; the loop names this and waits for the record to be
    /// removed (after which rule 2 applies again).
    Unbonding { stake: u64 },
    /// Owner directive 2026-12-09 (ADR-044 Amendment 1): a bond satisfying
    /// `MinProviderStake` was observed at least once (the durable marker in
    /// [`agent_core::local_state::LocalState::bond_satisfied_observed`]) and
    /// the bond record is now ABSENT -- the operator released it
    /// (`request_unbond`/`withdraw_unbonded`, Amendment 1 rule 1: releasing
    /// collateral is an operator decision). The Agent NEVER re-places it
    /// automatically; the named degraded state reports it and only an
    /// explicit `agent-cli bond` (or the join flow's explicit bond step)
    /// re-places. This is the second "no bond" state the finalized chain
    /// alone cannot distinguish from a fresh chain -- the marker is this
    /// Agent's durable memory of the difference.
    ReleasedAfterSatisfaction,
}

/// Whether a bond placement respects the durable "satisfied bond observed"
/// marker (owner directive 2026-12-09: « il ne doit pas redéposer la caution
/// après la sortie de l'opérateur »).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleasePolicy {
    /// The daemon's AUTOMATIC path ([`spawn_bond_loop`]): a satisfied bond
    /// observed before and now absent blocks re-placement
    /// ([`BondPlan::ReleasedAfterSatisfaction`]). `satisfied_bond_observed`
    /// carries the durable marker read from
    /// [`agent_core::local_state::LocalState::bond_satisfied_observed`].
    Guarded { satisfied_bond_observed: bool },
    /// An EXPLICIT operator action (`agent-cli bond`, the join flow's bond
    /// step): places regardless of the marker -- re-placing a released bond
    /// is exactly the operator's sanctioned decision (rule 1 covers the
    /// release; an explicit re-place is the operator deciding again).
    Explicit,
}

/// Rule 2's decision as a pure function over the finalized facts (+ the
/// durable release marker):
///
/// - not registered -> [`BondPlan::NotRegistered`];
/// - owner directive 2026-12-09: a satisfied bond observed before
///   (`bond_satisfied_observed`) and the record now absent (released by the
///   operator) -> [`BondPlan::ReleasedAfterSatisfaction`], NEVER a
///   submission. Checked before the balance rules: a released bond is not a
///   funding problem, it is an operator decision the daemon must not
///   override. A bond PRESENT but below the minimum (a slash) is NOT a
///   release -- the top-up path below still applies (the directive is about
///   the operator's sortie, not the protocol's penalty);
/// - bond present and `stake >= min_stake` -> [`BondPlan::AlreadyBonded`]
///   (the CP's own gate -- `finalizedProviderBond`, #303 -- compares exactly
///   this, regardless of the bond's status);
/// - bond present and `Exiting` -> [`BondPlan::Unbonding`] (the pallet would
///   refuse; checked BEFORE the stake comparison so an exiting record is
///   never topped up even if its stake is already at the minimum -- the
///   status comparison order mirrors the pallet's own `AlreadyExiting`
///   guard);
/// - bond absent or below `min_stake`, free balance < amount + fee float ->
///   [`BondPlan::Shortfall`] naming `missing`;
/// - otherwise -> [`BondPlan::Submit`]: a first bond of `bond_amount`, or a
///   top-up of exactly `min_stake - stake` (Amendment 1 rule 2: never more
///   than configured -- `min_stake - stake <= min_stake <= bond_amount` --
///   and never a top-up beyond reaching `MinProviderStake`).
pub fn decide_bond(
    registered: bool,
    bond: Option<&ProviderBond>,
    free: u64,
    bond_amount: u64,
    fee_float: u64,
    min_stake: u64,
    bond_satisfied_observed: bool,
) -> BondPlan {
    if !registered {
        return BondPlan::NotRegistered;
    }
    // Owner directive 2026-12-09: released-after-satisfied is NEVER
    // re-placed automatically. `bond` absent + the durable marker = the
    // operator released a bond that had satisfied the minimum.
    if bond_satisfied_observed && bond.is_none() {
        return BondPlan::ReleasedAfterSatisfaction;
    }
    if let Some(bond) = bond {
        if bond.exiting {
            return BondPlan::Unbonding { stake: bond.stake };
        }
        if bond.stake >= min_stake {
            return BondPlan::AlreadyBonded { stake: bond.stake };
        }
    }
    // The amount this Agent would place: a first bond of the configured
    // amount, or the exact top-up that reaches MinProviderStake.
    let amount = match bond {
        None => bond_amount,
        Some(bond) => min_stake.saturating_sub(bond.stake),
    };
    let needed = amount.saturating_add(fee_float);
    if free < needed {
        return BondPlan::Shortfall {
            free,
            needed,
            missing: needed.saturating_sub(free),
        };
    }
    BondPlan::Submit { amount }
}

// ---------------------------------------------------------------------------
// The one-shot (rule 3's shared entry point: agent-cli bond + the join retry)
// ---------------------------------------------------------------------------

/// Why [`bond_once`] did not place a bond. Every variant is a loud, named
/// report -- the degraded states Amendment 1 rule 2 requires -- never a
/// silent pass.
#[derive(Debug, thiserror::Error)]
pub enum BondError {
    #[error("this account is not a registered provider on chain (Providers[self] is absent); \
             bond_stake requires registration -- run the join flow first (ADR-044 Amendment 1 rule 2)")]
    NotRegistered,
    #[error(
        "bond shortfall (DEGRADED): free balance {free} does not cover the bond {needed} \
             (bond amount + ADR-046 §2 fee float); missing {missing} -- fund the account and \
             retry (dev: deployments/scripts/fund-dev-providers.sh)"
    )]
    Shortfall {
        free: u64,
        needed: u64,
        missing: u64,
    },
    #[error("the bond record is Exiting (stake {stake}); the Agent never unbonds and will not \
             top up an exiting bond (the pallet refuses AlreadyExiting) -- operator action required")]
    Unbonding { stake: u64 },
    #[error(
        "bond released after being satisfied -- automatic re-bond disabled; explicit \
         `agent-cli bond` re-places it (owner directive 2026-12-09, ADR-044 Amendment 1 \
         rule 1: releasing collateral is an operator decision)"
    )]
    ReleasedAfterSatisfaction,
    /// A bond_stake was submitted and has not shown in finalized state yet.
    /// Sending another now could add a second stake amount, so the caller
    /// waits until the chain can no longer include the first.
    #[error(
        "a bond_stake sent earlier has not shown in finalized state yet; not sent again before \
         block {until_block} is finalized (now {finalized}) -- the earlier one may still be included"
    )]
    SubmissionPending { until_block: u64, finalized: u64 },
    #[error(transparent)]
    Chain(#[from] ChainError),
}

/// What [`bond_once`] achieved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BondOutcome {
    /// `bond_stake(amount)` was submitted AND the effect was re-read from
    /// verified finalized state: the bond record now carries at least
    /// `stake`.
    Bonded { requested: u64, stake: u64 },
    /// The finalized bond already satisfied the gate; nothing was submitted.
    AlreadyBonded { stake: u64 },
}

/// The one-shot bond (Amendment 1 rule 3): read the finalized facts, decide
/// (rule 2 + the durable release marker per `release_policy`), and -- only
/// when the decision is `Submit` -- sign and submit `bond_stake(amount)`
/// through the shared provider-signed path, then wait (bounded,
/// [`SubmitTiming`]) for the effect to appear in verified finalized state.
/// The relay's acknowledgement is never the evidence (design §4.4's rule,
/// unchanged): a timeout is an error, and the effect may still land --
/// every caller's retry is safe because the decision re-reads the bond
/// FIRST (an already-landed bond is `AlreadyBonded`, never a second
/// submission).
///
/// `release_policy` (owner directive 2026-12-09): the daemon's automatic
/// path passes [`ReleasePolicy::Guarded`] (a released-after-satisfied bond
/// is never re-placed automatically); the explicit operator actions
/// (`agent-cli bond`, the join flow's bond step) pass
/// [`ReleasePolicy::Explicit`] (re-placing after a release is the
/// operator's sanctioned decision).
///
/// One submission attempt per call; the caller owns the retry cadence (the
/// loop's 30 s tick, the join retry's bounded backoff, the operator's
/// re-run).
pub async fn bond_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    bond_amount: u64,
    fee_float: u64,
    timing: &SubmitTiming,
    release_policy: ReleasePolicy,
) -> Result<BondOutcome, BondError> {
    verifier.readiness().await?;
    // Read BEFORE the bond record: when nothing of this account's is on its way, the record read after
    // it shows every bond_stake sent so far, whichever process sent it.
    let in_flight = in_flight_nonces(verifier, identity, account).await?;
    // An earlier bond_stake that may still be on its way, and the finalized
    // block read BEFORE the bond record: once that block is past the earlier
    // extrinsic's era, the record read after it shows the bond if it was ever
    // included. A clock could not tell: finality may stand still for hours.
    let held = match verifier
        .submit_ledger()
        .and_then(|ledger| ledger.bond_held_until(account))
    {
        Some(until_block) => {
            let finalized = verifier.finalized_head().await?.number;
            (finalized < until_block).then_some((until_block, finalized))
        }
        None => None,
    };
    let (registered, bond, free) = read_bond_facts(verifier, account).await?;
    let bond_satisfied_observed = match release_policy {
        ReleasePolicy::Guarded {
            satisfied_bond_observed,
        } => satisfied_bond_observed,
        // An explicit operator action never respects the marker: re-placing
        // a released bond IS the operator's decision (rule 1's flip side).
        ReleasePolicy::Explicit => false,
    };
    let plan = decide_bond(
        registered,
        bond.as_ref(),
        free,
        bond_amount,
        fee_float,
        MIN_PROVIDER_STAKE,
        bond_satisfied_observed,
    );
    let amount = match plan {
        BondPlan::AlreadyBonded { stake } => {
            if let Some(ledger) = verifier.submit_ledger() {
                ledger.forget_bond_submission(account);
            }
            return Ok(BondOutcome::AlreadyBonded { stake });
        }
        BondPlan::NotRegistered => return Err(BondError::NotRegistered),
        BondPlan::Shortfall {
            free,
            needed,
            missing,
        } => {
            return Err(BondError::Shortfall {
                free,
                needed,
                missing,
            });
        }
        BondPlan::Unbonding { stake } => return Err(BondError::Unbonding { stake }),
        BondPlan::ReleasedAfterSatisfaction => {
            return Err(BondError::ReleasedAfterSatisfaction);
        }
        BondPlan::Submit { amount } => amount,
    };

    // The stake the finalized bond must reach for this submission to count
    // as landed: a first bond reaches `amount` (>= MinProviderStake by
    // resolve_bond_amount's contract); a top-up reaches pre-stake + amount
    // (= MinProviderStake by decide_bond's construction).
    let target = bond
        .as_ref()
        .map_or(amount, |bond| bond.stake.saturating_add(amount));

    // A bond_stake sent earlier and not yet visible holds this one back: the
    // earlier one may still be included, and a second would add its amount to
    // the stake (finality lag, not a failed submission, is the case here).
    if let Some((until_block, finalized)) = held {
        return Err(BondError::SubmissionPending {
            until_block,
            finalized,
        });
    }

    // Another process signing for this account (`agent-cli bond` beside the daemon, or an Agent that was
    // restarted) keeps its own ledger. Only the chain shows its transaction.
    if let Some((next, finalized)) = in_flight {
        return Err(BondError::Chain(ChainError::NotSynced(format!(
            "a transaction of this account is not final yet (next nonce {next}, finalized nonce \
             {finalized}); no bond_stake is sent before it is, because it may be one"
        ))));
    }

    sign_and_submit_noting(
        verifier,
        identity,
        account,
        &bond_stake_call(amount),
        &|until_block| {
            if let Some(ledger) = verifier.submit_ledger() {
                ledger.hold_bond_until(account, until_block);
            }
        },
    )
    .await
    .map_err(BondError::Chain)?;
    info!(
        amount,
        target,
        "bond_stake submitted (provider-signed, ADR-044 Amendment 1 rule 1); \
         waiting for the finalized bond record -- the relay's acknowledgement is never \
         the evidence"
    );

    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        // Read failures during the wait are logged and polled through (the
        // confirmation worker's shape): a transient chain hiccup must not
        // abandon a submitted extrinsic -- the bound is the wall clock.
        match verifier
            .read_storage_finalized(&provider_bonds_storage_key(account))
            .await
        {
            Ok(Some(bytes)) => match decode_provider_bond(&bytes) {
                Ok(bond) if bond.stake >= target => {
                    info!(
                        requested = amount,
                        stake = bond.stake,
                        "bond landed on chain (ProviderBonds re-read from verified finalized \
                         state); the Control Plane can now activate this provider (ADR-036 §1)"
                    );
                    return Ok(BondOutcome::Bonded {
                        requested: amount,
                        stake: bond.stake,
                    });
                }
                Ok(_) => {}
                Err(error) => warn!(
                    %error,
                    "bond finality wait: the bond record decode failed; polling on"
                ),
            },
            Ok(None) => {}
            Err(error) => warn!(
                %error,
                "bond finality wait: the bond record read failed; polling on"
            ),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(BondError::Chain(ChainError::Timeout));
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

// ---------------------------------------------------------------------------
// The automatic loop (rule 3's verify/pull path; required test 3's cadence)
// ---------------------------------------------------------------------------

/// The loop's reading cadence: 30 s, the encryption-publication loop's exact
/// shape (bounded cadence -- a fixed interval, never an unbounded backoff;
/// Amendment 1 rule 2's "retries on a bounded cadence"). One finalized
/// storage read triple per tick on the source's own channel: trivial load.
pub const BOND_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// One [`bond_tick`] outcome, the loop's vocabulary. Mirrors [`BondError`]/
/// [`BondOutcome`] but never carries a `ChainError` payload the loop must
/// log verbosely -- `Failed` does.
#[derive(Debug)]
pub enum BondTick {
    Bonded {
        requested: u64,
        stake: u64,
    },
    AlreadyBonded {
        stake: u64,
    },
    NotRegistered,
    Shortfall {
        free: u64,
        needed: u64,
        missing: u64,
    },
    Unbonding {
        stake: u64,
    },
    /// Owner directive 2026-12-09: the bond was released by the operator
    /// after having satisfied the minimum -- the named degraded state. The
    /// loop NEVER re-submits in this state; only an explicit `agent-cli
    /// bond` re-places.
    ReleasedAfterSatisfaction,
    /// A bond_stake is in flight (not yet visible); nothing was sent this tick.
    SubmissionPending {
        until_block: u64,
        finalized: u64,
    },
    Failed(ChainError),
    /// The local state could not say whether a satisfied bond was ever seen
    /// on this chain. Nothing was signed; the next tick reads again.
    MarkerUnreadable(LocalStateError),
    /// The finalized bond satisfies the minimum, but the marker that says so
    /// is not on disk yet. The loop goes on until it is.
    MarkerNotRecorded {
        stake: u64,
        error: LocalStateError,
    },
}

/// The durable memory of a satisfied bond, as the automatic path uses it.
/// [`LocalState`](agent_core::local_state::LocalState) is the real one.
pub trait BondMemory: Send + Sync {
    /// Whether a satisfied bond was seen on this chain.
    fn satisfied_observed(&self, genesis: &[u8; 32]) -> Result<bool, LocalStateError>;
    /// Whether the marker without a genesis (issue #355) is present.
    fn legacy_marker_present(&self) -> Result<bool, LocalStateError>;
    /// Records durably that a satisfied bond was seen on this chain.
    fn record_satisfied(&self, genesis: &[u8; 32]) -> Result<(), LocalStateError>;
}

impl BondMemory for agent_core::local_state::LocalState {
    fn satisfied_observed(&self, genesis: &[u8; 32]) -> Result<bool, LocalStateError> {
        self.bond_satisfied_observed(genesis)
    }

    fn legacy_marker_present(&self) -> Result<bool, LocalStateError> {
        self.legacy_bond_satisfied_marker_present()
    }

    fn record_satisfied(&self, genesis: &[u8; 32]) -> Result<(), LocalStateError> {
        self.record_bond_satisfied_observed(genesis)
    }
}

/// The loop's own view of the memory: a satisfied bond this process has seen
/// stays seen while its marker cannot be written, so a release during that
/// time is still respected. Each later read tries the write again.
struct LoopMemory<M> {
    durable: M,
    unwritten: std::sync::Mutex<Option<[u8; 32]>>,
}

impl<M: BondMemory> LoopMemory<M> {
    fn new(durable: M) -> Self {
        Self {
            durable,
            unwritten: std::sync::Mutex::new(None),
        }
    }

    fn unwritten(&self) -> std::sync::MutexGuard<'_, Option<[u8; 32]>> {
        self.unwritten
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl<M: BondMemory> BondMemory for LoopMemory<M> {
    fn satisfied_observed(&self, genesis: &[u8; 32]) -> Result<bool, LocalStateError> {
        let seen_here = *self.unwritten() == Some(*genesis);
        if seen_here {
            // The answer is known, whatever this write returns.
            if let Err(error) = self.record_satisfied(genesis) {
                warn!(%error, "the bond-satisfied marker still cannot be written");
            }
            return Ok(true);
        }
        self.durable.satisfied_observed(genesis)
    }

    fn legacy_marker_present(&self) -> Result<bool, LocalStateError> {
        self.durable.legacy_marker_present()
    }

    fn record_satisfied(&self, genesis: &[u8; 32]) -> Result<(), LocalStateError> {
        let result = self.durable.record_satisfied(genesis);
        *self.unwritten() = result.is_err().then_some(*genesis);
        result
    }
}

impl<M: BondMemory + ?Sized> BondMemory for Arc<M> {
    fn satisfied_observed(&self, genesis: &[u8; 32]) -> Result<bool, LocalStateError> {
        (**self).satisfied_observed(genesis)
    }

    fn legacy_marker_present(&self) -> Result<bool, LocalStateError> {
        (**self).legacy_marker_present()
    }

    fn record_satisfied(&self, genesis: &[u8; 32]) -> Result<(), LocalStateError> {
        (**self).record_satisfied(genesis)
    }
}

/// One loop iteration: [`bond_once`] mapped onto the loop's vocabulary. The
/// loop body is a pure function of the chain state, so required test 3's
/// "bounded retries" is testable without wall-clock: shortfall ticks repeat,
/// the cadence bounds them, and the moment the balance covers bond + float
/// the next tick submits exactly once.
///
/// `release_policy` carries the durable-marker decision (owner directive
/// 2026-12-09): the automatic loop passes [`ReleasePolicy::Guarded`]; a
/// released-after-satisfied bond yields [`BondTick::ReleasedAfterSatisfaction`]
/// and NEVER a submission.
pub async fn bond_tick(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    bond_amount: u64,
    fee_float: u64,
    timing: &SubmitTiming,
    release_policy: ReleasePolicy,
) -> BondTick {
    match bond_once(
        verifier,
        identity,
        account,
        bond_amount,
        fee_float,
        timing,
        release_policy,
    )
    .await
    {
        Ok(BondOutcome::Bonded { requested, stake }) => BondTick::Bonded { requested, stake },
        Ok(BondOutcome::AlreadyBonded { stake }) => BondTick::AlreadyBonded { stake },
        Err(BondError::NotRegistered) => BondTick::NotRegistered,
        Err(BondError::Shortfall {
            free,
            needed,
            missing,
        }) => BondTick::Shortfall {
            free,
            needed,
            missing,
        },
        Err(BondError::Unbonding { stake }) => BondTick::Unbonding { stake },
        Err(BondError::ReleasedAfterSatisfaction) => BondTick::ReleasedAfterSatisfaction,
        Err(BondError::SubmissionPending {
            until_block,
            finalized,
        }) => BondTick::SubmissionPending {
            until_block,
            finalized,
        },
        Err(BondError::Chain(error)) => BondTick::Failed(error),
    }
}

/// One AUTOMATIC-loop iteration with the durable release marker (owner
/// directive 2026-12-09): reads [`LocalState::bond_satisfied_observed`],
/// ticks with [`ReleasePolicy::Guarded`], and -- whenever the outcome
/// observes a bond satisfying `MinProviderStake` (a placement that landed
/// or an existing satisfied bond) -- records the marker durably, so a
/// LATER release is never auto-re-bonded even across a daemon restart.
///
/// The automatic path signs only when it knows that no satisfied bond was
/// released: an unread genesis, marker or legacy marker ends the tick before
/// anything is signed, with the reason, and the next tick reads again. An
/// explicit `agent-cli bond` stays possible, whatever the local state says.
/// A marker that could not be written is [`BondTick::MarkerNotRecorded`], and
/// the loop goes on until it is written.
pub async fn bond_auto_tick(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    bond_amount: u64,
    fee_float: u64,
    timing: &SubmitTiming,
    memory: &dyn BondMemory,
) -> BondTick {
    // The marker is keyed by the chain's genesis (issue #331): a marker from
    // another chain never speaks for this one. The signing step reads the
    // genesis again by itself, so an unread one must end the tick here: no
    // genesis means no marker lookup, not "no marker".
    let genesis = match verifier.signing_genesis_hash().await {
        Ok(genesis) => genesis,
        Err(error) => return BondTick::Failed(error),
    };
    let satisfied_bond_observed = match memory.satisfied_observed(&genesis) {
        Ok(value) => value,
        Err(error) => return BondTick::MarkerUnreadable(error),
    };
    // Issue #355: a pre-#331 unkeyed marker with no keyed marker for this
    // genesis cannot say whether it was observed on this chain. Refuse the
    // automatic placement it would otherwise allow (fresh bond after a
    // release) and keep the marker's guard in force. An observed satisfied
    // bond still records the keyed marker, which resolves the legacy state.
    let legacy_unresolved = if satisfied_bond_observed {
        false
    } else {
        match memory.legacy_marker_present() {
            Ok(present) => present,
            Err(error) => return BondTick::MarkerUnreadable(error),
        }
    };
    let tick = bond_tick(
        verifier,
        identity,
        account,
        bond_amount,
        fee_float,
        timing,
        ReleasePolicy::Guarded {
            satisfied_bond_observed: satisfied_bond_observed || legacy_unresolved,
        },
    )
    .await;
    if legacy_unresolved && matches!(tick, BondTick::ReleasedAfterSatisfaction) {
        warn!(
            "automatic bonding REFUSED (issue #355): this state directory has a pre-#331 \
             bond-satisfied marker and no marker for this chain's genesis, so it cannot be \
             told apart from a released bond. Run `agent-cli bond` to decide explicitly; a \
             successful bond records the marker for this chain."
        );
    }
    // Record the marker on any outcome that observes a satisfied bond: a
    // placement that landed, or an existing bond already at/above the
    // minimum (observed -- the directive's "observed at least once", whoever
    // placed it).
    let observed_stake = match &tick {
        BondTick::Bonded { stake, .. } => Some(*stake),
        BondTick::AlreadyBonded { stake } => Some(*stake),
        _ => None,
    };
    if let Some(stake) = observed_stake.filter(|stake| *stake >= MIN_PROVIDER_STAKE) {
        if let Err(error) = memory.record_satisfied(&genesis) {
            return BondTick::MarkerNotRecorded { stake, error };
        }
    }
    tick
}

/// Spawns the auto-bond loop (Amendment 1 rule 3's automatic path; agent-cli
/// wires it in `verify` and `pull` modes). Runs for the process's lifetime;
/// ends when the finalized bond satisfies ADR-036 §1's gate (the
/// publication loop's shape -- the Agent never tops up beyond reaching
/// `MinProviderStake`, so there is nothing left to do). Every tick is loud:
///
/// - `NotRegistered` logs once per state entry (a pre-join Agent waiting for
///   the Control Plane's registration is normal, not an alarm);
/// - `Shortfall` logs EVERY tick, naming the missing amount -- the degraded
///   state, never silent (required test 3);
/// - `Unbonding` logs once per state entry (operator territory, named);
/// - `ReleasedAfterSatisfaction` (owner directive 2026-12-09) logs once per
///   state entry -- the named degraded state ("bond released after being
///   satisfied -- automatic re-bond disabled; explicit `agent-cli bond`
///   re-places it") -- and the loop KEEPS TICKING on its bounded cadence
///   (reacting if the operator re-places the bond explicitly: the next tick
///   sees `AlreadyBonded` and ends). Bounded cadence, no log-flood;
/// - a chain `Failed` logs every tick (a verification that cannot complete
///   is never a pass);
/// - `MarkerUnreadable` logs every tick: nothing is signed until the local
///   state says whether a satisfied bond was seen before;
/// - `MarkerNotRecorded` logs every tick and the loop goes on: it ends only
///   once the marker is on disk;
/// - `Bonded`/`AlreadyBonded` log and end the loop (the durable marker is
///   recorded inside [`bond_auto_tick`] before the loop ends, so a LATER
///   release is never auto-re-bonded -- including across a restart).
///
/// `local_state` carries the durable release marker (owner directive
/// 2026-12-09); every tick goes through [`bond_auto_tick`].
///
/// Must be constructed from within a Tokio runtime context.
pub fn spawn_bond_loop(
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    bond_amount: u64,
    fee_float: u64,
    local_state: Arc<agent_core::local_state::LocalState>,
) {
    tokio::spawn(async move {
        run_bond_loop(
            &*verifier,
            &*identity,
            &account,
            bond_amount,
            fee_float,
            local_state,
        )
        .await;
    });
}

/// [`spawn_bond_loop`]'s body: returns once the bond is satisfied and its
/// marker is written.
async fn run_bond_loop(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    bond_amount: u64,
    fee_float: u64,
    memory: impl BondMemory,
) {
    let timing = SubmitTiming::default();
    let memory = LoopMemory::new(memory);
    // The last tick's "quiet" class, for transition-only logging of the
    // states that are normal-when-repeated (NotRegistered, Unbonding,
    // ReleasedAfterSatisfaction) -- the shortfall/failed classes log
    // every tick.
    let mut last_quiet: Option<&'static str> = None;
    loop {
        let tick = bond_auto_tick(
            verifier,
            identity,
            account,
            bond_amount,
            fee_float,
            &timing,
            &memory,
        )
        .await;
        match &tick {
            BondTick::Bonded { requested, stake } => {
                info!(
                    requested,
                    stake,
                    "provider bond placed by the Agent's own key (bond_stake, ADR-044 \
                         Amendment 1); the Control Plane activates once it reads this \
                         finalized bond (ADR-036 §1)"
                );
                return;
            }
            BondTick::AlreadyBonded { stake } => {
                info!(
                    stake,
                    "the finalized chain already carries this provider's bond at or \
                         above MinProviderStake; nothing to place (ADR-044 Amendment 1 \
                         rule 2: never a top-up beyond the minimum on the Agent's own)"
                );
                return;
            }
            BondTick::NotRegistered => {
                if last_quiet != Some("not_registered") {
                    info!(
                        "this account is not registered on chain yet; the auto-bond \
                             loop is waiting for the Control Plane's registration (join) \
                             -- bond_stake requires Providers[self] (ADR-036 §1)"
                    );
                    last_quiet = Some("not_registered");
                }
            }
            BondTick::Shortfall {
                free,
                needed,
                missing,
            } => {
                warn!(
                    free,
                    needed,
                    missing,
                    "bond shortfall (DEGRADED): free balance {free} does not cover the \
                         bond {needed} (bond amount + ADR-046 §2 fee float); missing \
                         {missing} -- no bond_stake submitted; retrying on the bounded \
                         cadence (dev: deployments/scripts/fund-dev-providers.sh)"
                );
                last_quiet = None;
            }
            BondTick::Unbonding { stake } => {
                if last_quiet != Some("unbonding") {
                    warn!(
                        stake,
                        "the bond record is Exiting (stake {stake}); the Agent never \
                             unbonds and will not top up an exiting bond (the pallet \
                             refuses) -- waiting for the operator's unbonding to complete; \
                             once the record is removed the durable marker decides: a bond \
                             that had satisfied the minimum is NOT auto-re-bonded (owner \
                             directive 2026-12-09) -- only an explicit `agent-cli bond` \
                             re-places it"
                    );
                    last_quiet = Some("unbonding");
                }
            }
            BondTick::ReleasedAfterSatisfaction => {
                // Owner directive 2026-12-09: the named degraded state.
                // Logged once per state entry (bounded cadence, no
                // log-flood); the loop KEEPS TICKING -- reacting if the
                // operator re-places the bond explicitly (the next tick
                // sees AlreadyBonded and ends) -- but NEVER submits in
                // this state.
                if last_quiet != Some("released_after_satisfaction") {
                    warn!(
                        "bond released after being satisfied -- automatic re-bond \
                             disabled; explicit `agent-cli bond` re-places it (owner \
                             directive 2026-12-09, ADR-044 Amendment 1 rule 1: releasing \
                             collateral is an operator decision; the daemon does not \
                             override it)"
                    );
                    last_quiet = Some("released_after_satisfaction");
                }
            }
            BondTick::SubmissionPending {
                until_block,
                finalized,
            } => {
                if last_quiet != Some("submission_pending") {
                    info!(
                        until_block,
                        finalized,
                        "a bond_stake may still be on its way; not sent again until it \
                             shows in finalized state or the chain can no longer include it"
                    );
                    last_quiet = Some("submission_pending");
                }
            }
            BondTick::Failed(error) => {
                warn!(
                    %error,
                    "auto-bond tick failed; retrying in {}s (a verification that \
                     cannot complete is never a pass)",
                    BOND_CHECK_INTERVAL.as_secs()
                );
                last_quiet = None;
            }
            BondTick::MarkerUnreadable(error) => {
                warn!(
                    %error,
                    "the local state cannot say whether a bond was released on this chain; \
                     nothing is signed, retrying in {}s. If this stays, repair the Agent's \
                     state directory, or place the bond yourself with `agent-cli bond`",
                    BOND_CHECK_INTERVAL.as_secs()
                );
                last_quiet = None;
            }
            BondTick::MarkerNotRecorded { stake, error } => {
                warn!(
                    stake,
                    %error,
                    "the bond is on chain, but the durable bond-satisfied marker could not \
                     be written; retrying in {}s. Repair the Agent's state directory: \
                     without the marker, a restart after a release would place the bond \
                     again",
                    BOND_CHECK_INTERVAL.as_secs()
                );
                last_quiet = None;
            }
        }
        tokio::time::sleep(BOND_CHECK_INTERVAL).await;
    }
}

// ---------------------------------------------------------------------------
// Configuration (rule 2's amount + required test 4's startup refusal)
// ---------------------------------------------------------------------------

/// Why a configured `chain.bond_amount` was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BondConfigError {
    #[error(
        "chain.bond_amount is {configured}, below MinProviderStake {minimum}: the bond \
             amount must be at least the runtime's minimum (ADR-044 Amendment 1 rule 2, \
             required test 4) -- fix the config; the Agent never silently clamps a bond"
    )]
    BelowMinimum { configured: u64, minimum: u64 },
}

/// Resolves the configured bond amount (rule 2): `None` = `MinProviderStake`
/// (the default); any value MUST be at least `MinProviderStake`, else a
/// loud refusal -- the startup refusal required test 4 (agent-cli calls this
/// before anything else starts) and the same check every bond entry point
/// runs. Never a silent clamp: a misconfigured amount is an error, not a
/// smaller bond than the operator wrote.
pub fn resolve_bond_amount(configured: Option<u64>) -> Result<u64, BondConfigError> {
    match configured {
        None => Ok(MIN_PROVIDER_STAKE),
        Some(amount) if amount < MIN_PROVIDER_STAKE => Err(BondConfigError::BelowMinimum {
            configured: amount,
            minimum: MIN_PROVIDER_STAKE,
        }),
        Some(amount) => Ok(amount),
    }
}

// ---------------------------------------------------------------------------
// Tests -- Amendment 1's required tests 1-4 and 6, plus the encoding pins
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    /// The default mock chain's genesis (issue #331: the marker is keyed by it).
    const TEST_GENESIS: [u8; 32] = [0xaa; 32];
    use super::*;
    use crate::codec;
    use agent_core::identity::Ed25519IdentityManager;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// A fixed-seed identity: the seed doubles as the test's expected
    /// SigningKey (submit.rs's fixture idiom), so tests can re-derive the
    /// account and verify signatures byte-for-byte.
    fn test_identity(seed_byte: u8) -> (Arc<dyn IdentityManager>, [u8; 32], tempfile::TempDir) {
        let seed = [seed_byte; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity from seed");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let account = signing_key.verifying_key().to_bytes();
        (Arc::new(identity), account, dir)
    }

    /// In-memory [`ChainVerifier`] double shaped like submit.rs's MockChain:
    /// storage backed by the codec's REAL key derivations and decoders, a
    /// recording submission channel, a monotonic nonce, and a bond-on-submit
    /// behaviour (a submission flips the bond record into existence,
    /// simulating a finalized block containing it).
    struct BondMockChain {
        storage: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        nonce: std::sync::atomic::AtomicU64,
        /// The finalized head's number; a test moves it, or lets it stand still.
        head: std::sync::atomic::AtomicU64,
        /// When true, the relay's reply is an error although the extrinsic left.
        lose_reply: bool,
        submissions: Mutex<Vec<Vec<u8>>>,
        /// When true, a bond_stake submission writes the ProviderBonds entry
        /// (the mock's "inclusion"); when false, submissions are recorded but
        /// never land (the bounded-retry / shortfall shapes).
        bond_on_submit: bool,
        /// The chain's genesis hash (issue #331): the marker is keyed by it.
        genesis: [u8; 32],
        /// The runtime version the chain reports; the build expects 14.
        spec_version: u32,
        /// How many of the next genesis reads fail.
        genesis_failures: std::sync::atomic::AtomicUsize,
        /// The submission ledger a real source keeps; the mock keeps one too,
        /// so the in-flight bond record is exercised the way production uses it.
        ledger: crate::submit::SubmitLedger,
    }

    impl BondMockChain {
        fn new() -> Self {
            Self {
                storage: Mutex::new(HashMap::new()),
                nonce: std::sync::atomic::AtomicU64::new(0),
                head: std::sync::atomic::AtomicU64::new(100),
                lose_reply: false,
                submissions: Mutex::new(Vec::new()),
                bond_on_submit: true,
                genesis: TEST_GENESIS,
                spec_version: 14,
                genesis_failures: std::sync::atomic::AtomicUsize::new(0),
                ledger: crate::submit::SubmitLedger::default(),
            }
        }

        /// Points the mock at another chain (a different genesis) -- the
        /// dev-clean-then-fresh-chain shape of issue #331.
        fn with_genesis(&mut self, genesis: [u8; 32]) -> &mut Self {
            self.genesis = genesis;
            self
        }

        fn with_registered(&self, account: &[u8; 32]) -> &Self {
            // Providers[account]: the value's shape is irrelevant to the
            // Agent (existence IS the fact), but write a well-formed record
            // anyway (owner ++ public_key ++ status Registered).
            let mut value = Vec::with_capacity(65);
            value.extend_from_slice(account);
            value.extend_from_slice(account);
            value.push(0);
            self.storage
                .lock()
                .unwrap()
                .insert(providers_storage_key(account), value);
            self
        }

        fn with_bond(&self, account: &[u8; 32], stake: u64) -> &Self {
            let mut value = stake.to_le_bytes().to_vec();
            value.push(0); // BondStatus::Active
            self.storage
                .lock()
                .unwrap()
                .insert(provider_bonds_storage_key(account), value);
            self
        }

        fn with_free_balance(&self, account: &[u8; 32], free: u64) -> &Self {
            // frame_system::Account value (the runtime's AccountStore =
            // System): nonce(u32) + consumers/providers/sufficients (u32
            // each) + AccountData { free, reserved, frozen (u64 each),
            // flags (u128) } -- free at byte offset 16, the layout
            // decode_account_free_balance reads and the live dev chain
            // confirmed.
            let mut value = Vec::with_capacity(56);
            value.extend_from_slice(&0u32.to_le_bytes()); // nonce
            value.extend_from_slice(&0u32.to_le_bytes()); // consumers
            value.extend_from_slice(&1u32.to_le_bytes()); // providers
            value.extend_from_slice(&0u32.to_le_bytes()); // sufficients
            value.extend_from_slice(&free.to_le_bytes());
            value.extend_from_slice(&0u64.to_le_bytes()); // reserved
            value.extend_from_slice(&0u64.to_le_bytes()); // frozen
            value.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // flags
            self.storage
                .lock()
                .unwrap()
                .insert(account_storage_key(account), value);
            self
        }

        fn bond_stake(&self, account: &[u8; 32]) -> Option<u64> {
            let storage = self.storage.lock().unwrap();
            let bytes = storage.get(&provider_bonds_storage_key(account))?;
            Some(decode_provider_bond(bytes).expect("well-formed bond").stake)
        }

        fn submission_count(&self) -> usize {
            self.submissions.lock().unwrap().len()
        }

        /// The call bytes of every submitted extrinsic (the extrinsic tail:
        /// pallet index ++ call index ++ amount).
        fn submitted_calls(&self) -> Vec<Vec<u8>> {
            self.submissions
                .lock()
                .unwrap()
                .iter()
                .map(|extrinsic| {
                    // Envelope: compact(len) ++ [ext_version, era, account,
                    // sig_type, signature(64), extra, call]; the call is the
                    // tail -- for bond_stake exactly the last 10 bytes.
                    extrinsic[extrinsic.len() - 10..].to_vec()
                })
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl ChainVerifier for BondMockChain {
        fn source_name(&self) -> &'static str {
            "mock"
        }

        fn submit_ledger(&self) -> Option<&crate::submit::SubmitLedger> {
            Some(&self.ledger)
        }

        async fn finalized_head(&self) -> Result<crate::verifier::FinalizedHead, ChainError> {
            Ok(crate::verifier::FinalizedHead {
                hash: [7u8; 32],
                number: self.head.load(std::sync::atomic::Ordering::SeqCst),
            })
        }

        async fn runtime_version(&self) -> Result<crate::verifier::RuntimeVersionInfo, ChainError> {
            Ok(crate::verifier::RuntimeVersionInfo {
                spec_version: self.spec_version,
                transaction_version: 7,
            })
        }

        async fn lag_status(&self) -> Result<crate::verifier::LagStatus, ChainError> {
            Ok(crate::verifier::LagStatus {
                finalized: crate::verifier::FinalizedHead {
                    hash: [7u8; 32],
                    number: 100,
                },
                announced: None,
                finalized_head_stale: None,
            })
        }

        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(self.storage.lock().unwrap().get(key).cloned())
        }

        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            Ok(Vec::new())
        }

        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            if take_one(&self.genesis_failures) {
                return Err(ChainError::NotSynced("no genesis yet".into()));
            }
            Ok(self.genesis)
        }

        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(self.nonce.load(std::sync::atomic::Ordering::SeqCst))
        }

        async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError> {
            self.submissions.lock().unwrap().push(extrinsic.to_vec());
            if self.lose_reply {
                return Err(ChainError::Timeout);
            }
            if self.bond_on_submit {
                // Simulate inclusion: the call is the extrinsic's tail --
                // [pallet index, call index, amount(8 LE)].
                let call = &extrinsic[extrinsic.len() - 10..];
                if call[..2] == [codec::PROVIDER_REGISTRY_PALLET_INDEX, BOND_STAKE_CALL_INDEX] {
                    let mut amount_bytes = [0u8; 8];
                    amount_bytes.copy_from_slice(&call[2..]);
                    let amount = u64::from_le_bytes(amount_bytes);
                    // The mock's signer is the test's account -- recover it
                    // from the envelope (bytes 2..34 after the length prefix
                    // and the two header bytes).
                    let (body_len, consumed) =
                        codec::compact_decode(extrinsic).expect("length prefix");
                    assert_eq!(consumed + body_len as usize, extrinsic.len());
                    let mut account = [0u8; 32];
                    account.copy_from_slice(&extrinsic[consumed + 2..consumed + 34]);
                    // The pallet's semantics (ProviderBonds' try_mutate): a
                    // FIRST bond creates the record at `amount`; a top-up
                    // ADDS to the existing stake (saturating). The mock
                    // mirrors both -- overwriting would mis-model the
                    // post-slash top-up test.
                    let mut storage = self.storage.lock().unwrap();
                    let existing_stake = storage
                        .get(&provider_bonds_storage_key(&account))
                        .and_then(|bytes| decode_provider_bond(bytes).ok())
                        .map(|bond| bond.stake)
                        .unwrap_or(0);
                    let stake = existing_stake.saturating_add(amount);
                    let mut value = stake.to_le_bytes().to_vec();
                    value.push(0); // BondStatus::Active
                    storage.insert(provider_bonds_storage_key(&account), value);
                    drop(storage);
                    // A real bond reserves from the free balance; mirror that
                    // so a second tick's decision sees the funded-minus-bond
                    // state (and never double-submits). free sits at byte
                    // offset 16 of the frame_system Account value (the
                    // decode_account_free_balance layout). NOTE the explicit
                    // scopes: an `if let` scrutinee's MutexGuard temporary
                    // lives until the END of the if-let block (the classic
                    // if-let temporary pitfall), which would self-deadlock
                    // the re-lock below -- std Mutexes are not reentrant.
                    let existing = {
                        let storage = self.storage.lock().unwrap();
                        storage.get(&account_storage_key(&account)).cloned()
                    };
                    if let Some(existing) = existing {
                        let mut free = [0u8; 8];
                        free.copy_from_slice(&existing[16..24]);
                        let free = u64::from_le_bytes(free).saturating_sub(amount);
                        let mut updated = existing.clone();
                        updated[16..24].copy_from_slice(&free.to_le_bytes());
                        let mut storage = self.storage.lock().unwrap();
                        storage.insert(account_storage_key(&account), updated);
                    }
                }
            }
            Ok(())
        }

        fn expected_runtime_version(&self) -> crate::verifier::ExpectedRuntimeVersion {
            crate::verifier::ExpectedRuntimeVersion {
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

    /// Whether one of the planned failures is left; uses it up.
    fn take_one(failures: &std::sync::atomic::AtomicUsize) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        failures
            .fetch_update(SeqCst, SeqCst, |left| left.checked_sub(1))
            .is_ok()
    }

    /// A memory whose reads and writes fail a planned number of times.
    #[derive(Default)]
    struct FlakyMemory {
        keyed_failures: std::sync::atomic::AtomicUsize,
        legacy_failures: std::sync::atomic::AtomicUsize,
        write_failures: std::sync::atomic::AtomicUsize,
        marker: Mutex<Option<[u8; 32]>>,
        legacy: bool,
    }

    impl BondMemory for FlakyMemory {
        fn satisfied_observed(&self, genesis: &[u8; 32]) -> Result<bool, LocalStateError> {
            if take_one(&self.keyed_failures) {
                return Err(LocalStateError::CorruptSequence);
            }
            Ok(*self.marker.lock().unwrap() == Some(*genesis))
        }

        fn legacy_marker_present(&self) -> Result<bool, LocalStateError> {
            if take_one(&self.legacy_failures) {
                return Err(LocalStateError::CorruptSequence);
            }
            Ok(self.legacy)
        }

        fn record_satisfied(&self, genesis: &[u8; 32]) -> Result<(), LocalStateError> {
            if take_one(&self.write_failures) {
                return Err(LocalStateError::CorruptSequence);
            }
            *self.marker.lock().unwrap() = Some(*genesis);
            Ok(())
        }
    }

    /// A registered, funded provider without a bond: the state in which only
    /// the marker holds the automatic path back.
    fn unbonded_and_funded(account: &[u8; 32]) -> BondMockChain {
        let chain = BondMockChain::new();
        chain.with_registered(account);
        chain.with_free_balance(account, 10_000);
        chain
    }

    async fn auto_tick(
        chain: &BondMockChain,
        identity: &dyn IdentityManager,
        account: &[u8; 32],
        memory: &dyn BondMemory,
    ) -> BondTick {
        bond_auto_tick(
            chain,
            identity,
            account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            memory,
        )
        .await
    }

    /// The genesis fails once, then answers: the signing step would read it
    /// itself, so the first tick must end before it.
    #[tokio::test]
    async fn an_unread_genesis_signs_nothing_and_the_next_tick_sees_the_release() {
        let (identity, account, _dir) = test_identity(0xe1);
        let chain = unbonded_and_funded(&account);
        chain
            .genesis_failures
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let memory = FlakyMemory {
            marker: Mutex::new(Some(TEST_GENESIS)),
            ..Default::default()
        };

        let first = auto_tick(&chain, &*identity, &account, &memory).await;
        assert!(
            matches!(first, BondTick::Failed(ChainError::NotSynced(_))),
            "{first:?}"
        );
        assert_eq!(chain.submission_count(), 0);

        let second = auto_tick(&chain, &*identity, &account, &memory).await;
        assert!(
            matches!(second, BondTick::ReleasedAfterSatisfaction),
            "{second:?}"
        );
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn an_unread_marker_signs_nothing_whichever_of_the_two_it_is() {
        let (identity, account, _dir) = test_identity(0xe2);
        for legacy in [false, true] {
            let chain = unbonded_and_funded(&account);
            let memory = FlakyMemory {
                marker: Mutex::new((!legacy).then_some(TEST_GENESIS)),
                legacy,
                ..Default::default()
            };
            let failing = if legacy {
                &memory.legacy_failures
            } else {
                &memory.keyed_failures
            };
            failing.store(1, std::sync::atomic::Ordering::SeqCst);

            let first = auto_tick(&chain, &*identity, &account, &memory).await;
            assert!(
                matches!(first, BondTick::MarkerUnreadable(_)),
                "legacy {legacy}: {first:?}"
            );
            assert_eq!(chain.submission_count(), 0, "legacy {legacy}");

            let second = auto_tick(&chain, &*identity, &account, &memory).await;
            assert!(
                matches!(second, BondTick::ReleasedAfterSatisfaction),
                "legacy {legacy}: {second:?}"
            );
            assert_eq!(chain.submission_count(), 0, "legacy {legacy}");
        }
    }

    /// The loop doesn't end on a satisfied bond whose marker isn't written:
    /// it ticks again, writes it, then ends.
    #[tokio::test(start_paused = true)]
    async fn the_loop_goes_on_until_the_marker_is_written() {
        let (identity, account, _dir) = test_identity(0xe3);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_bond(&account, MIN_PROVIDER_STAKE);
        let memory = Arc::new(FlakyMemory::default());
        // One failed write, then one failed retry at the start of the next
        // tick; that tick's own write succeeds.
        memory
            .write_failures
            .store(2, std::sync::atomic::Ordering::SeqCst);

        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            BOND_CHECK_INTERVAL * 10,
            run_bond_loop(
                &chain,
                &*identity,
                &account,
                MIN_PROVIDER_STAKE,
                100,
                memory.clone(),
            ),
        )
        .await
        .expect("the loop ends once the marker is written");
        assert_eq!(started.elapsed(), BOND_CHECK_INTERVAL, "one more tick");
        assert_eq!(*memory.marker.lock().unwrap(), Some(TEST_GENESIS));
        assert_eq!(chain.submission_count(), 0);
    }

    /// A bond released while its marker can't be written is still a released
    /// bond for the process that saw it.
    #[tokio::test]
    async fn a_release_is_respected_while_the_marker_cannot_be_written() {
        let (identity, account, _dir) = test_identity(0xe4);
        let chain = unbonded_and_funded(&account);
        chain.with_bond(&account, MIN_PROVIDER_STAKE);
        let memory = LoopMemory::new(FlakyMemory::default());
        memory
            .durable
            .write_failures
            .store(2, std::sync::atomic::Ordering::SeqCst);

        let tick = auto_tick(&chain, &*identity, &account, &memory).await;
        assert!(
            matches!(
                tick,
                BondTick::MarkerNotRecorded {
                    stake: MIN_PROVIDER_STAKE,
                    ..
                }
            ),
            "{tick:?}"
        );
        chain
            .storage
            .lock()
            .unwrap()
            .remove(&provider_bonds_storage_key(&account));

        for written in [false, true] {
            let tick = auto_tick(&chain, &*identity, &account, &memory).await;
            assert!(
                matches!(tick, BondTick::ReleasedAfterSatisfaction),
                "{tick:?}"
            );
            assert_eq!(chain.submission_count(), 0);
            assert_eq!(memory.durable.marker.lock().unwrap().is_some(), written);
        }
    }

    fn fast_timing() -> SubmitTiming {
        SubmitTiming {
            finality_wait: Duration::from_millis(300),
            poll_interval: Duration::from_millis(5),
            max_attempts: 1,
            retry_backoff: Duration::from_millis(1),
        }
    }

    // --- the call encoding (rule 1) ----------------------------------------

    #[test]
    fn bond_stake_call_is_pallet_10_call_index_3_with_a_fixed_u64_amount() {
        // The pallet's argument is BalanceOf<Runtime> = u64 with NO
        // #[codec(compact)] (contrast pallet-balances' transfer, whose
        // amount IS compact -- the Go bridge's encodeTransferAllowDeathCall
        // documents that distinction), so the fixed 8-byte LE encoding
        // applies, exactly as confirm_deployed_by_provider's lease_id does.
        let call = bond_stake_call(MIN_PROVIDER_STAKE);
        assert_eq!(call.len(), 10);
        assert_eq!(call[0], 10, "ProviderRegistry's runtime pallet index");
        assert_eq!(call[1], 3, "bond_stake's call_index");
        assert_eq!(&call[2..], &MIN_PROVIDER_STAKE.to_le_bytes());
        // Golden bytes for MinProviderStake = 1000 (0x03E8).
        assert_eq!(
            call,
            vec![10u8, 3u8, 0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    /// Reads a sibling workspace file via CARGO_MANIFEST_DIR -- the
    /// cross-directory read verifier.rs's drift tests and codec.rs's
    /// golden-vector tests already use.
    fn sibling_source(relative: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("could not read {} at {}: {error}", relative, path.display())
        })
    }

    #[test]
    fn min_provider_stake_matches_the_runtime_source() {
        // The drift guard (issue #276's discipline applied to ADR-036 §3's
        // constant): a runtime bump that forgets this mirror fails HERE,
        // never as a conservative-or-stale bond decision in the field. Line
        // scan anchored on the declaration, the same shape verifier.rs uses.
        let contents = sibling_source("../../../blockchain/runtime/src/lib.rs");
        let prefix = "pub const MinProviderStake:";
        let mut found: Option<u64> = None;
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix(prefix) {
                // The declaration is `pub const MinProviderStake: u64 = N;`
                // -- take the right of the `=`; Rust's integer FromStr
                // rejects digit separators, and the runtime writes 1_000
                // (the Go drift guard's regex accepts [0-9_]+ for the same
                // reason).
                let value = value
                    .rsplit_once('=')
                    .unwrap_or_else(|| {
                        panic!("blockchain/runtime/src/lib.rs's `{trimmed}` has no `=` -- \
                              the declaration was restructured; update min_provider_stake_matches_the_runtime_source")
                    })
                    .1
                    .trim()
                    .trim_end_matches(';')
                    .trim()
                    .replace('_', "");
                let parsed: u64 = value.parse().unwrap_or_else(|_| {
                    panic!("blockchain/runtime/src/lib.rs's `{trimmed}` is not an integer -- \
                          the declaration was restructured; update min_provider_stake_matches_the_runtime_source")
                });
                assert!(
                    found.is_none(),
                    "MinProviderStake declared more than once -- the drift guard needs an \
                     unambiguous value"
                );
                found = Some(parsed);
            }
        }
        let declared = found.unwrap_or_else(|| {
            panic!("could not find `pub const MinProviderStake` in blockchain/runtime/src/lib.rs")
        });
        assert_eq!(
            declared, MIN_PROVIDER_STAKE,
            "blockchain/runtime/src/lib.rs declares MinProviderStake: {declared}, but \
             agent-chain's MIN_PROVIDER_STAKE is still {MIN_PROVIDER_STAKE} -- the Agent's \
             bond decisions and the CP's activation gate compare against the runtime's \
             constant. Update MIN_PROVIDER_STAKE (bond.rs); never loosen the gate"
        );
    }

    #[test]
    fn bond_stake_call_index_matches_the_pallet_source() {
        // The pallet-source guard for BOND_STAKE_CALL_INDEX: find the
        // #[pallet::call_index(N)] annotation immediately preceding
        // `pub fn bond_stake` and require it to be the constant's value. A
        // pallet reordering that forgets the Agent side fails here.
        let contents = sibling_source("../../../blockchain/pallets/provider-registry/src/lib.rs");
        let mut last_index: Option<u8> = None;
        let mut bond_index: Option<u8> = None;
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[pallet::call_index(") {
                let value = value.trim_end_matches(")]");
                last_index = value.trim().parse().ok();
            }
            if trimmed.starts_with("pub fn bond_stake") {
                bond_index = last_index;
                break;
            }
        }
        let declared = bond_index.unwrap_or_else(|| {
            panic!(
                "could not find `pub fn bond_stake` with a #[pallet::call_index(N)] \
                    annotation in pallet-provider-registry's source"
            )
        });
        assert_eq!(
            declared, BOND_STAKE_CALL_INDEX,
            "pallet-provider-registry declares bond_stake at call_index {declared}, but \
             agent-chain's BOND_STAKE_CALL_INDEX is {BOND_STAKE_CALL_INDEX} -- update the \
             constant; the Agent's bond_stake encoding would otherwise target the wrong call"
        );
    }

    #[test]
    fn provider_registry_pallet_index_matches_the_runtime_construct_runtime() {
        // The same guard for the pallet index the call encodes against
        // (codec.rs's PROVIDER_REGISTRY_PALLET_INDEX, already merged for
        // set_encryption_key): the construct_runtime annotation must name it.
        let contents = sibling_source("../../../blockchain/runtime/src/lib.rs");
        let mut last_index: Option<u8> = None;
        let mut declared: Option<u8> = None;
        for line in contents.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[runtime::pallet_index(") {
                last_index = value.trim_end_matches(")]").trim().parse().ok();
            }
            if trimmed.starts_with("pub type ProviderRegistry") {
                declared = last_index;
                break;
            }
        }
        let declared = declared.unwrap_or_else(|| {
            panic!(
                "could not find `pub type ProviderRegistry` with a \
                    #[runtime::pallet_index(N)] annotation in blockchain/runtime/src/lib.rs"
            )
        });
        assert_eq!(
            declared,
            codec::PROVIDER_REGISTRY_PALLET_INDEX,
            "the runtime declares ProviderRegistry at pallet_index {declared}, but \
             codec.rs's PROVIDER_REGISTRY_PALLET_INDEX is {} -- update it",
            codec::PROVIDER_REGISTRY_PALLET_INDEX
        );
    }

    // --- required test 6: the write set never gains unbond/withdraw --------

    #[test]
    fn the_agents_write_set_never_includes_collateral_release_calls() {
        // Amendment 1 rule 1: "unbond and withdraw_unbonded stay OUT of the
        // Agent's automatic write set". Three layers, because the rule is a
        // security boundary:
        //
        // 1. The forbidden call NAMES and indices are PARSED from the pallet
        //    source (never assumed), so a pallet reordering moves the guard
        //    with it.
        // 2. The Agent's ProviderRegistry call surface -- the real builders
        //    this crate exposes -- is exactly {bond_stake, set_encryption_key}:
        //    neither forbidden call is producible.
        // 3. A source-scan backstop over agent-chain + agent-cli: no call
        //    literal encodes the ProviderRegistry pallet index followed by a
        //    forbidden call index, and neither forbidden call NAME appears in
        //    code position (comments/docs may -- and do -- name them).
        //
        // The two forbidden names are assembled from fragments below so this
        // test's own source never contains them as contiguous literals --
        // otherwise layer 3 would flag the guard itself.
        let unbond_name = format!("request_{}", "unbond");
        let withdraw_name = format!("withdraw_{}", "unbonded");

        let pallet = sibling_source("../../../blockchain/pallets/provider-registry/src/lib.rs");
        let mut forbidden: Vec<(String, u8)> = Vec::new();
        let mut last_index: Option<u8> = None;
        for line in pallet.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("#[pallet::call_index(") {
                last_index = value.trim_end_matches(")]").trim().parse().ok();
            }
            for name in [&unbond_name, &withdraw_name] {
                let declaration = format!("pub fn {name}");
                if trimmed.starts_with(&declaration) {
                    if let Some(index) = last_index {
                        forbidden.push((name.clone(), index));
                    }
                }
            }
        }
        assert_eq!(
            forbidden.len(),
            2,
            "expected to parse both forbidden calls from the pallet source"
        );

        // Layer 2: the builders' actual output.
        let (_, private) = crate::hybridkem::generate_keypair().expect("keygen");
        let encryption_key = private.public_key();
        let registry_calls: Vec<(u8, u8)> = vec![
            (bond_stake_call(1)[0], bond_stake_call(1)[1]),
            (
                crate::encryption::set_encryption_key_call(&encryption_key)[0],
                crate::encryption::set_encryption_key_call(&encryption_key)[1],
            ),
            (
                crate::activate::activate_call()[0],
                crate::activate::activate_call()[1],
            ),
        ];
        for (pallet_index, call_index) in &registry_calls {
            assert_eq!(*pallet_index, codec::PROVIDER_REGISTRY_PALLET_INDEX);
            assert!(
                !forbidden.iter().any(|(_, index)| index == call_index),
                "an Agent call builder targets forbidden call_index {call_index}"
            );
        }
        assert_eq!(
            registry_calls
                .iter()
                .map(|(_, call_index)| *call_index)
                .collect::<Vec<_>>(),
            vec![
                BOND_STAKE_CALL_INDEX,
                crate::encryption::SET_ENCRYPTION_KEY_CALL_INDEX,
                crate::activate::ACTIVATE_CALL_INDEX
            ],
            "the Agent's ProviderRegistry write surface is exactly bond_stake + \
             set_encryption_key + activate (ADR-049 stage C)"
        );

        // Layer 3: the source-scan backstop. Code position only -- strip
        // line comments and doc comments before matching, so the rule's own
        // prose (this module's docs name the forbidden calls) never trips it.
        let mut scanned = 0usize;
        for relative in ["../agent-chain/src", "../agent-cli/src"] {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
            for entry in walk_rs(&dir) {
                scanned += 1;
                let contents = std::fs::read_to_string(&entry).expect("read source");
                for (number, line) in contents.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("//") || trimmed.starts_with('*') {
                        continue; // comment / doc position
                    }
                    for (_, index) in &forbidden {
                        // A call literal: the pallet index followed by the
                        // forbidden call index, in any of the shapes a
                        // builder would write (numeric or constant, vec![]
                        // or array).
                        let patterns = [
                            format!("[10u8, {index}"),
                            format!("[10, {index}"),
                            format!("PROVIDER_REGISTRY_PALLET_INDEX, {index}"),
                        ];
                        for pattern in &patterns {
                            assert!(
                                !line.contains(pattern.as_str()),
                                "{}:{} encodes a forbidden ProviderRegistry call ({pattern})",
                                entry.display(),
                                number + 1
                            );
                        }
                    }
                    for name in [&unbond_name, &withdraw_name] {
                        assert!(
                            !line.contains(name.as_str()),
                            "{}:{} names the forbidden call `{name}` in code position -- \
                             Amendment 1 rule 1 keeps it out of the Agent's write set",
                            entry.display(),
                            number + 1
                        );
                    }
                }
            }
        }
        assert!(
            scanned > 10,
            "the scan should have covered the crates' sources"
        );
    }

    /// Recursively lists the `.rs` files under `dir` (the scan's fixture
    /// walker -- no new dependency for one test).
    fn walk_rs(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        out.sort();
        out
    }

    // --- the decision (rule 2's pure brain) ---------------------------------

    #[test]
    fn decide_bond_covers_every_rule_2_branch() {
        let min = MIN_PROVIDER_STAKE;
        // Not registered: refuse, whatever the balance.
        assert_eq!(
            decide_bond(false, None, 1_000_000, min, 100, min, false),
            BondPlan::NotRegistered
        );
        // Already bonded (at or above the minimum): nothing to submit.
        assert_eq!(
            decide_bond(true, Some(&bond(2_000, false)), 0, min, 100, min, false),
            BondPlan::AlreadyBonded { stake: 2_000 }
        );
        // First bond, funded: submit exactly the configured amount.
        assert_eq!(
            decide_bond(true, None, min + 100, min, 100, min, false),
            BondPlan::Submit { amount: min }
        );
        // First bond, configured above the minimum: the configured amount.
        assert_eq!(
            decide_bond(true, None, 5_100, 5_000, 100, min, false),
            BondPlan::Submit { amount: 5_000 }
        );
        // Post-slash top-up: exactly the amount that reaches the minimum --
        // never more (rule 2), even when the configured amount is larger.
        assert_eq!(
            decide_bond(
                true,
                Some(&bond(400, false)),
                10_000,
                5_000,
                100,
                min,
                false
            ),
            BondPlan::Submit { amount: min - 400 }
        );
        // Under-funded: the degraded plan NAMING the missing amount.
        assert_eq!(
            decide_bond(true, None, 600, min, 100, min, false),
            BondPlan::Shortfall {
                free: 600,
                needed: min + 100,
                missing: min + 100 - 600,
            }
        );
        // Under-funded top-up: the shortfall is computed against the
        // top-up amount, not the full configured amount.
        assert_eq!(
            decide_bond(true, Some(&bond(400, false)), 100, 5_000, 100, min, false),
            BondPlan::Shortfall {
                free: 100,
                needed: (min - 400) + 100,
                missing: (min - 400) + 100 - 100,
            }
        );
        // Exiting: the pallet refuses a top-up -- named, never submitted,
        // even when the stake already satisfies the minimum.
        assert_eq!(
            decide_bond(true, Some(&bond(min, true)), 0, min, 100, min, false),
            BondPlan::Unbonding { stake: min }
        );

        // --- owner directive 2026-12-09: the durable release marker --------
        // Satisfied bond observed before + record now ABSENT (the operator
        // released it): NEVER re-place automatically -- the named degraded
        // plan, whatever the balance (a released bond is not a funding
        // problem; it is an operator decision).
        assert_eq!(
            decide_bond(true, None, 1_000_000, min, 100, min, true),
            BondPlan::ReleasedAfterSatisfaction
        );
        assert_eq!(
            decide_bond(true, None, 0, min, 100, min, true),
            BondPlan::ReleasedAfterSatisfaction
        );
        // A slash is NOT a release: bond PRESENT but below the minimum +
        // the marker -> the top-up path still applies (the directive is
        // about the operator's sortie, not the protocol's penalty).
        assert_eq!(
            decide_bond(true, Some(&bond(400, false)), 10_000, 5_000, 100, min, true),
            BondPlan::Submit { amount: min - 400 }
        );
        // An Exiting bond + the marker: the Unbonding state still names
        // first (the record is present, not released); once the record is
        // removed the ReleasedAfterSatisfaction arm above takes over.
        assert_eq!(
            decide_bond(true, Some(&bond(400, true)), 10_000, 5_000, 100, min, true),
            BondPlan::Unbonding { stake: 400 }
        );
        // Already bonded + the marker: AlreadyBonded (nothing to do -- the
        // marker only gates RE-placement after a release).
        assert_eq!(
            decide_bond(true, Some(&bond(min, false)), 0, min, 100, min, true),
            BondPlan::AlreadyBonded { stake: min }
        );
    }

    fn bond(stake: u64, exiting: bool) -> ProviderBond {
        ProviderBond {
            stake,
            exiting,
            available_at: exiting.then_some(123),
        }
    }

    // --- required test 1: registered + unbonded + funded -> exactly one ----

    #[tokio::test]
    async fn a_registered_unbonded_funded_provider_gets_exactly_one_bond_stake() {
        let (identity, account, _dir) = test_identity(0x11);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_free_balance(&account, MIN_PROVIDER_STAKE + 100);
        // No bond record: unbonded.

        let outcome = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: false,
            },
        )
        .await
        .expect("a funded, registered, unbonded provider bonds");

        assert_eq!(
            outcome,
            BondOutcome::Bonded {
                requested: MIN_PROVIDER_STAKE,
                stake: MIN_PROVIDER_STAKE,
            },
            "the bond landed and was re-read from the mock's finalized state"
        );
        assert_eq!(chain.submission_count(), 1, "exactly ONE extrinsic");
        assert_eq!(
            chain.submitted_calls(),
            vec![bond_stake_call(MIN_PROVIDER_STAKE)],
            "exactly one bond_stake(MinProviderStake) -- the mock's inclusion \
             simulation stands in for the CP then activating the provider \
             (its side is #303's gate + the E2E suite's ACTIVE assertion)"
        );
        assert_eq!(chain.bond_stake(&account), Some(MIN_PROVIDER_STAKE));

        // A second run (the loop's next tick, a restart, a re-run of the
        // CLI): already bonded -- no second submission (test 2's shape).
        let outcome = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: false,
            },
        )
        .await
        .expect("already bonded is a success, not an error");
        assert_eq!(
            outcome,
            BondOutcome::AlreadyBonded {
                stake: MIN_PROVIDER_STAKE
            }
        );
        assert_eq!(chain.submission_count(), 1, "still exactly one extrinsic");
    }

    // --- required test 2: already bonded -> no submission ------------------

    // --- finality lag: an in-flight bond is not sent again --------------------

    /// The finality wait ends before the bond shows (the chain lags). The
    /// caller's next tick must NOT sign a second bond_stake: the first one may
    /// still be included, and two included calls add two amounts to the stake.
    #[tokio::test]
    async fn a_bond_still_in_flight_is_not_submitted_again() {
        let (identity, account, _dir) = test_identity(0x44);
        let mut chain = BondMockChain::new();
        chain.bond_on_submit = false; // submitted, but finality has not shown it
        chain.with_registered(&account);
        chain.with_free_balance(&account, 2 * MIN_PROVIDER_STAKE + 100);
        let policy = ReleasePolicy::Guarded {
            satisfied_bond_observed: false,
        };

        let first = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            policy,
        )
        .await;
        assert!(
            matches!(first, Err(BondError::Chain(ChainError::Timeout))),
            "the first attempt times out waiting for the bond to show"
        );
        assert_eq!(chain.submission_count(), 1);

        let second = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            policy,
        )
        .await;
        assert!(
            matches!(second, Err(BondError::SubmissionPending { .. })),
            "the next tick reports the bond as in flight instead of submitting"
        );
        assert_eq!(
            chain.submission_count(),
            1,
            "still exactly one bond_stake extrinsic"
        );
    }

    /// The rule that keeps a provider from bonding twice: while the finalized
    /// head has not passed the era of the bond that left, no second one leaves,
    /// however long that takes; and once it has, the bond is sent again.
    #[tokio::test]
    async fn a_bond_is_sent_again_only_when_the_chain_can_no_longer_include_the_first() {
        use std::sync::atomic::Ordering;
        // With and without a reply from the relay: a lost reply is no refusal.
        for lose_reply in [false, true] {
            let (identity, account, _dir) = test_identity(0x23);
            let mut chain = BondMockChain::new();
            chain.bond_on_submit = false;
            chain.lose_reply = lose_reply;
            chain
                .with_registered(&account)
                .with_free_balance(&account, 10_000);
            let tick = || async {
                bond_once(
                    &chain,
                    &*identity,
                    &account,
                    MIN_PROVIDER_STAKE,
                    100,
                    &fast_timing(),
                    ReleasePolicy::Explicit,
                )
                .await
            };
            assert!(matches!(tick().await, Err(BondError::Chain(_))));
            assert_eq!(chain.submission_count(), 1);

            // Sent at finalized block 100, so includable before block 164.
            for head in [100, 163] {
                chain.head.store(head, Ordering::SeqCst);
                assert!(
                    matches!(
                        tick().await,
                        Err(BondError::SubmissionPending { until_block: 164, finalized }) if finalized == head
                    ),
                    "still held at block {head}"
                );
                assert_eq!(chain.submission_count(), 1);
            }

            chain.head.store(164, Ordering::SeqCst);
            assert!(matches!(tick().await, Err(BondError::Chain(_))));
            assert_eq!(chain.submission_count(), 2, "sent again, once");
            assert!(matches!(
                tick().await,
                Err(BondError::SubmissionPending {
                    until_block: 228,
                    ..
                })
            ));
        }
    }

    /// A bond_stake sent by another process shows only in the account's next nonce until it is final.
    #[tokio::test]
    async fn no_bond_leaves_while_the_account_has_a_transaction_on_its_way() {
        use std::sync::atomic::Ordering;
        let (identity, account, _dir) = test_identity(0x24);
        let chain = BondMockChain::new();
        chain
            .with_registered(&account)
            .with_free_balance(&account, 10_000);
        let bond = || async {
            bond_once(
                &chain,
                &*identity,
                &account,
                MIN_PROVIDER_STAKE,
                100,
                &fast_timing(),
                ReleasePolicy::Explicit,
            )
            .await
        };
        chain.nonce.store(1, Ordering::SeqCst);
        assert!(matches!(
            bond().await,
            Err(BondError::Chain(ChainError::NotSynced(_)))
        ));
        assert_eq!(chain.submission_count(), 0);

        // The other transaction is final and was no bond_stake: this one may leave.
        if let Some(value) = chain
            .storage
            .lock()
            .unwrap()
            .get_mut(&account_storage_key(&account))
        {
            value[..4].copy_from_slice(&1u32.to_le_bytes());
        }
        assert!(matches!(bond().await, Ok(BondOutcome::Bonded { .. })));
        assert_eq!(chain.submission_count(), 1);
    }

    #[tokio::test]
    async fn no_bond_leaves_for_a_runtime_this_build_does_not_know() {
        let (identity, account, _dir) = test_identity(0x25);
        let mut chain = BondMockChain::new();
        chain.spec_version = 15;
        chain
            .with_registered(&account)
            .with_free_balance(&account, 10_000);
        let refused = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Explicit,
        )
        .await;
        assert!(matches!(
            refused,
            Err(BondError::Chain(ChainError::Readiness(_)))
        ));
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn an_already_bonded_provider_submits_nothing() {
        let (identity, account, _dir) = test_identity(0x22);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_bond(&account, MIN_PROVIDER_STAKE + 500);
        chain.with_free_balance(&account, 0);

        let outcome = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: false,
            },
        )
        .await
        .expect("already bonded");
        assert_eq!(
            outcome,
            BondOutcome::AlreadyBonded {
                stake: MIN_PROVIDER_STAKE + 500
            }
        );
        assert_eq!(chain.submission_count(), 0, "no submission at all");
    }

    // --- required test 3: under-funded -> degraded naming the missing ------

    #[tokio::test]
    async fn an_under_funded_provider_reports_the_shortfall_and_retries_on_a_bounded_cadence() {
        let (identity, account, _dir) = test_identity(0x33);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        // Funded for the float only: 100 of the 1100 needed.
        chain.with_free_balance(&account, 100);

        // Tick after tick: the shortfall is named every time, nothing is
        // submitted -- the bounded cadence (BOND_CHECK_INTERVAL) bounds the
        // retries; the decision itself is submission-free while short.
        for _ in 0..3 {
            let tick = bond_tick(
                &chain,
                &*identity,
                &account,
                MIN_PROVIDER_STAKE,
                100,
                &fast_timing(),
                ReleasePolicy::Guarded {
                    satisfied_bond_observed: false,
                },
            )
            .await;
            match tick {
                BondTick::Shortfall {
                    free,
                    needed,
                    missing,
                } => {
                    assert_eq!(free, 100);
                    assert_eq!(needed, MIN_PROVIDER_STAKE + 100);
                    assert_eq!(missing, MIN_PROVIDER_STAKE + 100 - 100);
                }
                other => panic!("expected a named shortfall, got {other:?}"),
            }
        }
        assert_eq!(chain.submission_count(), 0, "never submit while short");

        // The operator funds the account (the dev script's job): the next
        // tick submits exactly once and lands.
        chain.with_free_balance(&account, MIN_PROVIDER_STAKE + 100);
        let tick = bond_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: false,
            },
        )
        .await;
        assert!(
            matches!(tick, BondTick::Bonded { requested, stake } if requested == MIN_PROVIDER_STAKE && stake == MIN_PROVIDER_STAKE),
            "the funded tick bonds: {tick:?}"
        );
        assert_eq!(chain.submission_count(), 1);
    }

    // --- required test 4: bond_amount below the minimum -> refusal ---------

    #[test]
    fn a_bond_amount_below_min_provider_stake_is_refused_not_clamped() {
        // None (the default) resolves to MinProviderStake.
        assert_eq!(resolve_bond_amount(None), Ok(MIN_PROVIDER_STAKE));
        // At or above: accepted verbatim (never clamped down).
        assert_eq!(
            resolve_bond_amount(Some(MIN_PROVIDER_STAKE)),
            Ok(MIN_PROVIDER_STAKE)
        );
        assert_eq!(resolve_bond_amount(Some(5_000)), Ok(5_000));
        // Below: the startup refusal, naming both numbers.
        let error = resolve_bond_amount(Some(MIN_PROVIDER_STAKE - 1))
            .expect_err("below the minimum must refuse");
        assert_eq!(
            error,
            BondConfigError::BelowMinimum {
                configured: MIN_PROVIDER_STAKE - 1,
                minimum: MIN_PROVIDER_STAKE,
            }
        );
        assert!(
            error.to_string().contains("1000") && error.to_string().contains("999"),
            "the refusal must name both numbers: {error}"
        );
    }

    // --- the remaining bond entry points' shapes ---------------------------

    #[tokio::test]
    async fn an_unregistered_account_is_refused_loudly_not_submitted() {
        let (identity, account, _dir) = test_identity(0x44);
        let chain = BondMockChain::new();
        chain.with_free_balance(&account, 1_000_000);
        // No Providers[account]: bond_stake would be refused by the pallet
        // (ProviderNotFound) -- the Agent refuses before spending an extrinsic.
        let error = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: false,
            },
        )
        .await
        .expect_err("an unregistered account must refuse");
        assert!(matches!(error, BondError::NotRegistered), "{error}");
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn an_exiting_bond_is_never_topped_up() {
        let (identity, account, _dir) = test_identity(0x55);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        // An Exiting bond BELOW the minimum (post-slash + operator unbond
        // request): the pallet refuses a top-up (AlreadyExiting) -- the
        // Agent names the state instead of submitting a doomed extrinsic.
        let mut value = 400u64.to_le_bytes().to_vec();
        value.push(1); // BondStatus::Exiting
        value.extend_from_slice(&999u32.to_le_bytes());
        chain
            .storage
            .lock()
            .unwrap()
            .insert(provider_bonds_storage_key(&account), value);
        chain.with_free_balance(&account, 1_000_000);

        let error = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: false,
            },
        )
        .await
        .expect_err("an exiting bond must refuse, never submit");
        assert!(
            matches!(error, BondError::Unbonding { stake: 400 }),
            "{error}"
        );
        assert_eq!(chain.submission_count(), 0);

        // And the decoded record carries the available_at block.
        let decoded = decode_provider_bond(
            &chain
                .storage
                .lock()
                .unwrap()
                .get(&provider_bonds_storage_key(&account))
                .cloned()
                .expect("record"),
        )
        .expect("decode");
        assert!(decoded.exiting);
        assert_eq!(decoded.available_at, Some(999));
    }

    #[tokio::test]
    async fn a_post_slash_bond_tops_up_to_exactly_the_minimum() {
        let (identity, account, _dir) = test_identity(0x66);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_bond(&account, 400); // slashed below the minimum
        chain.with_free_balance(&account, 5_000);

        // Configured ABOVE the minimum: the top-up is still exactly
        // MinProviderStake - stake (rule 2: never a top-up beyond reaching
        // the minimum on the Agent's own).
        //
        // Owner directive 2026-12-09 boundary: the marker IS present here
        // (the bond had satisfied the minimum before the slash -- the loop
        // would have recorded it), and the top-up STILL proceeds: a slash
        // is a protocol penalty, NOT the operator's release -- the
        // directive's "sortie de l'opérateur" is the released-after-
        // satisfied case (bond record ABSENT), which decide_bond refuses
        // separately.
        let outcome = bond_once(
            &chain,
            &*identity,
            &account,
            5_000,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: true,
            },
        )
        .await
        .expect("the top-up bonds");
        assert_eq!(
            outcome,
            BondOutcome::Bonded {
                requested: MIN_PROVIDER_STAKE - 400,
                stake: MIN_PROVIDER_STAKE,
            }
        );
        assert_eq!(
            chain.submitted_calls(),
            vec![bond_stake_call(MIN_PROVIDER_STAKE - 400)],
            "the top-up amount is exactly what reaches the minimum"
        );
    }

    // --- owner directive 2026-12-09: no re-bond after operator release -----

    /// Test (a): a simulated OPERATOR UNBOND (mock chain: the bond was
    /// satisfied, then the record was released) -- the automatic path NEVER
    /// re-submits, and the named degraded state is the verdict.
    #[tokio::test]
    async fn a_released_bond_is_never_auto_re_bonded() {
        let (identity, account, _dir) = test_identity(0x77);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_free_balance(&account, 10_000);
        // No bond record: the operator's withdraw_unbonded released it.
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
        // The durable marker: a satisfied bond WAS observed (the loop's
        // bond_auto_tick records it the moment it sees stake >= min).
        local_state
            .record_bond_satisfied_observed(&TEST_GENESIS)
            .expect("record marker");

        // The automatic tick: named degraded state, ZERO submissions -- and
        // it stays that way across ticks (the bounded cadence never turns
        // into a re-bond).
        for _ in 0..3 {
            let tick = bond_auto_tick(
                &chain,
                &*identity,
                &account,
                MIN_PROVIDER_STAKE,
                100,
                &fast_timing(),
                &local_state,
            )
            .await;
            assert!(
                matches!(tick, BondTick::ReleasedAfterSatisfaction),
                "a released-after-satisfied bond is NEVER auto re-bonded: {tick:?}"
            );
        }
        assert_eq!(chain.submission_count(), 0, "never submit after a release");

        // And the one-shot's GUARDED path refuses the same way (the loop's
        // primitive): the named error, no submission.
        let error = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Guarded {
                satisfied_bond_observed: true,
            },
        )
        .await
        .expect_err("the guarded path refuses a released bond");
        assert!(
            matches!(error, BondError::ReleasedAfterSatisfaction),
            "{error}"
        );
        assert!(
            error.to_string().contains("agent-cli bond"),
            "the degraded state must name the explicit way back: {error}"
        );
        assert_eq!(chain.submission_count(), 0);
    }

    /// Test (b): the marker is DURABLE -- a daemon restart AFTER an unbond
    /// still never re-bonds (the directive's "must not re-place" survives
    /// the process; sled, like the heartbeat sequence and the leaf cert).
    #[tokio::test]
    async fn the_release_marker_survives_a_daemon_restart() {
        let (identity, account, _dir) = test_identity(0x88);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_free_balance(&account, 10_000);
        // No bond record: released.
        let state_dir = tempfile::tempdir().expect("tempdir");
        {
            let local_state =
                agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
            local_state
                .record_bond_satisfied_observed(&TEST_GENESIS)
                .expect("record marker");
            // The first daemon generation ends here (its LocalState drops).
        }
        // The RESTARTED daemon: a fresh LocalState over the same directory.
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("reopen state");
        assert!(
            local_state
                .bond_satisfied_observed(&TEST_GENESIS)
                .expect("read marker"),
            "the marker survived the restart (sled, durable)"
        );

        let tick = bond_auto_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            &local_state,
        )
        .await;
        assert!(
            matches!(tick, BondTick::ReleasedAfterSatisfaction),
            "a restarted daemon still honours the release: {tick:?}"
        );
        assert_eq!(chain.submission_count(), 0, "still no submission");
    }

    /// Test (c): a FRESH chain (never satisfied -- no marker) auto-bonds
    /// exactly as before (non-regression of the amendment's required tests
    /// 1-3), and the automatic tick RECORDS the marker the moment the bond
    /// lands -- arming the release protection for later.
    #[tokio::test]
    async fn a_fresh_chain_auto_bonds_and_records_the_marker() {
        let (identity, account, _dir) = test_identity(0x99);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_free_balance(&account, MIN_PROVIDER_STAKE + 100);
        // No bond record, NO marker: a fresh chain.
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
        assert!(!local_state
            .bond_satisfied_observed(&TEST_GENESIS)
            .expect("read"));

        let tick = bond_auto_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            &local_state,
        )
        .await;
        assert!(
            matches!(tick, BondTick::Bonded { requested, stake } if requested == MIN_PROVIDER_STAKE && stake == MIN_PROVIDER_STAKE),
            "the fresh-chain auto-bond is unchanged: {tick:?}"
        );
        assert_eq!(chain.submission_count(), 1, "exactly one bond_stake");
        assert!(
            local_state
                .bond_satisfied_observed(&TEST_GENESIS)
                .expect("read"),
            "the automatic tick recorded the durable marker when the bond landed"
        );
    }

    /// Test (d): the EXPLICIT one-shot (`agent-cli bond`, the join flow's
    /// bond step) re-places a released bond -- the operator's sanctioned
    /// decision (rule 1's flip side: releasing is the operator's decision,
    /// and so is re-placing).
    #[tokio::test]
    async fn an_explicit_bond_re_places_a_released_bond() {
        let (identity, account, _dir) = test_identity(0xaa);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_free_balance(&account, 10_000);
        // No bond record: released. The marker WOULD be present (the durable
        // state recorded it) -- but the explicit path does not respect it.
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
        local_state
            .record_bond_satisfied_observed(&TEST_GENESIS)
            .expect("record marker");
        assert!(local_state
            .bond_satisfied_observed(&TEST_GENESIS)
            .expect("read"));

        let outcome = bond_once(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            ReleasePolicy::Explicit,
        )
        .await
        .expect("the explicit one-shot re-places a released bond");
        assert_eq!(
            outcome,
            BondOutcome::Bonded {
                requested: MIN_PROVIDER_STAKE,
                stake: MIN_PROVIDER_STAKE,
            }
        );
        assert_eq!(chain.submission_count(), 1, "re-placed exactly once");
    }

    /// Test (e): the loop is QUIET when the bond is satisfied -- an
    /// already-satisfied bond (with or without the marker) yields
    /// AlreadyBonded and zero submissions (the loop ends on this tick);
    /// non-regression of required test 2 at the automatic-tick level.
    #[tokio::test]
    async fn a_satisfied_bond_makes_the_loop_quiet() {
        let (identity, account, _dir) = test_identity(0xbb);
        let chain = BondMockChain::new();
        chain.with_registered(&account);
        chain.with_bond(&account, MIN_PROVIDER_STAKE + 500);
        chain.with_free_balance(&account, 0);
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");

        let tick = bond_auto_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            &local_state,
        )
        .await;
        assert!(
            matches!(tick, BondTick::AlreadyBonded { stake } if stake == MIN_PROVIDER_STAKE + 500),
            "a satisfied bond is quiet: {tick:?}"
        );
        assert_eq!(chain.submission_count(), 0, "no submission");
        // The tick also (re-)records the marker: observing a satisfied bond
        // is exactly the directive's "observed at least once".
        assert!(local_state
            .bond_satisfied_observed(&TEST_GENESIS)
            .expect("read"));
    }

    /// Issue #331: a durable marker recorded on genesis A (the previous
    /// chain, its state directory preserved by `make dev-clean`) must NOT
    /// suppress auto-bond on a FRESH genesis B. Without the genesis scoping,
    /// the B chain would stay unbonded.
    #[tokio::test]
    async fn a_marker_from_another_genesis_does_not_suppress_auto_bond() {
        let (identity, account, _dir) = test_identity(0xcc);
        let genesis_a = [0xa1u8; 32];
        let genesis_b = [0xb2u8; 32];
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
        // The previous chain (genesis A) observed a satisfied bond.
        local_state
            .record_bond_satisfied_observed(&genesis_a)
            .expect("record marker on genesis A");

        // The fresh chain (genesis B): registered, funded, no bond record.
        let mut chain = BondMockChain::new();
        chain.with_genesis(genesis_b);
        chain.with_registered(&account);
        chain.with_free_balance(&account, MIN_PROVIDER_STAKE + 100);

        let tick = bond_auto_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            &local_state,
        )
        .await;
        assert!(
            matches!(tick, BondTick::Bonded { requested, stake } if requested == MIN_PROVIDER_STAKE && stake == MIN_PROVIDER_STAKE),
            "a genesis-A marker must not block auto-bond on genesis B: {tick:?}"
        );
        assert_eq!(chain.submission_count(), 1, "exactly one bond_stake on B");
        assert!(
            local_state
                .bond_satisfied_observed(&genesis_b)
                .expect("read B"),
            "the bond landed on B, so the marker is now recorded for B"
        );
    }

    /// Issue #355: a pre-#331 unkeyed marker (no keyed marker for this
    /// genesis) must not let the automatic loop re-place a bond. It cannot
    /// say which chain it was observed on, so the loop refuses until an
    /// explicit operator bond records the keyed marker.
    #[tokio::test]
    async fn legacy_unkeyed_marker_refuses_automatic_bonding() {
        let (identity, account, _dir) = test_identity(0xdd);
        let genesis = [0xd1u8; 32];
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
        local_state
            .seed_legacy_bond_satisfied_marker_for_tests()
            .expect("seed legacy marker");

        let mut chain = BondMockChain::new();
        chain.with_genesis(genesis);
        chain.with_registered(&account);
        chain.with_free_balance(&account, MIN_PROVIDER_STAKE + 100);

        let tick = bond_auto_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            &local_state,
        )
        .await;
        assert!(
            matches!(tick, BondTick::ReleasedAfterSatisfaction),
            "a legacy marker must refuse automatic bonding: {tick:?}"
        );
        assert_eq!(chain.submission_count(), 0, "no automatic bond_stake");
        assert!(
            !local_state
                .bond_satisfied_observed(&genesis)
                .expect("read keyed"),
            "a refusal records no keyed marker"
        );
    }

    /// Issue #355: a satisfied bond observed on this chain resolves the
    /// legacy state -- the keyed marker is recorded, so a later release is
    /// refused by the normal (keyed) guard, and the legacy key no longer
    /// matters for this genesis.
    #[tokio::test]
    async fn observing_a_satisfied_bond_resolves_the_legacy_marker() {
        let (identity, account, _dir) = test_identity(0xde);
        let genesis = [0xe1u8; 32];
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
        local_state
            .seed_legacy_bond_satisfied_marker_for_tests()
            .expect("seed legacy marker");

        let mut chain = BondMockChain::new();
        chain.with_genesis(genesis);
        chain.with_registered(&account);
        chain.with_bond(&account, MIN_PROVIDER_STAKE);

        let tick = bond_auto_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            &local_state,
        )
        .await;
        assert!(
            matches!(tick, BondTick::AlreadyBonded { .. }),
            "the satisfied bond is observed: {tick:?}"
        );
        assert!(
            local_state
                .bond_satisfied_observed(&genesis)
                .expect("read keyed"),
            "observing the bond records the keyed marker for this genesis"
        );
    }

    /// Issue #355 (other-genesis case): a keyed marker for another genesis
    /// does not clear the legacy refusal on a fresh genesis.
    #[tokio::test]
    async fn legacy_marker_still_refuses_on_a_genesis_without_a_keyed_marker() {
        let (identity, account, _dir) = test_identity(0xdf);
        let genesis_a = [0xf1u8; 32];
        let genesis_b = [0xf2u8; 32];
        let state_dir = tempfile::tempdir().expect("tempdir");
        let local_state =
            agent_core::local_state::LocalState::open(state_dir.path()).expect("open state");
        local_state
            .seed_legacy_bond_satisfied_marker_for_tests()
            .expect("seed legacy marker");
        local_state
            .record_bond_satisfied_observed(&genesis_a)
            .expect("keyed marker on genesis A");

        let mut chain = BondMockChain::new();
        chain.with_genesis(genesis_b);
        chain.with_registered(&account);
        chain.with_free_balance(&account, MIN_PROVIDER_STAKE + 100);

        let tick = bond_auto_tick(
            &chain,
            &*identity,
            &account,
            MIN_PROVIDER_STAKE,
            100,
            &fast_timing(),
            &local_state,
        )
        .await;
        assert!(
            matches!(tick, BondTick::ReleasedAfterSatisfaction),
            "the legacy marker refuses on genesis B: {tick:?}"
        );
        assert_eq!(chain.submission_count(), 0, "no automatic bond_stake on B");
    }

    // --- the storage decoders' fail-closed shapes --------------------------

    #[test]
    fn provider_bond_and_balance_decoders_refuse_malformed_inputs() {
        // Active record: 9 bytes.
        let mut active = 1_000u64.to_le_bytes().to_vec();
        active.push(0);
        assert_eq!(
            decode_provider_bond(&active).expect("decode"),
            ProviderBond {
                stake: 1_000,
                exiting: false,
                available_at: None,
            }
        );
        // Truncated, unknown discriminant, short Exiting: refusals.
        assert!(decode_provider_bond(&active[..8]).is_err());
        let mut unknown = active.clone();
        unknown[8] = 2;
        assert!(decode_provider_bond(&unknown).is_err());
        let mut short_exiting = vec![0u8; 8];
        short_exiting.push(1);
        assert!(decode_provider_bond(&short_exiting).is_err());

        // frame_system Account value: the AccountInfo prefix (nonce u32 +
        // three RefCount u32s = 16 bytes), then AccountData.free (u64) at
        // offset 16 -- the layout decode_account_free_balance reads.
        let mut account_value = vec![0u8; 16];
        account_value.extend_from_slice(&42u64.to_le_bytes());
        account_value.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            decode_account_free_balance(&account_value).expect("decode"),
            42
        );
        assert!(decode_account_free_balance(&[0u8; 23]).is_err());

        // The keys carry the map shape (32-byte prefix + blake2_128 + key).
        let account = [0x11u8; 32];
        assert_eq!(providers_storage_key(&account).len(), 32 + 16 + 32);
        assert_eq!(provider_bonds_storage_key(&account).len(), 32 + 16 + 32);
        assert_eq!(account_storage_key(&account).len(), 32 + 16 + 32);
        assert_ne!(
            providers_storage_key(&account),
            provider_bonds_storage_key(&account)
        );
    }
}
