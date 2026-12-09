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
//! **Named residuals (honest, bounded):**
//!
//! - **Cross-process double-bond window.** The daemon's loop and a
//!   concurrent `agent-cli bond` / join-retry bond are two processes signing
//!   for one account. [`bond_once`] re-reads finalized state immediately
//!   before every submission and the pool rejects a same-nonce resubmission,
//!   so a double bond needs the first extrinsic to finalize inside the
//!   milliseconds between the second process's decision read and its nonce
//!   read -- rare, bounded, and recoverable (the over-reservation is visible
//!   in `ProviderBonds` and releasable by the operator's own client; the
//!   Agent itself never unbonds). Full elimination needs an idempotent
//!   bond call (chain-side, out of this amendment's scope) or cross-process
//!   coordination.
//! - **Post-slash re-bond needs the loop alive.** The loop ends once the
//!   bond is satisfied (the publish loop's shape); a later slash dropping
//!   the stake below the minimum is recovered by a restart, a join retry,
//!   or `agent-cli bond` -- not by a still-running loop. Slashing is rare
//!   (ADR-036) and the recovery paths are all loud.
//! - **An `Exiting` bond is operator territory.** The pallet refuses a
//!   top-up while the bond is `Exiting` (`AlreadyExiting`), so the loop
//!   names that state and waits; once the operator's unbonding completes and
//!   the bond record is removed, rule 2's conditions hold again and the
//!   loop re-bonds mechanically (the ADR's rule is unconditional; the warn
//!   line is the operator's signal to intervene).
//! - **No submission-time runtime-version gate here**, matching the
//!   confirmation/abandon/encryption submit paths: a runtime whose
//!   `spec_version` moved rejects the extrinsic at validation
//!   (`CheckSpecVersion`), the effect re-read never appears, and the bounded
//!   attempts expire into the loud residual above -- the build-constant
//!   drift tests are the guard, never a silent mismatch.

use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use tracing::{info, warn};

use crate::codec::{self, CodecError};
use crate::submit::{sign_and_submit, SubmitTiming};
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
}

/// Rule 2's decision as a pure function over the finalized facts:
///
/// - not registered -> [`BondPlan::NotRegistered`];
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
) -> BondPlan {
    if !registered {
        return BondPlan::NotRegistered;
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
/// (rule 2), and -- only when the decision is `Submit` -- sign and submit
/// `bond_stake(amount)` through the shared provider-signed path, then wait
/// (bounded, [`SubmitTiming`]) for the effect to appear in verified finalized
/// state. The relay's acknowledgement is never the evidence (design §4.4's
/// rule, unchanged): a timeout is an error, and the effect may still land --
/// every caller's retry is safe because the decision re-reads the bond
/// FIRST (an already-landed bond is `AlreadyBonded`, never a second
/// submission).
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
) -> Result<BondOutcome, BondError> {
    let (registered, bond, free) = read_bond_facts(verifier, account).await?;
    let plan = decide_bond(
        registered,
        bond.as_ref(),
        free,
        bond_amount,
        fee_float,
        MIN_PROVIDER_STAKE,
    );
    let amount = match plan {
        BondPlan::AlreadyBonded { stake } => {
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
        BondPlan::Submit { amount } => amount,
    };

    // The stake the finalized bond must reach for this submission to count
    // as landed: a first bond reaches `amount` (>= MinProviderStake by
    // resolve_bond_amount's contract); a top-up reaches pre-stake + amount
    // (= MinProviderStake by decide_bond's construction).
    let target = bond
        .as_ref()
        .map_or(amount, |bond| bond.stake.saturating_add(amount));

    sign_and_submit(verifier, identity, account, &bond_stake_call(amount))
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
    Failed(ChainError),
}

/// One loop iteration: [`bond_once`] mapped onto the loop's vocabulary. The
/// loop body is a pure function of the chain state, so required test 3's
/// "bounded retries" is testable without wall-clock: shortfall ticks repeat,
/// the cadence bounds them, and the moment the balance covers bond + float
/// the next tick submits exactly once.
pub async fn bond_tick(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    bond_amount: u64,
    fee_float: u64,
    timing: &SubmitTiming,
) -> BondTick {
    match bond_once(verifier, identity, account, bond_amount, fee_float, timing).await {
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
        Err(BondError::Chain(error)) => BondTick::Failed(error),
    }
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
/// - a chain `Failed` logs every tick (a verification that cannot complete
///   is never a pass);
/// - `Bonded`/`AlreadyBonded` log and end the loop.
///
/// Must be constructed from within a Tokio runtime context.
pub fn spawn_bond_loop(
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    bond_amount: u64,
    fee_float: u64,
) {
    tokio::spawn(async move {
        let timing = SubmitTiming::default();
        // The last tick's "quiet" class, for transition-only logging of the
        // two states that are normal-when-repeated (NotRegistered,
        // Unbonding) -- the shortfall/failed classes log every tick.
        let mut last_quiet: Option<&'static str> = None;
        loop {
            let tick = bond_tick(
                &*verifier,
                &*identity,
                &account,
                bond_amount,
                fee_float,
                &timing,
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
                             once the bond record is removed the loop re-bonds per rule 2"
                        );
                        last_quiet = Some("unbonding");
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
            }
            tokio::time::sleep(BOND_CHECK_INTERVAL).await;
        }
    });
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
        std::fs::write(&key_path, seed).expect("write seed key");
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
        submissions: Mutex<Vec<Vec<u8>>>,
        /// When true, a bond_stake submission writes the ProviderBonds entry
        /// (the mock's "inclusion"); when false, submissions are recorded but
        /// never land (the bounded-retry / shortfall shapes).
        bond_on_submit: bool,
    }

    impl BondMockChain {
        fn new() -> Self {
            Self {
                storage: Mutex::new(HashMap::new()),
                nonce: std::sync::atomic::AtomicU64::new(0),
                submissions: Mutex::new(Vec::new()),
                bond_on_submit: true,
            }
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

        async fn finalized_head(&self) -> Result<crate::verifier::FinalizedHead, ChainError> {
            Ok(crate::verifier::FinalizedHead {
                hash: [7u8; 32],
                number: 100,
            })
        }

        async fn runtime_version(&self) -> Result<crate::verifier::RuntimeVersionInfo, ChainError> {
            Ok(crate::verifier::RuntimeVersionInfo {
                spec_version: 14,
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

        fn genesis_hash(&self) -> Option<[u8; 32]> {
            Some([0xaa; 32])
        }

        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([0xaa; 32])
        }

        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(self.nonce.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
        }

        async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError> {
            self.submissions.lock().unwrap().push(extrinsic.to_vec());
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
                crate::encryption::SET_ENCRYPTION_KEY_CALL_INDEX
            ],
            "the Agent's ProviderRegistry write surface is exactly bond_stake + set_encryption_key"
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
            decide_bond(false, None, 1_000_000, min, 100, min),
            BondPlan::NotRegistered
        );
        // Already bonded (at or above the minimum): nothing to submit.
        assert_eq!(
            decide_bond(true, Some(&bond(2_000, false)), 0, min, 100, min),
            BondPlan::AlreadyBonded { stake: 2_000 }
        );
        // First bond, funded: submit exactly the configured amount.
        assert_eq!(
            decide_bond(true, None, min + 100, min, 100, min),
            BondPlan::Submit { amount: min }
        );
        // First bond, configured above the minimum: the configured amount.
        assert_eq!(
            decide_bond(true, None, 5_100, 5_000, 100, min),
            BondPlan::Submit { amount: 5_000 }
        );
        // Post-slash top-up: exactly the amount that reaches the minimum --
        // never more (rule 2), even when the configured amount is larger.
        assert_eq!(
            decide_bond(true, Some(&bond(400, false)), 10_000, 5_000, 100, min),
            BondPlan::Submit { amount: min - 400 }
        );
        // Under-funded: the degraded plan NAMING the missing amount.
        assert_eq!(
            decide_bond(true, None, 600, min, 100, min),
            BondPlan::Shortfall {
                free: 600,
                needed: min + 100,
                missing: min + 100 - 600,
            }
        );
        // Under-funded top-up: the shortfall is computed against the
        // top-up amount, not the full configured amount.
        assert_eq!(
            decide_bond(true, Some(&bond(400, false)), 100, 5_000, 100, min),
            BondPlan::Shortfall {
                free: 100,
                needed: (min - 400) + 100,
                missing: (min - 400) + 100 - 100,
            }
        );
        // Exiting: the pallet refuses a top-up -- named, never submitted,
        // even when the stake already satisfies the minimum.
        assert_eq!(
            decide_bond(true, Some(&bond(min, true)), 0, min, 100, min),
            BondPlan::Unbonding { stake: min }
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
        let outcome = bond_once(&chain, &*identity, &account, 5_000, 100, &fast_timing())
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
