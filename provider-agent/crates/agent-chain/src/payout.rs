//! ADR-029 Amendment 1: the Agent collects its own held escrow charges.
//!
//! `pallet-escrow` keeps a charge reserved on the payer's account until the
//! dispute window has passed. `release_payout(lease_id)` then pays it to the
//! provider recorded in the escrow. The call is permissionless (any signed
//! account may submit it, and it can pay nobody else). The provider is the
//! party that wants the money, so its Agent is the normal caller: no central
//! service has to be up for a payout.
//!
//! **Why a retry cannot pay twice.** The pallet removes a tranche in the same
//! call that pays it, so a second call finds nothing due and is refused. What
//! a retry can waste is a fee, which is bounded three ways:
//!
//! - an attempt is written to local state before it is sent, so a restart does
//!   not re-send a call that may still be included;
//! - a call is re-sent only after its mortal era is over, and after
//!   [`MAX_ATTEMPTS`] for one hold only once a day;
//! - `chain.payout_release_daily_limit` caps the calls per day over all leases.
//!
//! The Agent decides from verified finalized state, and success is the hold
//! disappearing from that state, never the relay's acknowledgement.
//!
//! **A lost disk.** Workload records only say which leases to look at first.
//! The Agent also walks `PayoutHolds` for escrows that name its account
//! ([`discover`]), at start-up and then about once an hour, so restoring the
//! identity key is enough to collect what is held. The walk is bounded per
//! pass and resumes where it stopped.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use agent_core::local_state::{
    LocalState, LocalStateError, MeteringFloor, PayoutAttempt, UsageTotals,
};
use tracing::{info, warn};

use crate::codec::{self, CodecError};
use crate::submit::{sign_and_submit, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// `pallet-escrow`'s runtime pallet name in storage keys.
pub const ESCROW_PALLET_NAME: &str = "Escrow";
/// `pallet-escrow`'s runtime pallet index.
pub const ESCROW_PALLET_INDEX: u8 = 17;
/// `release_payout`'s call index in `pallet-escrow`.
pub const RELEASE_PAYOUT_CALL_INDEX: u8 = 10;

/// Blocks a sent call may still be included in (its mortal era).
pub const RESUBMIT_AFTER_BLOCKS: u64 = 64;
/// Calls for one hold before the Agent slows down to one a day.
pub const MAX_ATTEMPTS: u32 = 3;
/// One day of 3 s blocks: the slow retry cadence and the budget window.
pub const DAY_BLOCKS: u64 = 28_800;
/// The runtime's `EscrowDisputeWindow`: a pause or a lapsed dispute gives a
/// held charge this long again.
pub const DISPUTE_WINDOW_BLOCKS: u64 = DAY_BLOCKS / 48;
/// The runtime's `EscrowDisputeLapse`: a dispute nobody rules on ends.
pub const DISPUTE_LAPSE_BLOCKS: u64 = 7 * DAY_BLOCKS;
/// Amounts below this would not cover the call's own fee.
pub const MIN_RELEASE_AMOUNT: u64 = 8;

/// Builds the `release_payout(lease_id)` call bytes.
pub fn release_payout_call(lease_id: u64) -> Vec<u8> {
    let mut call = vec![ESCROW_PALLET_INDEX, RELEASE_PAYOUT_CALL_INDEX];
    call.extend_from_slice(&lease_id.to_le_bytes());
    call
}

/// `pallet_escrow::PayoutHolds[lease_id]`.
pub fn payout_hold_storage_key(lease_id: u64) -> Vec<u8> {
    codec::map_storage_key(
        ESCROW_PALLET_NAME,
        "PayoutHolds",
        &codec::encode_u64_key(lease_id),
    )
}

/// The `PayoutHolds` enumeration prefix.
pub fn payout_holds_map_prefix() -> Vec<u8> {
    let mut key = codec::twox128(ESCROW_PALLET_NAME.as_bytes()).to_vec();
    key.extend_from_slice(&codec::twox128(b"PayoutHolds"));
    key
}

/// The lease id in a `PayoutHolds` key: prefix, 16 hash bytes, then the id.
fn lease_id_of_hold_key(key: &[u8]) -> Result<u64, CodecError> {
    key.get(48..)
        .and_then(|id| <[u8; 8]>::try_from(id).ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| {
            CodecError::InvalidFormat(format!(
                "PayoutHolds key of {} bytes: runtime layout drift?",
                key.len()
            ))
        })
}

/// `pallet_escrow::Escrows[lease_id]`.
pub fn escrow_storage_key(lease_id: u64) -> Vec<u8> {
    codec::map_storage_key(
        ESCROW_PALLET_NAME,
        "Escrows",
        &codec::encode_u64_key(lease_id),
    )
}

/// `pallet_escrow::EscrowPaused` (absent means false).
pub fn escrow_paused_storage_key() -> Vec<u8> {
    let mut key = codec::twox128(ESCROW_PALLET_NAME.as_bytes()).to_vec();
    key.extend_from_slice(&codec::twox128(b"EscrowPaused"));
    key
}

/// One held amount and the block after which it can be paid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tranche {
    pub amount: u64,
    pub release_at: u32,
}

/// `pallet_escrow::PayoutHold`: `older` always falls due first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayoutHold {
    pub older: Tranche,
    pub newer: Option<Tranche>,
}

/// What the Agent reads from `pallet_escrow::EscrowRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscrowFacts {
    pub provider: [u8; 32],
    pub disputed: bool,
    /// Open: neither completed, refunded, disputed nor degraded.
    pub funded: bool,
    pub last_evidence_sequence: u64,
    /// Unix seconds.
    pub last_period_end: u64,
}

struct Reader<'a> {
    bytes: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.bytes.len() < n {
            return Err(CodecError::InvalidFormat(format!(
                "{} is truncated: runtime layout drift?",
                self.what
            )));
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(bytes))
    }

    /// The `Option` prefix byte.
    fn some(&mut self) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidFormat(format!(
                "{}: Option prefix {other}: runtime layout drift?",
                self.what
            ))),
        }
    }

    fn finish(self) -> Result<(), CodecError> {
        if !self.bytes.is_empty() {
            return Err(CodecError::InvalidFormat(format!(
                "{} has {} unread bytes: runtime layout drift?",
                self.what,
                self.bytes.len()
            )));
        }
        Ok(())
    }
}

pub fn decode_payout_hold(bytes: &[u8]) -> Result<PayoutHold, CodecError> {
    let mut reader = Reader {
        bytes,
        what: "PayoutHolds value",
    };
    let older = Tranche {
        amount: reader.u64()?,
        release_at: reader.u32()?,
    };
    let newer = if reader.some()? {
        Some(Tranche {
            amount: reader.u64()?,
            release_at: reader.u32()?,
        })
    } else {
        None
    };
    reader.finish()?;
    Ok(PayoutHold { older, newer })
}

/// Decodes a whole `EscrowRecord`, so that a layout change is refused rather
/// than misread.
pub fn decode_escrow_facts(bytes: &[u8]) -> Result<EscrowFacts, CodecError> {
    let mut reader = Reader {
        bytes,
        what: "Escrows value",
    };
    reader.take(32)?; // payer
    let mut provider = [0u8; 32];
    provider.copy_from_slice(reader.take(32)?);
    reader.take(8 + 8 + 4 * 8 + 2)?; // lease_id .. metering_schema_version
    let last_evidence_sequence = reader.u64()?;
    let state = reader.u8()?;
    if state > 4 {
        return Err(CodecError::InvalidFormat(format!(
            "EscrowState discriminant {state} outside 0..=4: runtime layout drift?"
        )));
    }
    reader.u32()?; // funded_at
    if reader.some()? {
        reader.u32()?; // settled_at
    }
    reader.take(1 + 8)?; // disputed_once, cumulative_charged
    let last_period_end = reader.u64()?;
    for _ in 0..2 {
        // last_period_end_block, last_streamed_at
        if reader.some()? {
            reader.u32()?;
        }
    }
    reader.finish()?;
    Ok(EscrowFacts {
        provider,
        // `EscrowState::Disputed` is the fourth variant.
        disputed: state == 3,
        funded: state == 0,
        last_evidence_sequence,
        last_period_end,
    })
}

/// What a statement of `totals` would collect over what is already settled.
pub fn unsettled_charge(price: &Price, totals: &UsageTotals, settled: &MeteringFloor) -> u64 {
    let network = totals
        .network_egress_mb
        .saturating_add(totals.network_ingress_mb);
    [
        (
            totals.cpu_core_seconds,
            settled.cpu_core_seconds,
            price.cpu_core_second,
        ),
        (
            totals.ram_mb_seconds,
            settled.ram_mb_seconds,
            price.ram_mb_second,
        ),
        (
            totals.storage_gb_seconds,
            settled.storage_gb_seconds,
            price.storage_gb_second,
        ),
        (network, settled.network_mb, price.network_mb),
    ]
    .into_iter()
    .fold(0u64, |sum, (total, before, unit)| {
        sum.saturating_add(total.saturating_sub(before).saturating_mul(unit))
    })
}

/// What a dispute or an emergency pause changes for an escrow (ADR-029
/// Amendment 2), read from finalized state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    /// A dispute is open and has not lapsed: nothing moves.
    pub disputed: bool,
    /// The escrow takes statements: it is `Funded`, or a lapsed dispute
    /// returns it to that state with the next call.
    pub takes_statements: bool,
    /// Every deadline of the escrow starts again from this block.
    pub reopened_at: Option<u64>,
}

impl Standing {
    /// The first block after which a held charge can be paid again.
    pub fn payouts_not_before(&self) -> u64 {
        self.reopened_at
            .map_or(0, |at| at.saturating_add(DISPUTE_WINDOW_BLOCKS))
    }
}

pub fn resumed_at_storage_key() -> Vec<u8> {
    let mut key = codec::twox128(ESCROW_PALLET_NAME.as_bytes()).to_vec();
    key.extend_from_slice(&codec::twox128(b"ResumedAt"));
    key
}

pub fn dispute_storage_key(lease_id: u64) -> Vec<u8> {
    codec::map_storage_key(
        ESCROW_PALLET_NAME,
        "Disputes",
        &codec::encode_u64_key(lease_id),
    )
}

pub fn lapsed_dispute_storage_key(lease_id: u64) -> Vec<u8> {
    codec::map_storage_key(
        ESCROW_PALLET_NAME,
        "LapsedDisputes",
        &codec::encode_u64_key(lease_id),
    )
}

/// `(since, returns to Funded)` of a `Disputes` value.
fn decode_open_dispute(bytes: &[u8]) -> Result<(u32, bool), CodecError> {
    let mut reader = Reader {
        bytes,
        what: "Disputes value",
    };
    reader.take(32)?; // opener
    let since = reader.u32()?;
    let from = reader.u8()?;
    reader.u64()?; // deposit
    reader.finish()?;
    Ok((since, from == 0))
}

/// `lapsed_at` of a `LapsedDisputes` value.
fn decode_lapsed_dispute(bytes: &[u8]) -> Result<u32, CodecError> {
    let mut reader = Reader {
        bytes,
        what: "LapsedDisputes value",
    };
    reader.take(32)?; // opener
    let lapsed_at = reader.u32()?;
    reader.finish()?;
    Ok(lapsed_at)
}

/// The escrow's standing at the finalized block `head`. A call built on `head`
/// is included later, so a dispute that is due here has lapsed for it.
pub async fn read_standing(
    verifier: &dyn ChainVerifier,
    lease_id: u64,
    escrow: &EscrowFacts,
    head: u64,
) -> Result<Standing, ReleaseError> {
    let resumed_at = match verifier
        .read_storage_finalized(&resumed_at_storage_key())
        .await?
    {
        Some(bytes) => {
            let mut reader = Reader {
                bytes: &bytes,
                what: "ResumedAt value",
            };
            let block = reader.u32()?;
            reader.finish()?;
            Some(u64::from(block))
        }
        None => None,
    };
    let lapsed_at = verifier
        .read_storage_finalized(&lapsed_dispute_storage_key(lease_id))
        .await?
        .map(|bytes| decode_lapsed_dispute(&bytes))
        .transpose()?
        .map(u64::from);
    let mut standing = Standing {
        disputed: escrow.disputed,
        takes_statements: escrow.funded,
        reopened_at: resumed_at.max(lapsed_at),
    };
    if !escrow.disputed {
        return Ok(standing);
    }
    // No entry: a dispute from before the lapse existed, which never ends.
    let Some(bytes) = verifier
        .read_storage_finalized(&dispute_storage_key(lease_id))
        .await?
    else {
        return Ok(standing);
    };
    let (since, to_funded) = decode_open_dispute(&bytes)?;
    let lapses_at = u64::from(since)
        .max(resumed_at.unwrap_or(0))
        .saturating_add(DISPUTE_LAPSE_BLOCKS);
    if head >= lapses_at {
        standing.disputed = false;
        standing.takes_statements = to_funded;
        standing.reopened_at = standing.reopened_at.max(Some(lapses_at));
    }
    Ok(standing)
}

/// What the tenant committed at funding, for the check the Agent makes before
/// it starts a workload (`crate::terms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FundedTerms {
    pub payer: [u8; 32],
    pub provider: [u8; 32],
    pub lease_id: u64,
    pub max_charge: u64,
    pub price: Price,
    pub schema_version: u16,
    /// Open: neither completed, refunded, disputed nor degraded.
    pub funded: bool,
    /// Completed, refunded or degraded: nothing more can ever be charged.
    pub closed: bool,
    pub cumulative_charged: u64,
}

/// `pallet_escrow::PriceSchedule`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Price {
    pub cpu_core_second: u64,
    pub ram_mb_second: u64,
    pub storage_gb_second: u64,
    pub network_mb: u64,
}

/// `pallet_escrow::UsageLimits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub cpu_millicores: u32,
    pub ram_mb: u64,
    pub storage_gb: u64,
    pub network_mb_per_second: u64,
}

/// Decodes a whole `EscrowRecord`, like [`decode_escrow_facts`].
pub fn decode_funded_terms(bytes: &[u8]) -> Result<FundedTerms, CodecError> {
    let facts = decode_escrow_facts(bytes)?;
    let mut reader = Reader {
        bytes,
        what: "Escrows value",
    };
    let mut payer = [0u8; 32];
    payer.copy_from_slice(reader.take(32)?);
    reader.take(32)?; // provider
    let lease_id = reader.u64()?;
    let max_charge = reader.u64()?;
    let price = Price {
        cpu_core_second: reader.u64()?,
        ram_mb_second: reader.u64()?,
        storage_gb_second: reader.u64()?,
        network_mb: reader.u64()?,
    };
    let mut schema = [0u8; 2];
    schema.copy_from_slice(reader.take(2)?);
    reader.take(8)?; // last_evidence_sequence
    let state = reader.u8()?;
    reader.u32()?; // funded_at
    if reader.some()? {
        reader.u32()?; // settled_at
    }
    reader.take(1)?; // disputed_once
    let cumulative_charged = reader.u64()?;
    Ok(FundedTerms {
        payer,
        provider: facts.provider,
        lease_id,
        max_charge,
        price,
        schema_version: u16::from_le_bytes(schema),
        funded: facts.funded,
        closed: matches!(state, 1 | 2 | 4),
        cumulative_charged,
    })
}

/// `pallet_escrow::EscrowTerms[lease_id]`: the usage limits of a funded escrow.
pub fn billing_limits_storage_key(lease_id: u64) -> Vec<u8> {
    codec::map_storage_key(
        ESCROW_PALLET_NAME,
        "EscrowTerms",
        &codec::encode_u64_key(lease_id),
    )
}

pub fn decode_billing_limits(bytes: &[u8]) -> Result<Limits, CodecError> {
    let mut reader = Reader {
        bytes,
        what: "EscrowTerms value",
    };
    let limits = Limits {
        cpu_millicores: reader.u32()?,
        ram_mb: reader.u64()?,
        storage_gb: reader.u64()?,
        network_mb_per_second: reader.u64()?,
    };
    reader.u64()?; // funded_at_secs
    reader.finish()?;
    Ok(limits)
}

/// `pallet_escrow::SettledUsage[lease_id]` (absent means all zero).
pub fn settled_usage_storage_key(lease_id: u64) -> Vec<u8> {
    codec::map_storage_key(
        ESCROW_PALLET_NAME,
        "SettledUsage",
        &codec::encode_u64_key(lease_id),
    )
}

/// The totals the chain has settled for a lease of this `account`, with the
/// last statement it accepted. `None` when there is no escrow, or it pays
/// another provider.
pub async fn read_metering_floor(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    lease_id: u64,
) -> Result<Option<MeteringFloor>, ReleaseError> {
    verifier.readiness().await?;
    let Some(escrow) = verifier
        .read_storage_finalized(&escrow_storage_key(lease_id))
        .await?
    else {
        return Ok(None);
    };
    let escrow = decode_escrow_facts(&escrow)?;
    if &escrow.provider != account {
        return Ok(None);
    }
    let totals = match verifier
        .read_storage_finalized(&settled_usage_storage_key(lease_id))
        .await?
    {
        Some(bytes) => decode_settled_usage(&bytes)?,
        None => MeteringFloor::default(),
    };
    Ok(Some(MeteringFloor {
        last_sequence: escrow.last_evidence_sequence,
        last_period_end: escrow.last_period_end,
        ..totals
    }))
}

/// Decodes `pallet_escrow::UsageTotals`. The sequence and period end, which
/// the escrow record holds, are left at zero.
pub fn decode_settled_usage(bytes: &[u8]) -> Result<MeteringFloor, CodecError> {
    let mut reader = Reader {
        bytes,
        what: "SettledUsage value",
    };
    let totals = MeteringFloor {
        cpu_core_seconds: reader.u64()?,
        ram_mb_seconds: reader.u64()?,
        storage_gb_seconds: reader.u64()?,
        network_mb: reader.u64()?,
        gpu_seconds: reader.u64()?,
        ..MeteringFloor::default()
    };
    reader.finish()?;
    Ok(totals)
}

/// What [`decide_release`] concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleasePlan {
    /// Send `release_payout`: `amount` is due, `release_at` names the hold.
    Submit {
        release_at: u32,
        amount: u64,
    },
    NothingHeld,
    /// The escrow pays another provider.
    NotOurs,
    Paused,
    /// An open dispute freezes the escrow.
    Disputed,
    /// The hold has not ended.
    NotDue {
        release_at: u32,
    },
    BelowMinimum {
        amount: u64,
    },
    /// A call already sent for this hold may still be included.
    InFlight,
    /// Too many calls for this hold; the next one waits a day.
    BackingOff,
}

/// The decision over finalized facts. `head` is the finalized block number; a
/// call built on it is included in a later block, so `head > release_at` is
/// past the pallet's own condition.
pub fn decide_release(
    account: &[u8; 32],
    escrow: Option<&EscrowFacts>,
    hold: Option<&PayoutHold>,
    paused: bool,
    head: u64,
    previous: Option<&PayoutAttempt>,
    not_before: u64,
) -> ReleasePlan {
    let (Some(escrow), Some(hold)) = (escrow, hold) else {
        return ReleasePlan::NothingHeld;
    };
    if &escrow.provider != account {
        return ReleasePlan::NotOurs;
    }
    if paused {
        return ReleasePlan::Paused;
    }
    if escrow.disputed {
        return ReleasePlan::Disputed;
    }
    let release_at = hold.older.release_at;
    if head <= u64::from(release_at).max(not_before) {
        return ReleasePlan::NotDue { release_at };
    }
    let mut amount = hold.older.amount;
    if let Some(newer) = hold.newer {
        if head > u64::from(newer.release_at).max(not_before) {
            amount = amount.saturating_add(newer.amount);
        }
    }
    if amount < MIN_RELEASE_AMOUNT {
        return ReleasePlan::BelowMinimum { amount };
    }
    if let Some(previous) = previous.filter(|previous| previous.release_at == release_at) {
        let age = head.saturating_sub(previous.submitted_at_block);
        if age < RESUBMIT_AFTER_BLOCKS {
            return ReleasePlan::InFlight;
        }
        if previous.attempts >= MAX_ATTEMPTS && age < DAY_BLOCKS {
            return ReleasePlan::BackingOff;
        }
    }
    ReleasePlan::Submit { release_at, amount }
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error("local state: {0}")]
    LocalState(#[from] LocalStateError),
    #[error("could not remove the workload before closing: {0}")]
    Retire(String),
    #[error("could not measure the workload: {0}")]
    Sample(String),
}

/// What [`release_once`] did for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// Nothing was sent, for the reason given.
    Waiting(ReleasePlan),
    /// The day's fee budget is spent; nothing was sent.
    BudgetSpent,
    /// The hold is gone from finalized state.
    Released { amount: u64 },
    /// Sent, but the hold is still there after the bounded wait.
    Unconfirmed,
}

pub(crate) async fn read_hold(
    verifier: &dyn ChainVerifier,
    lease_id: u64,
) -> Result<Option<PayoutHold>, ReleaseError> {
    Ok(verifier
        .read_storage_finalized(&payout_hold_storage_key(lease_id))
        .await?
        .map(|bytes| decode_payout_hold(&bytes))
        .transpose()?)
}

/// One lease: read the finalized facts, decide, and only when a payout is due
/// record the attempt, sign and submit, then wait (bounded) for the hold to
/// leave finalized state.
pub async fn release_once(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    local_state: &LocalState,
    lease_id: u64,
    daily_limit: u32,
    timing: &SubmitTiming,
) -> Result<ReleaseOutcome, ReleaseError> {
    let Some(hold) = read_hold(verifier, lease_id).await? else {
        return Ok(ReleaseOutcome::Waiting(ReleasePlan::NothingHeld));
    };
    let escrow = verifier
        .read_storage_finalized(&escrow_storage_key(lease_id))
        .await?
        .map(|bytes| decode_escrow_facts(&bytes))
        .transpose()?;
    let paused = verifier
        .read_storage_finalized(&escrow_paused_storage_key())
        .await?
        .is_some_and(|bytes| bytes != [0]);
    let head = verifier.finalized_head().await?.number;
    let genesis = verifier.signing_genesis_hash().await?;
    let previous = local_state.payout_attempt(&genesis, lease_id)?;
    let (escrow, not_before) = match escrow {
        Some(mut facts) => {
            let standing = read_standing(verifier, lease_id, &facts, head).await?;
            facts.disputed = standing.disputed;
            (Some(facts), standing.payouts_not_before())
        }
        None => (None, 0),
    };

    let plan = decide_release(
        account,
        escrow.as_ref(),
        Some(&hold),
        paused,
        head,
        previous.as_ref(),
        not_before,
    );
    let ReleasePlan::Submit { release_at, amount } = plan else {
        return Ok(ReleaseOutcome::Waiting(plan));
    };
    if !local_state.record_payout_submission(
        &genesis,
        lease_id,
        release_at,
        head,
        DAY_BLOCKS,
        daily_limit,
    )? {
        return Ok(ReleaseOutcome::BudgetSpent);
    }
    sign_and_submit(verifier, identity, account, &release_payout_call(lease_id)).await?;

    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        match read_hold(verifier, lease_id).await {
            // Gone, or the newer tranche took the paid one's place.
            Ok(current) if current.is_none_or(|current| current.older.release_at != release_at) => {
                return Ok(ReleaseOutcome::Released { amount });
            }
            Ok(_) => {}
            Err(error) => {
                warn!(%error, lease_id, "payout finality wait: the finalized read failed; polling on")
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(ReleaseOutcome::Unconfirmed);
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

/// Keys per `state_getKeysPaged` call of the walk.
const SCAN_PAGE_COUNT: u32 = 256;
/// Pages per pass: one escrow read per key, so at most 1024 reads a minute.
const SCAN_PAGES_PER_PASS: usize = 4;
/// Passes between two complete walks of `PayoutHolds`.
const SWEEPS_BETWEEN_SCANS: u32 = 60;

/// Leases with held charges for this account, found on the chain itself.
#[derive(Debug, Default)]
pub struct Discovery {
    /// Where the walk resumes; `None` starts it over.
    cursor: Option<Vec<u8>>,
    /// Passes left before the next walk starts.
    idle_passes: u32,
    leases: BTreeSet<u64>,
}

/// One bounded pass of the walk over `PayoutHolds`: every held escrow that
/// pays `account` is added to `discovery`. The cursor moves only past keys
/// that were checked, so a failed read is retried by the next pass.
pub async fn discover(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
    discovery: &mut Discovery,
) -> Result<(), ReleaseError> {
    if discovery.idle_passes > 0 {
        discovery.idle_passes -= 1;
        return Ok(());
    }
    let prefix = payout_holds_map_prefix();
    for _page in 0..SCAN_PAGES_PER_PASS {
        let mut page = verifier
            .read_storage_keys_paged(&prefix, SCAN_PAGE_COUNT, discovery.cursor.as_deref())
            .await?;
        let full = page.len() >= SCAN_PAGE_COUNT as usize;
        // Sources differ on whether the start key is included.
        if let Some(last) = discovery.cursor.as_ref() {
            page.retain(|key| key > last);
        }
        let empty = page.is_empty();
        for key in page {
            let lease_id = lease_id_of_hold_key(&key)?;
            let escrow = verifier
                .read_storage_finalized(&escrow_storage_key(lease_id))
                .await?
                .map(|bytes| decode_escrow_facts(&bytes))
                .transpose()?;
            if escrow.is_some_and(|escrow| &escrow.provider == account) {
                discovery.leases.insert(lease_id);
            }
            discovery.cursor = Some(key);
        }
        if empty || !full {
            discovery.cursor = None;
            discovery.idle_passes = SWEEPS_BETWEEN_SCANS;
            break;
        }
    }
    Ok(())
}

/// One pass over the leases of this Agent's workload records and those found
/// by [`discover`], one lease at a time. A failure on one lease is logged and
/// does not stop the others.
pub async fn sweep(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    local_state: &LocalState,
    daily_limit: u32,
    timing: &SubmitTiming,
    discovery: &mut Discovery,
) -> Result<(), ReleaseError> {
    // Runtime version and finality lag first: the layouts decoded above are
    // only valid for the runtime this build expects.
    verifier.readiness().await?;
    if let Err(error) = discover(verifier, account, discovery).await {
        warn!(%error, "reading held payouts from the chain failed; retried later");
    }
    let mut leases = discovery.leases.clone();
    leases.extend(
        local_state
            .chain_workloads()?
            .iter()
            .filter_map(|record| record.lease_id.parse::<u64>().ok()),
    );
    for lease_id in leases {
        match release_once(
            verifier,
            identity,
            account,
            local_state,
            lease_id,
            daily_limit,
            timing,
        )
        .await
        {
            Ok(ReleaseOutcome::Released { amount }) => {
                info!(lease_id, amount, "held escrow charge paid (release_payout)")
            }
            Ok(ReleaseOutcome::Unconfirmed) => warn!(
                lease_id,
                "release_payout sent but the hold is still there; re-checked after its era"
            ),
            Ok(ReleaseOutcome::BudgetSpent) => {
                warn!(
                    daily_limit,
                    "release_payout daily fee budget spent; held charges wait"
                );
                break;
            }
            Ok(ReleaseOutcome::Waiting(ReleasePlan::NothingHeld | ReleasePlan::NotOurs)) => {
                discovery.leases.remove(&lease_id);
            }
            Ok(ReleaseOutcome::Waiting(_)) => {}
            Err(error) => warn!(%error, lease_id, "payout release failed; retried later"),
        }
    }
    Ok(())
}

/// The sweep's cadence. Holds last many minutes, so a slow one is enough.
pub const PAYOUT_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// The daemon's payout loop (`verify` and `pull` modes), which also closes the
/// escrows nobody else closed ([`crate::closing`]). A `daily_limit` of 0 starts
/// nothing. Must be constructed from within a Tokio runtime context.
pub fn spawn_payout_loop(
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    local_state: Arc<LocalState>,
    daily_limit: u32,
    close_wait_secs: u64,
    retirer: Arc<dyn crate::closing::Retire>,
) {
    if daily_limit == 0 {
        info!("chain.payout_release_daily_limit = 0: this Agent neither calls release_payout nor closes escrows");
        return;
    }
    tokio::spawn(async move {
        let timing = SubmitTiming::default();
        let mut discovery = Discovery::default();
        let mut closed = BTreeSet::new();
        let mut given_up = BTreeSet::new();
        loop {
            if let Err(error) = sweep(
                &*verifier,
                &*identity,
                &account,
                &local_state,
                daily_limit,
                &timing,
                &mut discovery,
            )
            .await
            {
                warn!(%error, "payout sweep skipped; retried later");
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let closer = crate::closing::Closer {
                verifier: &*verifier,
                identity: &*identity,
                account: &account,
                local_state: &local_state,
                retirer: &*retirer,
                wait_blocks: crate::closing::wait_blocks(close_wait_secs),
                daily_limit,
                timing: &timing,
            };
            if let Err(error) =
                crate::closing::sweep(&closer, now, &mut closed, &mut given_up).await
            {
                warn!(%error, "closing sweep skipped; retried later");
            }
            tokio::time::sleep(PAYOUT_CHECK_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;
    use agent_core::local_state::{WorkloadPhase, WorkloadRecord};
    use std::sync::atomic::Ordering;

    const GENESIS: [u8; 32] = [0xaa; 32];
    const LEASE: u64 = 7;

    fn test_identity() -> (Arc<dyn IdentityManager>, [u8; 32], tempfile::TempDir) {
        let seed = [0x5b; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity from seed");
        let account = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        (Arc::new(identity), account, dir)
    }

    fn fast_timing() -> SubmitTiming {
        SubmitTiming {
            finality_wait: Duration::from_millis(100),
            poll_interval: Duration::from_millis(10),
            max_attempts: 1,
            retry_backoff: Duration::from_millis(1),
        }
    }

    fn escrow_bytes(provider: &[u8; 32], state: u8) -> Vec<u8> {
        let mut value = vec![0x22; 32];
        value.extend_from_slice(provider);
        value.extend_from_slice(&[0; 8 + 8 + 4 * 8 + 2 + 8]);
        value.push(state);
        value.extend_from_slice(&[0; 4]); // funded_at
        value.push(0); // settled_at
        value.extend_from_slice(&[0; 1 + 8 + 8]);
        value.extend_from_slice(&[0, 0]); // the two trailing options
        value
    }

    fn hold_bytes(hold: &PayoutHold) -> Vec<u8> {
        let mut value = hold.older.amount.to_le_bytes().to_vec();
        value.extend_from_slice(&hold.older.release_at.to_le_bytes());
        match hold.newer {
            Some(newer) => {
                value.push(1);
                value.extend_from_slice(&newer.amount.to_le_bytes());
                value.extend_from_slice(&newer.release_at.to_le_bytes());
            }
            None => value.push(0),
        }
        value
    }

    fn hold(amount: u64, release_at: u32) -> PayoutHold {
        PayoutHold {
            older: Tranche { amount, release_at },
            newer: None,
        }
    }

    fn seed(chain: &TestChain, lease_id: u64, account: &[u8; 32], state: u8, held: PayoutHold) {
        let mut storage = chain.storage.lock().unwrap();
        storage.insert(escrow_storage_key(lease_id), escrow_bytes(account, state));
        storage.insert(payout_hold_storage_key(lease_id), hold_bytes(&held));
    }

    fn set_head(chain: &TestChain, number: u64) {
        chain.finalized_number.store(number, Ordering::SeqCst);
    }

    async fn release(
        chain: &TestChain,
        identity: &dyn IdentityManager,
        account: &[u8; 32],
        state: &LocalState,
        limit: u32,
    ) -> ReleaseOutcome {
        release_once(
            chain,
            identity,
            account,
            state,
            LEASE,
            limit,
            &fast_timing(),
        )
        .await
        .expect("release_once")
    }

    #[test]
    fn release_payout_call_is_pallet_17_call_10() {
        assert_eq!(release_payout_call(1), [17, 10, 1, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn decide_release_counts_only_the_due_tranches() {
        let account = [1u8; 32];
        let escrow = EscrowFacts {
            provider: account,
            last_evidence_sequence: 0,
            last_period_end: 0,
            funded: true,
            disputed: false,
        };
        let held = PayoutHold {
            older: Tranche {
                amount: 40,
                release_at: 200,
            },
            newer: Some(Tranche {
                amount: 60,
                release_at: 300,
            }),
        };
        let plan =
            |head| decide_release(&account, Some(&escrow), Some(&held), false, head, None, 0);
        assert_eq!(plan(200), ReleasePlan::NotDue { release_at: 200 });
        assert_eq!(
            plan(201),
            ReleasePlan::Submit {
                release_at: 200,
                amount: 40
            }
        );
        assert_eq!(
            plan(301),
            ReleasePlan::Submit {
                release_at: 200,
                amount: 100
            }
        );
        assert_eq!(
            decide_release(&[2; 32], Some(&escrow), Some(&held), false, 301, None, 0),
            ReleasePlan::NotOurs
        );
        assert_eq!(
            decide_release(&account, Some(&escrow), Some(&held), true, 301, None, 0),
            ReleasePlan::Paused
        );
        assert_eq!(
            decide_release(
                &account,
                Some(&escrow),
                Some(&hold(4, 1)),
                false,
                9,
                None,
                0
            ),
            ReleasePlan::BelowMinimum { amount: 4 }
        );
    }

    #[tokio::test]
    async fn a_lapsed_dispute_or_a_pause_starts_the_deadlines_again() {
        let chain = TestChain::new();
        let put = |key: Vec<u8>, value: Vec<u8>| {
            chain.storage.lock().unwrap().insert(key, value);
        };
        let account = [1u8; 32];
        let disputed = EscrowFacts {
            provider: account,
            last_evidence_sequence: 0,
            last_period_end: 0,
            funded: false,
            disputed: true,
        };
        let chain_ref = &chain;
        let standing = move |facts: EscrowFacts, head| async move {
            read_standing(chain_ref, 7, &facts, head).await
        };
        // A dispute from before the lapse existed never ends.
        assert!(standing(disputed, u64::MAX).await.unwrap().disputed);

        let mut entry = vec![0x22; 32];
        entry.extend_from_slice(&50u32.to_le_bytes());
        entry.push(0);
        entry.extend_from_slice(&10u64.to_le_bytes());
        put(dispute_storage_key(7), entry);
        let lapses_at = 50 + DISPUTE_LAPSE_BLOCKS;
        assert!(standing(disputed, lapses_at - 1).await.unwrap().disputed);
        let lapsed = standing(disputed, lapses_at).await.unwrap();
        assert!(!lapsed.disputed && lapsed.takes_statements);
        assert_eq!(
            lapsed.payouts_not_before(),
            lapses_at + DISPUTE_WINDOW_BLOCKS
        );

        // Time under a pause does not count toward the lapse.
        put(resumed_at_storage_key(), 200u32.to_le_bytes().to_vec());
        assert!(standing(disputed, lapses_at).await.unwrap().disputed);
        let funded = EscrowFacts {
            funded: true,
            disputed: false,
            ..disputed
        };
        assert_eq!(standing(funded, 300).await.unwrap().reopened_at, Some(200));

        // A held charge waits a full window from there.
        let held = hold(40, 100);
        let plan =
            |head| decide_release(&account, Some(&funded), Some(&held), false, head, None, 800);
        assert_eq!(plan(800), ReleasePlan::NotDue { release_at: 100 });
        assert_eq!(
            plan(801),
            ReleasePlan::Submit {
                release_at: 100,
                amount: 40
            }
        );
    }

    /// The runtime pins the same file: a runtime that changes a window fails
    /// its own tests until the Agent follows.
    #[test]
    fn the_mirrored_windows_are_the_runtimes() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../../sdk/vectors/escrow-windows.json"))
                .unwrap();
        assert_eq!(vector["dispute_window_blocks"], DISPUTE_WINDOW_BLOCKS);
        assert_eq!(vector["dispute_lapse_blocks"], DISPUTE_LAPSE_BLOCKS);
    }

    #[test]
    fn repeated_calls_for_one_hold_slow_down_to_one_a_day() {
        let account = [1u8; 32];
        let escrow = EscrowFacts {
            provider: account,
            last_evidence_sequence: 0,
            last_period_end: 0,
            funded: true,
            disputed: false,
        };
        let held = hold(40, 100);
        let previous = PayoutAttempt {
            release_at: 100,
            attempts: MAX_ATTEMPTS,
            submitted_at_block: 1_000,
        };
        let plan = |head| {
            decide_release(
                &account,
                Some(&escrow),
                Some(&held),
                false,
                head,
                Some(&previous),
                0,
            )
        };
        assert_eq!(
            plan(1_000 + RESUBMIT_AFTER_BLOCKS - 1),
            ReleasePlan::InFlight
        );
        assert_eq!(plan(1_000 + RESUBMIT_AFTER_BLOCKS), ReleasePlan::BackingOff);
        assert!(matches!(
            plan(1_000 + DAY_BLOCKS),
            ReleasePlan::Submit { .. }
        ));
    }

    #[tokio::test]
    async fn an_open_dispute_sends_nothing() {
        let (identity, account, _dir) = test_identity();
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path()).expect("state");
        let chain = TestChain::new();
        seed(&chain, LEASE, &account, 3, hold(50, 10));

        assert_eq!(
            release(&chain, &*identity, &account, &state, 20).await,
            ReleaseOutcome::Waiting(ReleasePlan::Disputed)
        );
        assert_eq!(chain.submission_count(), 0);

        // Resolved: the hold is paid by the Agent again.
        seed(&chain, LEASE, &account, 0, hold(50, 10));
        release(&chain, &*identity, &account, &state, 20).await;
        assert_eq!(chain.submission_count(), 1);
    }

    #[tokio::test]
    async fn a_hold_that_has_not_ended_sends_nothing() {
        let (identity, account, _dir) = test_identity();
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path()).expect("state");
        let chain = TestChain::new();
        seed(&chain, LEASE, &account, 1, hold(50, 500));

        set_head(&chain, 500);
        assert_eq!(
            release(&chain, &*identity, &account, &state, 20).await,
            ReleaseOutcome::Waiting(ReleasePlan::NotDue { release_at: 500 })
        );
        assert_eq!(chain.submission_count(), 0);
        assert_eq!(state.payout_attempt(&GENESIS, LEASE).unwrap(), None);

        set_head(&chain, 501);
        assert_eq!(
            release(&chain, &*identity, &account, &state, 20).await,
            ReleaseOutcome::Unconfirmed
        );
        let sent = chain.submitted_extrinsics();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].ends_with(&release_payout_call(LEASE)));
    }

    #[tokio::test]
    async fn a_restart_in_the_middle_does_not_send_twice() {
        let (identity, account, _dir) = test_identity();
        let dir = tempfile::tempdir().expect("tempdir");
        let chain = TestChain::new();
        seed(&chain, LEASE, &account, 1, hold(50, 10));
        {
            let state = LocalState::open(dir.path()).expect("state");
            assert_eq!(
                release(&chain, &*identity, &account, &state, 20).await,
                ReleaseOutcome::Unconfirmed
            );
        }

        // The process restarts while the call can still be included.
        let state = LocalState::open_bounded(dir.path()).expect("reopen");
        assert_eq!(
            release(&chain, &*identity, &account, &state, 20).await,
            ReleaseOutcome::Waiting(ReleasePlan::InFlight)
        );
        assert_eq!(chain.submission_count(), 1);

        // Its era ends without it: one more call.
        set_head(&chain, 100 + RESUBMIT_AFTER_BLOCKS);
        release(&chain, &*identity, &account, &state, 20).await;
        assert_eq!(chain.submission_count(), 2);

        // It lands: nothing is left to send, now or after another restart.
        chain
            .storage
            .lock()
            .unwrap()
            .remove(&payout_hold_storage_key(LEASE));
        set_head(&chain, 1_000);
        assert_eq!(
            release(&chain, &*identity, &account, &state, 20).await,
            ReleaseOutcome::Waiting(ReleasePlan::NothingHeld)
        );
        assert_eq!(chain.submission_count(), 2);
    }

    #[tokio::test]
    async fn a_crash_between_the_record_and_the_send_costs_no_second_fee() {
        let (identity, account, _dir) = test_identity();
        let dir = tempfile::tempdir().expect("tempdir");
        let chain = TestChain::new();
        seed(&chain, LEASE, &account, 1, hold(50, 10));
        {
            let state = LocalState::open(dir.path()).expect("state");
            assert!(state
                .record_payout_submission(&GENESIS, LEASE, 10, 100, DAY_BLOCKS, 20)
                .unwrap());
        }
        let state = LocalState::open_bounded(dir.path()).expect("reopen");
        assert_eq!(
            release(&chain, &*identity, &account, &state, 20).await,
            ReleaseOutcome::Waiting(ReleasePlan::InFlight)
        );
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn the_landed_call_is_reported_from_finalized_state() {
        let (identity, account, _dir) = test_identity();
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path()).expect("state");
        let chain = Arc::new(TestChain::new());
        seed(&chain, LEASE, &account, 1, hold(50, 10));
        let landing = Arc::clone(&chain);
        tokio::spawn(async move {
            loop {
                if landing.submission_count() > 0 {
                    landing
                        .storage
                        .lock()
                        .unwrap()
                        .remove(&payout_hold_storage_key(LEASE));
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        assert_eq!(
            release(&chain, &*identity, &account, &state, 20).await,
            ReleaseOutcome::Released { amount: 50 }
        );
    }

    #[tokio::test]
    async fn the_sweep_covers_every_lease_within_the_daily_budget() {
        let (identity, account, _dir) = test_identity();
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path()).expect("state");
        let chain = TestChain::new();
        for lease_id in [7u64, 8, 9] {
            seed(&chain, lease_id, &account, 1, hold(50, 10));
            state
                .reserve_workload(
                    &WorkloadRecord {
                        tenant: None,
                        tenant_network: false,
                        tenant_key: None,
                        workload_id: format!("workload-{lease_id}"),
                        lease_id: lease_id.to_string(),
                        image: "image".into(),
                        spec_hash: [0; 32],
                        container_id: None,
                        gpu_devices: Vec::new(),
                        vm_handle: None,
                        runtime: Default::default(),
                        phase: WorkloadPhase::Stopped,
                        egress_mbps: 0,
                        rate_limited: false,
                        lease_end: None,
                        first_lease_end: None,
                        volume_mounts: Vec::new(),
                        volume_uuid: None,
                        security_group_rules: None,
                        security_groups_applied: false,
                        verified_deploy: None,
                        chain: None,
                    },
                    10,
                )
                .expect("record");
        }

        let mut discovery = Discovery::default();
        for _ in 0..2 {
            sweep(
                &chain,
                &*identity,
                &account,
                &state,
                2,
                &fast_timing(),
                &mut discovery,
            )
            .await
            .expect("sweep");
        }
        let sent = chain.submitted_extrinsics();
        assert_eq!(sent.len(), 2, "the budget caps the day's calls");
        assert!(sent[0].ends_with(&release_payout_call(7)));
        assert!(sent[1].ends_with(&release_payout_call(8)));

        // The next window pays the third (and re-sends the dead ones).
        set_head(&chain, 100 + DAY_BLOCKS);
        sweep(
            &chain,
            &*identity,
            &account,
            &state,
            3,
            &fast_timing(),
            &mut discovery,
        )
        .await
        .expect("sweep");
        assert_eq!(chain.submission_count(), 5);
    }

    #[tokio::test]
    async fn an_empty_disk_still_finds_a_pending_payout() {
        let (identity, account, _dir) = test_identity();
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path()).expect("state");
        let chain = TestChain::new();
        seed(&chain, LEASE, &account, 1, hold(50, 10));
        seed(&chain, 8, &[9; 32], 1, hold(50, 10));
        assert!(state.workloads().expect("workloads").is_empty());

        sweep(
            &chain,
            &*identity,
            &account,
            &state,
            20,
            &fast_timing(),
            &mut Discovery::default(),
        )
        .await
        .expect("sweep");

        let sent = chain.submitted_extrinsics();
        assert_eq!(sent.len(), 1, "only this account's hold is collected");
        assert!(sent[0].ends_with(&release_payout_call(LEASE)));
    }

    #[tokio::test]
    async fn a_long_walk_resumes_and_then_rests() {
        let account = [1u8; 32];
        let chain = TestChain::new();
        let total = (SCAN_PAGES_PER_PASS as u64 * u64::from(SCAN_PAGE_COUNT)) + 5;
        for lease_id in 0..total {
            seed(&chain, lease_id, &account, 1, hold(50, 10));
        }
        let mut discovery = Discovery::default();

        discover(&chain, &account, &mut discovery)
            .await
            .expect("first pass");
        assert_eq!(discovery.leases.len() as u64, total - 5);
        assert!(discovery.cursor.is_some());

        chain.fail_reads.store(true, Ordering::SeqCst);
        let resume_at = discovery.cursor.clone();
        assert!(discover(&chain, &account, &mut discovery).await.is_err());
        assert_eq!(discovery.cursor, resume_at, "a failed pass loses nothing");
        chain.fail_reads.store(false, Ordering::SeqCst);

        discover(&chain, &account, &mut discovery)
            .await
            .expect("second pass");
        assert_eq!(discovery.leases.len() as u64, total);
        assert!(discovery.cursor.is_none());
        assert_eq!(discovery.idle_passes, SWEEPS_BETWEEN_SCANS);
    }

    #[tokio::test]
    async fn the_metering_floor_is_what_the_chain_settled_for_this_provider() {
        let chain = TestChain::default();
        let account = [7u8; 32];
        let mut escrow = escrow_bytes(&account, 0);
        // last_evidence_sequence, after payer .. metering_schema_version.
        escrow[114..122].copy_from_slice(&40u64.to_le_bytes());
        // last_period_end, before the two trailing options.
        let end = escrow.len() - 2;
        escrow[end - 8..end].copy_from_slice(&1_700_000_000u64.to_le_bytes());
        let settled: Vec<u8> = [900u64, 800, 700, 12, 0]
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        {
            let mut storage = chain.storage.lock().unwrap();
            storage.insert(escrow_storage_key(9), escrow);
            storage.insert(settled_usage_storage_key(9), settled);
        }

        assert_eq!(
            read_metering_floor(&chain, &account, 9).await.unwrap(),
            Some(MeteringFloor {
                last_sequence: 40,
                last_period_end: 1_700_000_000,
                cpu_core_seconds: 900,
                ram_mb_seconds: 800,
                storage_gb_seconds: 700,
                network_mb: 12,
                gpu_seconds: 0,
            })
        );
        assert_eq!(
            read_metering_floor(&chain, &[8; 32], 9).await.unwrap(),
            None
        );
        assert_eq!(
            read_metering_floor(&chain, &account, 10).await.unwrap(),
            None
        );
    }
}
