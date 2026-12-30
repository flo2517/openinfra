#![cfg_attr(not(feature = "std"), no_std)]

//! On-chain escrow, metering-evidence-gated settlement, dispute, and
//! emergency-pause for lease payouts (ADR-029).
//!
//! Implements ADR-029's `pallet-escrow`: a payer reserves `max_charge` from
//! their **own** account (never a pooled/omnibus account -- ADR-029 Sec3-4),
//! a permissionless relayer later submits an Agent-signed [`MeteringSummary`]
//! that this pallet verifies on-chain (`sp_io::crypto::ed25519_verify`
//! against the provider's already-registered `pallet-provider-registry`
//! public key -- new to this codebase, every other signed-evidence path here
//! trusts the relayer instead, see ADR-029 Sec4.2/Sec6/Sec9), computes the
//! charge itself from the verified evidence, and repatriates exactly that
//! amount to the provider while returning the rest to the payer. A payer can
//! self-service refund an uncompleted escrow after `RefundWindow`; either
//! party can freeze an escrow via `dispute_escrow`, resolved only by
//! `EnsureRoot` (the one remaining sudo-key surface in this pallet -- ADR-029
//! Sec4.5/Sec9). Reward Points (`pallet-rewards`) are entirely untouched by
//! this pallet -- settlement value moves through `pallet_balances`
//! (`ReservableCurrency`) only, per ADR-029 Sec2.
//!
//! **This pallet moves real, spendable monetary value. It must not accept
//! non-test-network funds before an independent security review, separate
//! from the ADR's own acceptance -- ADR-029 Sec10.**
//!
//! **Reserve-balance contamination fix.** This pallet and
//! `pallet-network-validator` both reserve funds against the same untagged,
//! per-account `pallet_balances` reserved balance (this codebase predates
//! `fungible::MutateHold`/`HoldReason`). An account holding both roles --
//! escrow `payer` and Network Validator -- let a validator slash
//! (`slash_reserved`, scoped only to the account, not to any one pallet's
//! bookkeeping) consume an unrelated escrow's reserved `max_charge`,
//! permanently stranding that escrow (`complete_and_payout`/
//! `refund_escrow` fail closed, by design, on any such inconsistency, with
//! no other extrinsic able to reconcile it). Two changes close this: (1)
//! [`Pallet::fund_escrow`] rejects a payer who is currently a registered
//! Network Validator ([`ValidatorRegistrationInspector`]), and the runtime
//! symmetrically rejects `pallet-network-validator::register_validator` for
//! an account with funds locked in an open escrow as payer
//! ([`PayerOpenEscrowCount`]); (2) [`Pallet::resolve_dispute`] -- and only
//! that root-gated call, never the two self-service/permissionless paths --
//! can write off a confirmed, irrecoverable shortfall instead of leaving an
//! already-contaminated escrow stuck forever (see
//! [`Event::EscrowShortfallWrittenOff`]).
//!
//! **Dispute re-arming / double-payment fix.** A second, independent review
//! found that [`Pallet::resolve_dispute`] unconditionally reset
//! `settled_at` to the resolution block on every call, which re-armed
//! [`Pallet::dispute_escrow`]'s `DisputeWindow` check indefinitely --
//! nothing stopped an already-`Completed`/`Refunded` escrow from being
//! disputed and resolved an unbounded number of times. Combined with the
//! account-level (not escrow-level) shortfall check the fix above needed
//! (this pallet has no per-escrow tag on the shared reserved balance), a
//! payer with a second, unrelated, still-`Funded` escrow could dispute an
//! already-settled escrow and have `resolve_dispute`'s `PayProvider`/
//! `RefundPayer` outcome silently draw funds from that unrelated escrow's
//! reservation instead -- a real double payment, with `EscrowShortfallWrittenOff`
//! never firing since nothing looked short at the *account* level. Two
//! changes close this: (1) [`EscrowRecord::disputed_once`] makes a
//! resolved/completed state genuinely terminal -- `dispute_escrow` grants
//! each escrow exactly one dispute in its lifetime (ADR-029 Sec4.4/Sec11),
//! never a second one regardless of window timing; (2)
//! [`Pallet::resolve_dispute`] no longer attempts *any* currency movement
//! for a dispute raised against an already-`Completed`/`Refunded` escrow
//! (tracked via the pre-existing `funds_still_reserved` signal) -- by
//! definition none of that escrow's own funds remain reserved at that
//! point, so any transfer could only ever be pulling from a different
//! escrow; the full adjudicated amount is written off honestly instead.
//!
//! # Streaming settlement (issue #51, ADR-012 Sec5 Stage 1)
//!
//! **What "streaming" means here.** There is no wall-clock timer and no
//! `on_initialize`/`on_finalize` hook anywhere in this design -- a Substrate
//! runtime has neither, and iterating every open escrow once per block would
//! be exactly the unbounded, lease-count-scaling per-block work issue #51's
//! own acceptance criteria rule out. "Streaming" instead means: the same
//! evidence-gated settlement [`Pallet::complete_and_payout`] already performs
//! once, performed **repeatedly**, each call paying out only the *new*
//! period's verified usage and leaving the escrow open (`EscrowState::Funded`)
//! for the next one, instead of closing it after a single call. Every call is
//! pull-triggered by an event outside this pallet -- a metering-evidence
//! submission ([`Pallet::stream_settle`]), a lease ending or being terminated
//! early ([`Pallet::complete_and_payout`], now cumulative-aware, used as the
//! final settlement), or a dispute ([`Pallet::dispute_escrow`] /
//! [`Pallet::resolve_dispute`], unchanged in mechanism, generalized in
//! arithmetic). No new trigger category is introduced beyond these three --
//! there is no separate "explicit claim" extrinsic, because
//! [`Pallet::stream_settle`] already *is* the pull-based claim: any relayer
//! holding the next signed [`MeteringSummary`] may submit it, exactly like
//! `complete_and_payout` already works (ADR-029 Sec4.2/Sec9).
//!
//! **Design choice: extend `pallet-escrow`, not a new pallet.** ADR-029
//! Sec11 explicitly deferred this ("this design is lease-scoped, one
//! lump-sum charge at completion, not a payment stream"), so a decision is
//! owed here, not assumed. A new pallet was considered and rejected: the
//! reserved balance this design releases incrementally is the exact same
//! `T::Currency::reserve` call `fund_escrow` already makes, against the same
//! untagged, per-account reserved balance this module's own "reserve-balance
//! contamination fix" section above already had to reason carefully about.
//! A second pallet reserving against that same shared balance would
//! reintroduce a variant of the exact contamination class that fix closed,
//! for no benefit -- streaming is not a new custody model, it is the
//! existing one's `max_charge` reservation released in more than one step.
//! Reusing `EscrowRecord`, the dispute/pause/fee machinery, the replay
//! protection, and `compute_charge`/`split_fee` unchanged is a strictly
//! smaller, safer footprint than re-deriving all of it in a sibling pallet
//! that would still need a narrow trait back into this one to avoid
//! duplicating custody.
//!
//! **What generalizes and what stays exactly as it was.** Every existing,
//! already-tested behavior for a *non-streamed* escrow is unchanged: all
//! new arithmetic below is expressed in terms of `escrow.cumulative_charged`
//! (new field, defaults to zero at `fund_escrow`), and every formula reduces
//! algebraically to the pre-streaming one when `cumulative_charged == 0`
//! (e.g. `complete_and_payout`'s cap check becomes `cumulative_charged +
//! charged_amount <= max_charge`, identical to `charged_amount <= max_charge`
//! when nothing has streamed yet). No pre-existing test in this module's
//! `complete_and_payout`/`refund_escrow`/`dispute_escrow`/`resolve_dispute`
//! suites needed to change for this reason -- confirmed by running them
//! unmodified against the generalized code.
//!
//! **Running totals, not increments (ADR-029 Amendment 1 §6).** Each
//! [`MeteringSummary`] carries its counters as totals since the lease began,
//! so a later statement covers every earlier one and none is lost by being
//! skipped. The escrow charges the difference with the totals it has already
//! settled ([`SettledUsage`]) and refuses a statement with a smaller total.
//! `period_start`/`period_end` (Unix seconds, as signed, #234) still name the
//! window the statement closes, bounded by `MaxMeteringPeriodSeconds`, and
//! `evidence.period_start >= escrow.last_period_end` still holds
//! ([`Error::MeteringPeriodOverlap`]).
//!
//! **Explicit degradation, not silent unpayable debt.** When a statement's
//! verified, computed charge would exceed what remains of `max_charge`,
//! neither [`Pallet::stream_settle`] nor `complete_and_payout` errors: with
//! running totals one final statement must charge what ten partial ones
//! would have. Erroring the whole call there would discard real, already
//! cryptographically verified usage the payer *could* still afford up to the
//! cap -- a lost-accrual outcome issue #51 explicitly rules out. Instead,
//! the payout is capped at the remaining balance, the escrow moves to the
//! new terminal `EscrowState::Degraded` (distinct from a plain `Completed`,
//! which is reserved for the case where every dimension of the requested
//! charge was fully honored, cap or no cap -- see [`EscrowState`]'s own doc
//! comment for the exact line between the two), and [`Event::EscrowDegraded`]
//! fires alongside [`Event::EscrowStreamed`] so any off-chain consumer (the
//! orchestrator, most obviously) has an unambiguous, on-chain signal to stop
//! serving a tenant who is now known to be unable to pay for further usage
//! -- never a silent negative balance, never an unchecked subtraction, and
//! never a further `stream_settle` call against that escrow (`Degraded`
//! fails the same `state == Funded` guard `Completed`/`Refunded` already
//! fail).
//!
//! **Liveness for self-service refund.** `refund_escrow`'s window (ADR-029
//! Sec4.3) generalizes from "elapsed since `funded_at`" to "elapsed since
//! `last_streamed_at`, or `funded_at` if nothing has streamed yet" -- an
//! actively-streamed lease keeps resetting its own liveness clock with every
//! accepted evidence submission, so a payer cannot self-refund out from
//! under a provider who is genuinely, verifiably still delivering service.
//! Only a stream that has gone silent for a full `RefundWindow` becomes
//! self-service refundable, and only for the *unstreamed remainder*
//! (`max_charge - cumulative_charged`) -- what has already been paid out on
//! verified evidence is gone from this escrow's reservation and cannot be
//! reclaimed by a refund, matching the "settles exactly once, no double
//! payment" requirement precisely: money that already left the reservation
//! is not double-counted as still-refundable.
//!
//! **Dispute mid-stream.** No new mechanism: because a streaming escrow
//! stays in `EscrowState::Funded` between calls, [`Pallet::dispute_escrow`]'s
//! existing "disputable from `Funded` at any time" arm already covers it
//! unchanged. [`Pallet::resolve_dispute`]'s `PayProvider`/`RefundPayer`
//! arithmetic is generalized the same way `complete_and_payout` is: bounded
//! by `max_charge - cumulative_charged` (the genuinely still-reserved
//! remainder) rather than `max_charge`, and a `PayProvider(amount)` may not
//! adjudicate a total below what has already been irreversibly streamed
//! ([`Error::PayoutBelowAlreadyStreamed`]) -- governance can redirect the
//! *remaining* reservation, never claw back a payment this pallet already
//! made on cryptographically verified evidence.
//!
//! **Slashing and released funds (issue #52).** Provider slashing for
//! availability lives in `pallet-provider-slashing` (ADR-036). It acts on the
//! provider's registry bond and never on an escrow, and this pallet does not
//! call into it. Once a period's charge has been repatriated to the provider
//! via [`Pallet::stream_settle`] or `complete_and_payout`, those funds have
//! left this escrow's reservation and this pallet has no mechanism to pull
//! them back from the provider's free balance. This is not a gap specific to
//! streaming: it is the exact same boundary [`Pallet::resolve_dispute`]'s
//! existing `funds_still_reserved` branch already enforces for a single-shot
//! escrow disputed after it completed (ADR-029 Sec4.4) -- "already paid" has
//! always meant "outside this pallet's reach" here, streaming just creates
//! more opportunities to reach that state mid-lease instead of only at the
//! end. A penalty after the fact can only come from the provider's own bonded
//! stake, not from this escrow's already-released
//! reservation. `evidence_hash` in [`Event::EscrowStreamed`] is deliberately
//! carried through unchanged from `EscrowSettled`'s existing shape so that a
//! later penalty mechanism has the same hash-correlated handle into #20's
//! off-chain evidence archive that dispute resolution already relies on.
//!
//! **Bounded per-block work, restated.** No `on_initialize`/`on_finalize`
//! hook is added by this section. `stream_settle`'s cost is one extrinsic's
//! worth of work, identical in shape to `complete_and_payout`'s existing
//! cost, independent of how many other escrows exist -- the same "bounded,
//! doesn't scale with lease count" property `complete_and_payout` already
//! had, now exercised N times per escrow instead of once.
//!
//! # Legacy quarantine (issue #271, replacing #249's panic-gate)
//!
//! #248 widened `EscrowRecord::last_period_end` `u32 -> u64` (block number
//! -> Unix seconds) without a storage-version boundary of its own; #269's
//! `EscrowLegacyLayoutGate` detected pre-#248-shaped records at runtime
//! upgrade -- but by PANICKING inside `on_runtime_upgrade`, which does not
//! refuse an upgrade, it HALTS the chain (the panic makes the first block
//! under the new code invalid, and every retry re-panics: block production
//! stops, recovery needs an off-chain revert or hard fork -- see
//! `blockchain/runtime/src/migrations.rs`'s own header). #271 replaces the
//! panic with a quarantine: the runtime's migration moves every legacy-
//! shaped entry, as raw bytes, into [`LegacyQuarantine`] and removes it
//! from [`Escrows`], so every settlement path fails `EscrowNotFound` and
//! nothing can be mis-settled from a misread record. The chain keeps
//! producing blocks throughout.
//!
//! Quarantined funds are the payer's OWN still-reserved remainder
//! (`max_charge - cumulative_charged`, the fields that decode faithfully
//! in BOTH layouts). The only exit is [`Pallet::release_quarantined_escrow`],
//! `DisputeOrigin`-gated (root today; governance per ADR-049 §2): it
//! unreserves exactly that remainder back to the payer -- never to any
//! other account, never more than the record's own reservation -- and
//! removes the entry, so a release can never run twice. Entries whose
//! funds already left the reservation pre-#248 (terminal states, i.e.
//! `settled_at` set -- the same signal `resolve_dispute` uses) release
//! zero and are simply cleared. A payer whose actual reserved balance is
//! short of the entry's remainder (the pre-existing #160 reserve-
//! contamination class) fails the release closed: no currency moves at
//! all, so a short release can never draw on the payer's OTHER escrows'
//! reservation.

//! # Lease parties, usage bounds, held payouts (ADR-029 Amendment 1)
//!
//! * An escrow belongs to the lease's two parties: [`Pallet::fund_escrow`]
//!   takes the lease's `consumer` as payer and its `provider` as payee.
//! * An escrow is billed at most its [`UsageLimits`] over the chain time
//!   elapsed since funding ([`BillingTerms`]), across all its statements.
//! * A statement carries running totals ([`SettledUsage`]).
//! * A charge stays reserved on the payer's account until the dispute
//!   window after it has closed ([`PayoutHolds`], released by
//!   [`Pallet::release_payout`] or by the next statement).
//! * The provider signs whether a statement is the lease's last one
//!   ([`MeteringSummary::final_statement`]).
//!
//! These maps are additive: an escrow funded before them carries no
//! [`BillingTerms`] (its usage is billed without limits), no settled totals
//! and no held charge.

extern crate alloc;

pub use pallet::*;

use frame_support::{
    traits::{
        tokens::{fungible::hold::Mutate as MutateHold, Fortitude, Precision},
        BalanceStatus, ConstU32, Currency, EnsureOrigin, Get, ReservableCurrency, UnixTime,
    },
    weights::Weight,
    BoundedVec, Hashable,
};

/// Reused from `pallet-lease` as a plain type alias (not a crate
/// dependency): ADR-029 Sec3 deliberately gives this pallet no hard
/// dependency on `pallet-lease` beyond the narrow, read-only
/// [`LeaseExists`] check below.
pub type LeaseId = u64;

/// Domain separator for the metering-evidence signing layout (issue
/// #234). Byte-for-byte identical to `METERING_DOMAIN` in
/// `provider-agent/crates/agent-api/src/lib.rs` and `meteringDomain` in
/// `control-plane/internal/metering/signing.go` -- the three must never
/// diverge: the domain separator is what makes a signature produced for
/// one purpose unverifiable for another, and the off-chain pair is the
/// shipped contract (ADR-029 Sec6) this pallet aligns to (#234, option
/// A). Pinned cross-language by agent-api's and
/// `control-plane/internal/metering/signing_test.go`'s shared fixture.
pub const METERING_SIGNING_DOMAIN: &[u8] = b"openinfra-metering-v3\0";

/// Appends `value`'s canonical decimal ASCII encoding (no leading
/// zeros, no sign; `0` encodes as `b"0"`) to `payload`, behind its
/// big-endian u32 length prefix -- exactly the string form the
/// off-chain canonical layout carries `lease_id` in (#234). Every
/// evidence row the Control Plane accepts has a lease_id whose signed
/// string form is this canonical decimal (its ingest path parses the
/// Agent's string as a base-10 int64 before storing it), so this
/// reconstruction is byte-identical to the signed bytes for every
/// evidence the relay can carry.
fn append_lease_id_decimal(payload: &mut alloc::vec::Vec<u8>, value: LeaseId) {
    // u64::MAX is 20 digits; fill least-significant digit first, then
    // emit reversed.
    let mut digits = [0u8; 20];
    let mut remaining = value;
    let mut len = 0usize;
    loop {
        digits[len] = b'0' + (remaining % 10) as u8;
        len += 1;
        remaining /= 10;
        if remaining == 0 {
            break;
        }
    }
    payload.extend_from_slice(&(len as u32).to_be_bytes());
    for index in (0..len).rev() {
        payload.push(digits[index]);
    }
}

/// Narrow, read-only interface for looking up a registered provider's
/// Ed25519 public key -- redeclared here rather than depending on
/// `pallet-provider-registry` directly, the same
/// `ProviderInspector`/`NetworkValidatorInspector` pattern every other
/// pallet in this workspace already uses for cross-pallet wiring. `None`
/// (the deny-by-default impl for `()`) makes `complete_and_payout` reject
/// signature verification for an unknown provider rather than silently
/// treating it as valid.
pub trait ProviderKeyLookup<AccountId> {
    fn public_key(provider: &AccountId) -> Option<[u8; 32]>;
}

impl<AccountId> ProviderKeyLookup<AccountId> for () {
    fn public_key(_: &AccountId) -> Option<[u8; 32]> {
        None
    }
}

/// The resources a lease committed on-chain, where it has such a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseResources {
    pub cpu_millicores: u32,
    pub ram_mb: u64,
    pub storage_gb: u64,
}

/// What this pallet needs to know about a lease: its two parties, for a
/// scheduled lease its committed resources, and where it stands in its term.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseView<AccountId> {
    pub provider: AccountId,
    pub consumer: AccountId,
    pub resources: Option<LeaseResources>,
    /// Whether the lease ever started (it is no longer `Created`).
    pub started: bool,
    /// Once the term is over, the block it ended at: the earlier of the end
    /// block and of the block the lease became terminal. `None` while it runs.
    pub over_since: Option<u64>,
}

/// Narrow, read-only view of a lease, so this pallet keeps no compile
/// dependency on `pallet-lease` or `pallet-scheduling`. The `()` impl
/// knows no lease, so an unwired runtime can fund nothing.
pub trait LeaseInspector<AccountId> {
    fn lease(lease_id: LeaseId) -> Option<LeaseView<AccountId>>;

    /// The provider's closing statement was accepted: an `Active` lease is
    /// complete. Does nothing for any other lease, and cannot fail.
    fn complete_on_closing(_lease_id: LeaseId) {}
}

impl<AccountId> LeaseInspector<AccountId> for () {
    fn lease(_: LeaseId) -> Option<LeaseView<AccountId>> {
        None
    }
}

/// Usage counted since a lease began.
#[derive(
    Clone,
    Copy,
    codec::Decode,
    codec::DecodeWithMemTracking,
    codec::Encode,
    Debug,
    Default,
    Eq,
    codec::MaxEncodedLen,
    PartialEq,
    scale_info::TypeInfo,
)]
pub struct UsageTotals {
    pub cpu_core_seconds: u64,
    pub ram_mb_seconds: u64,
    pub storage_gb_seconds: u64,
    /// Egress and ingress together.
    pub network_mb: u64,
    /// Reserved; not priced.
    pub gpu_seconds: u64,
}

impl UsageTotals {
    /// Bound each priced counter by `limits` over `seconds`. Rounds down, so
    /// an escrow is never billed more than its limits allow.
    fn bound(&mut self, limits: &UsageLimits, seconds: u64) {
        let cpu = u64::from(limits.cpu_millicores).saturating_mul(seconds) / 1_000;
        self.cpu_core_seconds = self.cpu_core_seconds.min(cpu);
        self.ram_mb_seconds = self
            .ram_mb_seconds
            .min(limits.ram_mb.saturating_mul(seconds));
        self.storage_gb_seconds = self
            .storage_gb_seconds
            .min(limits.storage_gb.saturating_mul(seconds));
        self.network_mb = self
            .network_mb
            .min(limits.network_mb_per_second.saturating_mul(seconds));
    }

    /// Whether no counter is below `other`'s.
    fn covers(&self, other: &Self) -> bool {
        self.cpu_core_seconds >= other.cpu_core_seconds
            && self.ram_mb_seconds >= other.ram_mb_seconds
            && self.storage_gb_seconds >= other.storage_gb_seconds
            && self.network_mb >= other.network_mb
            && self.gpu_seconds >= other.gpu_seconds
    }

    /// The larger of each counter.
    fn max(self, other: Self) -> Self {
        Self {
            cpu_core_seconds: self.cpu_core_seconds.max(other.cpu_core_seconds),
            ram_mb_seconds: self.ram_mb_seconds.max(other.ram_mb_seconds),
            storage_gb_seconds: self.storage_gb_seconds.max(other.storage_gb_seconds),
            network_mb: self.network_mb.max(other.network_mb),
            gpu_seconds: self.gpu_seconds.max(other.gpu_seconds),
        }
    }

    /// What each counter has gained since `earlier`.
    fn since(&self, earlier: &Self) -> Self {
        Self {
            cpu_core_seconds: self
                .cpu_core_seconds
                .saturating_sub(earlier.cpu_core_seconds),
            ram_mb_seconds: self.ram_mb_seconds.saturating_sub(earlier.ram_mb_seconds),
            storage_gb_seconds: self
                .storage_gb_seconds
                .saturating_sub(earlier.storage_gb_seconds),
            network_mb: self.network_mb.saturating_sub(earlier.network_mb),
            gpu_seconds: self.gpu_seconds.saturating_sub(earlier.gpu_seconds),
        }
    }
}

/// Applies a bounded reliability penalty to the provider found in the wrong
/// by a resolved dispute (ADR-029 Sec5). Mirrors
/// `pallet-network-validator`'s `ReputationUpdater`/ADR-018's slashing
/// consequence pattern: `pallet-reputation` stays the only writer of the
/// reputation vector, this pallet only ever calls its existing non-extrinsic
/// `set_dimension_score` entry point through this hook. No stake slashing is
/// available for providers (`pallet-provider-registry` still has no
/// `Currency`/bonding association, confirmed unchanged since ADR-018 Sec5) --
/// this reputation-dimension penalty is the only consequence available today.
pub trait ReputationPenalty<AccountId> {
    fn apply(provider: &AccountId, penalty_bps: u16) -> frame_support::dispatch::DispatchResult;
}

impl<AccountId> ReputationPenalty<AccountId> for () {
    fn apply(_: &AccountId, _: u16) -> frame_support::dispatch::DispatchResult {
        Ok(())
    }
}

/// Narrow, read-only check for whether an account is currently a
/// registered Network Validator, **regardless of status** (`Active`,
/// `Suspended`, or `Exiting` all still hold real bonded stake in
/// `pallet_balances`'s reserved balance until `withdraw_unbonded` actually
/// releases it -- unlike `NetworkValidatorInspector::is_active` elsewhere in
/// this workspace, which deliberately excludes `Suspended`/`Exiting` for a
/// different purpose, gating submission rights).
///
/// This backs [`Pallet::fund_escrow`]'s guard against reserve-balance
/// contamination: `pallet-escrow` and `pallet-network-validator` both call
/// `ReservableCurrency` against the same untagged, per-account `reserved`
/// balance (this codebase predates `fungible::MutateHold`/`HoldReason`).
/// `pallet-network-validator::slash_round_submitters` slashes a flat,
/// validator-scoped amount from that shared pool, unconditionally --
/// nothing in `slash_reserved` distinguishes "this validator's own bonded
/// stake" from "an unrelated escrow's `max_charge` reserved by the same
/// `AccountId` as `payer`". The smallest closure of that precondition is
/// refusing to let one account hold both roles: a registered Network
/// Validator may not also become an escrow `payer`.
pub trait ValidatorRegistrationInspector<AccountId> {
    fn is_registered(account: &AccountId) -> bool;
}

impl<AccountId> ValidatorRegistrationInspector<AccountId> for () {
    fn is_registered(_: &AccountId) -> bool {
        false
    }
}

pub trait WeightInfo {
    fn fund_escrow() -> Weight;
    fn complete_and_payout() -> Weight;
    fn refund_escrow() -> Weight;
    fn dispute_escrow() -> Weight;
    fn resolve_dispute() -> Weight;
    fn set_paused() -> Weight;
    fn set_fee_basis_points() -> Weight;
    fn set_treasury_account() -> Weight;
    fn stream_settle() -> Weight;
    /// Issue #271: the `DisputeOrigin`-gated release of a legacy-
    /// quarantined escrow's reserved remainder.
    fn release_quarantined_escrow() -> Weight;
    fn release_payout() -> Weight;
}

impl WeightInfo for () {
    fn fund_escrow() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn complete_and_payout() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn refund_escrow() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn dispute_escrow() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn resolve_dispute() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn set_paused() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn set_fee_basis_points() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn set_treasury_account() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn stream_settle() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn release_quarantined_escrow() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn release_payout() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use frame_support::pallet_prelude::*;
    use frame_system::pallet_prelude::*;
    use pallet_provider_registry::ProviderBondInspector;
    use sp_runtime::traits::{SaturatedConversion, Saturating, Zero};

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Currency<<T as frame_system::Config>::AccountId>>::Balance;

    /// `(provider_amount, fee_amount, treasury_account)`, [`Pallet::split_fee`]'s
    /// return shape (ADR-030 Sec2) -- named so clippy's `type_complexity`
    /// lint doesn't need silencing.
    type FeeSplit<T> = (
        BalanceOf<T>,
        BalanceOf<T>,
        Option<<T as frame_system::Config>::AccountId>,
    );

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// The pallet's on-chain storage version. 1 = the post-#248
    /// `EscrowRecord` layout (`last_period_end` is `u64` Unix seconds,
    /// #234/#248); the pallet predates the `#[pallet::storage_version]`
    /// convention, so every chain that ever ran the pre-#248 layout reads
    /// as 0, and the runtime crate's `MigrateEscrowStorageVersion` (issue
    /// #271's quarantine migration, replacing #249's panic-gate) keys off
    /// this declaration: it stamps 1 once every pre-#248 record has been
    /// moved into `LegacyQuarantine` (stamping only on a COMPLETE sweep --
    /// an over-cap run leaves the version at 0 so the next runtime upgrade
    /// resumes), and no longer panics on pre-#248 state. `LegacyQuarantine`
    /// itself (issue #271) is an ADDITIVE map -- no existing item's layout
    /// changed when it landed, so the version stays 1 (the #252 precedent:
    /// new writers/maps need no bump; only a change to an EXISTING item's
    /// decode does). Any future `EscrowRecord` layout change must bump this
    /// AND register a matching migration -- never change the layout under a
    /// fixed version: that is exactly the #248 failure mode this gate
    /// exists to prevent.
    ///
    /// 2 = ADR-047 Amendment 2 §2 (issue #231 slice 3): `EscrowRecord`
    /// gains the block-number field `last_period_end_block` (written by
    /// `complete_and_payout` and `stream_settle` wherever
    /// `last_period_end` is written). The runtime's
    /// `MigrateEscrowPeriodBlock` (a `VersionedMigration<1, 2>`) backfills
    /// the field on every existing entry -- from `settled_at` where the
    /// escrow is settled and never disputed, `None` otherwise -- so a
    /// version-1 entry is never read by version-2 code (the #248 failure
    /// mode this comment has warned about since #271, closed by the same
    /// discipline: bump the version AND register the migration together).
    const STORAGE_VERSION: StorageVersion = StorageVersion::new(2);

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// Reused, not reinvented (ADR-029 Sec2): the same
        /// `ReservableCurrency` already backing Network Validator stake.
        /// No new asset pallet for v1.
        type Currency: ReservableCurrency<Self::AccountId>;
        /// Backs signature verification in [`Pallet::complete_and_payout`];
        /// the runtime wires this to `pallet-provider-registry::Providers`.
        type ProviderKeyLookup: ProviderKeyLookup<Self::AccountId>;
        /// Backs the party and resource checks in [`Pallet::fund_escrow`];
        /// the runtime wires this to `pallet-lease` and `pallet-scheduling`.
        type LeaseInspector: LeaseInspector<Self::AccountId>;
        /// Chain time, for [`BillingTerms`].
        type UnixTime: UnixTime;
        /// Backs the dispute-loss consequence in
        /// [`Pallet::resolve_dispute`]; the runtime wires this to
        /// `pallet-reputation`.
        type ReputationPenalty: ReputationPenalty<Self::AccountId>;
        /// Backs [`Pallet::fund_escrow`]'s reserve-contamination guard; the
        /// runtime wires this to `pallet-network-validator::Validators`.
        type ValidatorInspector: ValidatorRegistrationInspector<Self::AccountId>;
        /// ADR-036 §5: backs `fund_escrow`'s reserve-contamination guard
        /// against the third role, a bonded provider -- wired directly to
        /// `pallet-provider-registry::Pallet::has_open_bond`.
        type ProviderBondInspector: pallet_provider_registry::ProviderBondInspector<Self::AccountId>;
        /// Sole remaining sudo-key surface in this pallet (ADR-029 Sec4.5):
        /// resolves a frozen, disputed escrow. `EnsureRoot` for the MVP,
        /// same as every other adjudicated decision in this codebase
        /// (`pallet-network-validator::resolve_dispute`).
        type DisputeOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// Governs the emergency pause (ADR-029 Sec10). `EnsureRoot` for
        /// the MVP.
        type PauseOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// Governs `set_fee_basis_points`/`set_treasury_account` (ADR-030
        /// Sec3). `EnsureRoot` for the MVP, the same choice already made
        /// for `DisputeOrigin`/`PauseOrigin` above -- not a new governance
        /// primitive, the same single sudo-key surface this runtime
        /// already trusts for every other protocol parameter.
        type FeeGovernanceOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// Blocks after `funded_at` before the payer may self-service
        /// refund an uncompleted escrow.
        #[pallet::constant]
        type RefundWindow: Get<BlockNumberFor<Self>>;
        /// Blocks after an escrow settles (`Completed`/`Refunded`) during
        /// which it may still be disputed. Mirrors
        /// `pallet-network-validator::DisputeWindow`.
        #[pallet::constant]
        type DisputeWindow: Get<BlockNumberFor<Self>>;
        /// Bound on a single evidence record's claimed
        /// `period_end - period_start`, mirroring
        /// `pallet-availability::MaxProofAge`'s shape. The evidence
        /// period endpoints are signed Unix seconds (#234), so this bound
        /// is a plain `u64` number of SECONDS -- no BlockNumber anywhere
        /// near it. The runtime wires 86_400 (ADR-029's "~1 day", stated
        /// explicitly in seconds); the Agent's own 3600 s cap remains the
        /// strictest constraint in practice.
        #[pallet::constant]
        type MaxMeteringPeriodSeconds: Get<u64>;
        /// Dust threshold: rejects an escrow too small to be worth the
        /// storage.
        #[pallet::constant]
        type MinEscrowAmount: Get<BalanceOf<Self>>;
        /// Bounded per-incident reliability penalty applied to a provider
        /// found in the wrong by `resolve_dispute`'s `RefundPayer` outcome
        /// (ADR-029 Sec5), basis points (0..=10_000).
        #[pallet::constant]
        type ReliabilityPenaltyBps: Get<u16>;
        /// Compile-time hard cap on `FeeBasisPoints` (ADR-030 Sec4): only a
        /// runtime upgrade can raise it, so a single `set_fee_basis_points`
        /// call can never reach anything close to confiscatory without a
        /// materially higher-friction, more visible second action.
        #[pallet::constant]
        type MaxFeeBasisPoints: Get<u16>;
        /// The block time, to date in chain seconds the block a lease ended at.
        #[pallet::constant]
        type BlockTimeMillis: Get<u64>;
        /// How long governance has to rule on a dispute before it lapses.
        #[pallet::constant]
        type DisputeLapse: Get<BlockNumberFor<Self>>;
        /// Held from whoever opens a dispute, and lost if ruled against.
        #[pallet::constant]
        type DisputeDeposit: Get<BalanceOf<Self>>;
        /// Holds the deposit. A hold with its own reason, never
        /// `Currency::reserve` (ADR-046 §3).
        type DepositHolds: MutateHold<
            Self::AccountId,
            Reason = Self::RuntimeHoldReason,
            Balance = BalanceOf<Self>,
        >;
        type RuntimeHoldReason: From<HoldReason>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The deposit of an open escrow dispute.
        DisputeDeposit,
    }

    /// Per-escrow, integer, `u64`-denominated rate card, agreed off-chain
    /// between payer and provider and committed once at [`Pallet::fund_escrow`]
    /// time -- never a global on-chain price list, never repriced after
    /// funding (ADR-029 Sec1).
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct PriceSchedule {
        /// Smallest `Currency` unit per CPU core-second.
        pub cpu_core_second: u64,
        /// Smallest `Currency` unit per RAM MB-second.
        pub ram_mb_second: u64,
        /// Smallest `Currency` unit per storage GB-second.
        pub storage_gb_second: u64,
        /// Smallest `Currency` unit per network MB; the same rate applies
        /// to egress and ingress (ADR-029 Sec4.2).
        pub network_mb: u64,
    }

    /// The most a lease may be billed per second of chain time, committed at
    /// [`Pallet::fund_escrow`]. For a scheduled lease, CPU, RAM and storage
    /// are the lease's own on-chain figures; bandwidth is not one of them,
    /// so the payer always states it here (`0`: network is not billed).
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct UsageLimits {
        pub cpu_millicores: u32,
        pub ram_mb: u64,
        pub storage_gb: u64,
        /// Egress and ingress together.
        pub network_mb_per_second: u64,
    }

    /// An escrow's usage bound and when its clock started.
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct BillingTerms {
        pub limits: UsageLimits,
        /// Chain time at funding, Unix seconds.
        pub funded_at_secs: u64,
    }

    /// Charged, still reserved on the payer, payable after `release_at`.
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct Tranche<Balance, BlockNumber> {
        pub amount: Balance,
        pub release_at: BlockNumber,
    }

    /// An escrow's held charges, in two tranches so that a steady stream of
    /// statements cannot postpone its own payout: `older` keeps the date it
    /// got; later charges collect in `newer`, whose date moves with each,
    /// until `older` is paid and `newer` takes its place.
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct PayoutHold<Balance, BlockNumber> {
        pub older: Tranche<Balance, BlockNumber>,
        pub newer: Option<Tranche<Balance, BlockNumber>>,
    }

    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub enum EscrowState {
        Funded,
        /// Fully settled with every requested/verified charge honored in
        /// full -- either the original single-shot `complete_and_payout`
        /// path (ADR-029), or a streaming escrow whose final period's
        /// charge exactly used up the remaining `max_charge` without ever
        /// needing to be capped (see [`Pallet::stream_settle`]'s doc
        /// comment). Terminal, same as before this pallet gained streaming.
        Completed,
        Refunded,
        Disputed,
        /// Terminal, streaming-only: a [`Pallet::stream_settle`] call's
        /// verified charge for its period exceeded what remained of
        /// `max_charge`, so the payout was capped at the remainder instead
        /// of erroring the call outright (issue #51's "degrades explicitly,
        /// never silently accrues unpayable debt" requirement). Distinct
        /// from `Completed` specifically so an off-chain consumer (the
        /// orchestrator, most obviously) can tell "this lease was cut short
        /// because the payer's authorized funds ran out" apart from "this
        /// lease's usage was fully honored to the end" without inspecting
        /// event history. No further `stream_settle`/`complete_and_payout`
        /// call succeeds against a `Degraded` escrow (same `state ==
        /// Funded` guard `Completed`/`Refunded` already fail); it remains
        /// disputable within `DisputeWindow`, exactly like `Completed`/
        /// `Refunded`.
        Degraded,
    }

    /// A dispute waiting for a ruling.
    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct OpenDispute<AccountId, Balance, BlockNumber> {
        pub opener: AccountId,
        pub since: BlockNumber,
        /// The state the escrow returns to if the dispute lapses.
        pub from: EscrowState,
        /// Held on `opener`.
        pub deposit: Balance,
    }

    /// The last dispute of an escrow that lapsed without a ruling.
    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct LapsedDispute<AccountId, BlockNumber> {
        /// Has used up its right to dispute this escrow.
        pub opener: AccountId,
        /// Every deadline of the escrow starts again from here.
        pub lapsed_at: BlockNumber,
    }

    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct EscrowRecord<T: Config> {
        pub payer: T::AccountId,
        pub provider: T::AccountId,
        pub lease_id: LeaseId,
        pub max_charge: BalanceOf<T>,
        pub price: PriceSchedule,
        pub metering_schema_version: u16,
        /// Replay protection: the highest `MeteringSummary.sequence`
        /// already accepted for this escrow (ADR-029 Sec4.2/Sec6).
        pub last_evidence_sequence: u64,
        pub state: EscrowState,
        pub funded_at: BlockNumberFor<T>,
        /// The block this escrow left `Funded` (`Completed` or
        /// `Refunded`), if it has. Not part of ADR-029's own
        /// `EscrowRecord` sketch -- added because Sec4.4's dispute window
        /// ("within `DisputeWindow` blocks" of settling) has no other
        /// anchor to measure from once an escrow is no longer `Funded`.
        pub settled_at: Option<BlockNumberFor<T>>,
        /// Whether [`Pallet::dispute_escrow`] has ever succeeded for this
        /// escrow, regardless of the state it was raised from or how many
        /// times it has since been resolved. ADR-029 Sec4.4 grants each
        /// escrow exactly one dispute opportunity in its lifetime (raised
        /// either from `Funded`, or once post-settlement within
        /// `DisputeWindow`) and Sec11 rules out any appeals process --
        /// this flag is the persistent record of that opportunity having
        /// been used, independent of `settled_at`'s timing. Without it,
        /// `resolve_dispute` resetting `settled_at` on every resolution
        /// would re-arm `dispute_escrow`'s window indefinitely, letting an
        /// already-adjudicated escrow be disputed and re-resolved without
        /// bound (see the module doc comment's fix-history note).
        pub disputed_once: bool,
        /// Streaming settlement (issue #51): the sum of every period charge
        /// already repatriated out of this escrow's reservation, whether by
        /// [`Pallet::stream_settle`] or (for the final period) by
        /// `complete_and_payout`. Defaults to zero at [`Pallet::fund_escrow`]
        /// time. `max_charge - cumulative_charged` is always the amount
        /// still genuinely reserved for this escrow specifically -- every
        /// cap check and remainder computation in this pallet is expressed
        /// relative to this field, and for an escrow that has never streamed
        /// the field still reads zero AT CHECK TIME, so every formula
        /// reduces byte-for-byte to the pre-streaming arithmetic this pallet
        /// always used (only the settlement/stream calls themselves ever add
        /// to it, and they check before adding).
        ///
        /// Correction (ADR-047 Amendment 2 §4 as corrected by #324, found
        /// in review of PR #323): this comment used to claim a non-streamed
        /// escrow "never moves it off zero" -- wrong against the code.
        /// `complete_and_payout` ADDS the final `charged_amount` to the
        /// field (and `resolve_dispute` sets it to `max_charge`), so a
        /// one-shot escrow ends its life at its own charged total -- zero
        /// only when the lease completed at zero charge. That is exactly why
        /// ADR-047 Amendment 2 §4's "cumulative_charged must be non-zero"
        /// rule and duration clip apply to STREAMING escrows only: for a
        /// one-shot escrow the field says nothing about whether the provider
        /// was paid as agreed, and applying the rule would refuse a
        /// legitimately completed zero-charge lease while adding nothing for
        /// the others. See the module doc comment's "Streaming settlement"
        /// section for the full design.
        pub cumulative_charged: BalanceOf<T>,
        /// Streaming settlement: the `period_end` of the last evidence
        /// record this escrow has accepted (via `stream_settle` or
        /// `complete_and_payout`), defaulting to zero at funding time. A
        /// later call's `evidence.period_start` must be `>=` this value
        /// ([`Error::MeteringPeriodOverlap`]) -- closes a double-accrual
        /// vector the `sequence` replay check alone does not: `sequence`
        /// only has to increase, it does not police *which* period range a
        /// given sequence number claims, so without this check a forged
        /// record could re-claim an already-paid period under a fresh,
        /// higher sequence and be paid twice for the same usage window.
        /// Unix seconds, matching `MeteringSummary::period_end`'s unit
        /// (#234) -- NOT a block number: the overlap check compares two
        /// signed period endpoints, so both must live in the signed
        /// domain. Storage-layout note: this field widened u32 -> u64 with
        /// #234; pre-upgrade `Escrows` entries must not be read by
        /// post-upgrade code (dev-chain-only concern today -- the runtime
        /// has no persisted state to migrate, and the Control Plane's
        /// `decodeEscrowRecord` reads the new width).
        pub last_period_end: u64,
        /// ADR-047 Amendment 2 §2 (issue #231 slice 3): the BLOCK-NUMBER
        /// counterpart of [`Self::last_period_end`] -- the block at which
        /// this escrow accepted its most recent charged period, written
        /// wherever `last_period_end` is written (`complete_and_payout`
        /// and `stream_settle`, and nothing else: `resolve_dispute` and
        /// `refund_escrow` never move it). `settle_provider_reward` clips
        /// a streaming escrow's rewarded duration to this block; the
        /// seconds field keeps its unit and its overlap-check role
        /// unchanged, because §4's duration is counted in blocks and the
        /// overlap check compares signed period endpoints (Amendment 2's
        /// "add a block field" decision -- converting seconds to blocks
        /// was declined: a nominal block time drifts with real production).
        ///
        /// Known bound (Amendment 2): the acceptance block comes at or
        /// after the period's real end, by the metering submission delay,
        /// so the clip can credit at most that delay beyond the charged
        /// periods -- never a period that was not charged.
        ///
        /// Storage-layout note: this field is ADDITIVE to the version-1
        /// `EscrowRecord` layout; the runtime's `MigrateEscrowPeriodBlock`
        /// (versioned, panic-free) initialises it from `settled_at` where
        /// the escrow is settled and never disputed, and leaves it `None`
        /// otherwise -- an escrow without the field is not eligible for
        /// streaming settlement until its next charge writes it. The
        /// Control Plane's `decodeEscrowRecord` reads the new width in
        /// lockstep.
        pub last_period_end_block: Option<BlockNumberFor<T>>,
        /// Streaming settlement: the block of the most recent successful
        /// `stream_settle` call, if any. `None` means streaming has never
        /// been used for this escrow. Backs `refund_escrow`'s liveness
        /// window: an actively-streamed escrow resets its own refund
        /// eligibility clock with every accepted period, so a payer cannot
        /// self-refund out from under a provider who is verifiably still
        /// delivering service (see the module doc comment). Also the
        /// streaming-vs-one-shot signal `settle_provider_reward` reads
        /// (ADR-047 Amendment 2 §4: the non-zero `cumulative_charged` rule
        /// and the end-point clip apply to streaming escrows only).
        pub last_streamed_at: Option<BlockNumberFor<T>>,
    }

    /// Bound on [`QuarantinedEscrow::raw`] (issue #271). A pre-#248
    /// `EscrowRecord` is ~150 bytes under this runtime's `AccountId32` /
    /// `u64`-balance layout (the strict legacy decode in the runtime's
    /// migration accepts EXACTLY that shape, so every entry that reaches
    /// the quarantine fits); 512 leaves >3x headroom for a wider
    /// `AccountId`/`Balance` generic. An entry that ever exceeded the
    /// bound would be SKIPPED by the migration (left in `Escrows`,
    /// counted as remaining) -- the migration never panics, per issue
    /// #271's whole point.
    pub const MAX_QUARANTINED_RAW_LEN: u32 = 512;

    /// One legacy-quarantined escrow (issue #271). Built by the runtime's
    /// `MigrateEscrowStorageVersion` migration from a strict pre-#248
    /// decode: `raw` is the legacy record's exact stored bytes (the
    /// forensic record -- the migration re-encodes the canonical SCALE
    /// shape it strict-decoded, byte-identical to what the pre-#248
    /// runtime wrote), and the structured fields are the ones that decode
    /// FAITHFULLY in both layouts (everything up to and including
    /// `cumulative_charged` precedes the one widened field, so their
    /// encodings are identical pre/post #248). [`Pallet::release_quarantined_escrow`]
    /// moves funds using ONLY the structured fields -- never the raw
    /// bytes, never a guess.
    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct QuarantinedEscrow<T: Config> {
        /// The legacy record's exact stored bytes, as moved by the
        /// migration. Kept for audit/forensics; no pallet logic decodes
        /// it.
        pub raw: BoundedVec<u8, ConstU32<MAX_QUARANTINED_RAW_LEN>>,
        pub payer: T::AccountId,
        pub provider: T::AccountId,
        /// The legacy record's cap -- faithful in both layouts.
        pub max_charge: BalanceOf<T>,
        /// The legacy record's streamed total -- faithful in both
        /// layouts. `max_charge - cumulative_charged` is the remainder
        /// this escrow's reservation could still hold, when it holds one.
        pub cumulative_charged: BalanceOf<T>,
        /// The legacy record's state at quarantine time -- faithful in
        /// both layouts (it precedes the widened field).
        pub state: EscrowState,
        /// The legacy record's settlement block, if it ever settled --
        /// faithful in both layouts. `None` is the funds-still-reserved
        /// signal [`Pallet::release_quarantined_escrow`] uses (the same
        /// signal `resolve_dispute` uses).
        pub settled_at: Option<BlockNumberFor<T>>,
        /// The block the migration quarantined this entry in.
        pub quarantined_at: BlockNumberFor<T>,
    }

    /// Signed, hashed, bounded, replay-resistant usage evidence (ADR-029
    /// Sec6). Submitted as a call argument to [`Pallet::complete_and_payout`]
    /// or [`Pallet::stream_settle`] so the pallet can verify its signature
    /// and compute the charge on-chain; it is **not** persisted past that
    /// call -- only its hash (in [`Event::EscrowSettled`]) and the derived
    /// `charged_amount` land in permanent storage/events, per `AGENTS.md`'s
    /// permanent prohibition on detailed metrics on-chain.
    ///
    /// Issue #234 (decision: option A -- align the pallet to the shipped
    /// off-chain contract; reversible by reverting this change, flagged for
    /// the review owner's checkpoint): this struct deliberately mirrors the
    /// SHIPPED off-chain evidence contract field for field --
    /// `protocol/proto/openinfra/shared/v1/shared.proto`'s `MeteringSummary`
    /// and, byte for byte, the canonical signing layout the Provider Agent
    /// signs (`provider-agent/crates/agent-api/src/lib.rs`,
    /// `METERING_DOMAIN` + `metering_signed_bytes`) and the Control Plane
    /// mirrors for verification
    /// (`control-plane/internal/metering/signing.go`). The off-chain layout
    /// is the contract with real consumers (CP verification + the stored
    /// evidence trail, ADR-029 Sec6); the pallet aligns to it, so an
    /// evidence signature an Agent produces verifies here with no
    /// translation step. The pre-#234 raw-SCALE-tuple verification could
    /// never match any shipped producer's signature (issue #234).
    ///
    /// Declaration order mirrors the off-chain canonical layout (and the
    /// proto's field order); `control-plane/internal/blockchainbridge/
    /// scale.go`'s SCALE encoder follows this order exactly -- a reorder
    /// here without the matching Go change breaks every settlement
    /// submission at SCALE decode.
    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct MeteringSummary {
        /// Which workload this summary covers -- the off-chain contract's
        /// first field (proto `workload_id`), carried on-chain so the
        /// signed bytes and the on-chain-verified bytes are the same bytes.
        /// The off-chain proto leaves it an unbounded string; 64 bytes bound
        /// it on-chain (the UUID-string form the Control Plane's
        /// `workloads` table and every Agent workload record actually use is
        /// 36 bytes, with headroom). A longer value fails the extrinsic at
        /// SCALE decode -- closed, never truncated.
        pub workload_id: BoundedVec<u8, ConstU32<64>>,
        pub lease_id: LeaseId,
        /// Monotonic per escrow; replay resistance, ADR-012 Sec4's pattern
        /// reused, not reinvented.
        pub sequence: u64,
        /// Unix seconds (UTC), NOT a chain BlockNumber -- exactly the
        /// values the Agent signed (#234). The Agent has no block-number
        /// concept (the Provider Agent never talks to the chain directly,
        /// ADR-029), so the signed period is Unix seconds and the pallet
        /// verifies and books periods as such.
        pub period_start: u64,
        pub period_end: u64,
        /// Explicit schema version (ADR-029 Sec1/Sec7), carried as u16
        /// on-chain -- the width `fund_escrow` commits and the Control
        /// Plane's relay range-checks. [`Pallet::metering_signing_payload`]
        /// encodes it as the off-chain layout's be_u32, byte-identical for
        /// every value representable in u16.
        pub metering_schema_version: u16,
        /// This counter and the five below are totals since the lease
        /// began, not figures for `period_start..period_end` alone.
        pub cpu_core_seconds: u64,
        pub ram_mb_seconds: u64,
        pub storage_gb_seconds: u64,
        pub network_egress_mb: u64,
        pub network_ingress_mb: u64,
        /// Reserved; priced at 0 and not charged in v1 (ADR-029 Sec1/Sec11).
        pub gpu_seconds: u64,
        /// The provider states that the workload is over and nothing is left
        /// to report: [`Pallet::complete_and_payout`] takes only such a
        /// statement, [`Pallet::stream_settle`] only the others.
        pub final_statement: bool,
        /// Ed25519 signature over [`Pallet::metering_signing_payload`] of
        /// every field above -- the Agent's canonical signing bytes, not a
        /// SCALE encoding of this struct -- by the Provider Agent's
        /// existing `agent-core::identity::Ed25519IdentityManager` key,
        /// the same key `pallet-provider-registry::Provider.public_key`
        /// already records on-chain.
        pub signature: [u8; 64],
    }

    /// The binary outcome `resolve_dispute` may direct (ADR-029 Sec4.5).
    /// Arbitration beyond this choice -- partial splits, an independent
    /// arbiter, an appeals process -- is explicitly out of scope for v1
    /// (ADR-029 Sec11).
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub enum DisputeOutcome<Balance> {
        /// Pay the provider the named amount (bounded by `max_charge`,
        /// same cap as ordinary completion); any remainder is refunded to
        /// the payer.
        PayProvider(Balance),
        /// Refund the payer the full `max_charge`; applies the bounded
        /// reliability penalty to the provider (ADR-029 Sec5).
        RefundPayer,
    }

    /// One escrow per lease, keyed by `lease_id` (`pallet-lease`'s own id
    /// space, reused rather than inventing a separate one -- ADR-029 Sec4,
    /// #21's own "idempotent correlation with finalized leases" criterion).
    #[pallet::storage]
    #[pallet::getter(fn escrows)]
    pub type Escrows<T: Config> =
        StorageMap<_, Blake2_128Concat, LeaseId, EscrowRecord<T>, OptionQuery>;

    /// Issue #271: the legacy quarantine. Pre-#248-shaped `EscrowRecord`s
    /// (the layout whose `last_period_end` was a `u32` BLOCK NUMBER before
    /// #248 widened it to `u64` Unix seconds) are moved here, as raw bytes,
    /// by the runtime's `MigrateEscrowStorageVersion` -- and removed from
    /// [`Escrows`], so every settlement path (`complete_and_payout`,
    /// `stream_settle`, `refund_escrow`, `dispute_escrow`,
    /// `resolve_dispute`) fails `EscrowNotFound` on them: nothing can be
    /// settled, streamed, or refunded from a record the current layout
    /// cannot read faithfully. The ONLY exit is
    /// [`Pallet::release_quarantined_escrow`] (`DisputeOrigin`-gated),
    /// which releases the entry's still-reserved remainder to its payer
    /// and removes the entry. Lives in THIS pallet (not the runtime) for
    /// cohesion with `Escrows`: the migration that fills it, the release
    /// that drains it, and the funds it guards all share this pallet's
    /// custody machinery (`ReservableCurrency`, `PayerOpenEscrowCount`).
    #[pallet::storage]
    #[pallet::getter(fn legacy_quarantine)]
    pub type LegacyQuarantine<T: Config> =
        StorageMap<_, Blake2_128Concat, LeaseId, QuarantinedEscrow<T>, OptionQuery>;

    /// Each escrow's usage bound (ADR-029 Amendment 1). Absent only for an
    /// escrow funded before the map existed.
    #[pallet::storage]
    #[pallet::getter(fn billing_terms)]
    pub type EscrowTerms<T: Config> =
        StorageMap<_, Blake2_128Concat, LeaseId, BillingTerms, OptionQuery>;

    /// The usage totals each escrow has settled (ADR-029 Amendment 1 §6).
    /// The Provider Agent reads them back if it loses its own count.
    #[pallet::storage]
    #[pallet::getter(fn settled_usage)]
    pub type SettledUsage<T: Config> =
        StorageMap<_, Blake2_128Concat, LeaseId, UsageTotals, ValueQuery>;

    /// Charges not yet paid out (ADR-029 Amendment 1). Absent when nothing
    /// is held.
    #[pallet::storage]
    #[pallet::getter(fn payout_hold)]
    pub type PayoutHolds<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        LeaseId,
        PayoutHold<BalanceOf<T>, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// Emergency circuit breaker (ADR-029 Sec10). While `true`, no new
    /// escrow can be funded and no existing escrow can change state --
    /// funds already reserved stay reserved, frozen in place, never
    /// auto-refunded and never seized.
    #[pallet::storage]
    pub type EscrowPaused<T: Config> = StorageValue<_, bool, ValueQuery>;

    /// The block the last emergency pause was lifted at. Every deadline that
    /// was running then starts again from it, so that paused time counts for
    /// none.
    #[pallet::storage]
    pub type ResumedAt<T: Config> = StorageValue<_, BlockNumberFor<T>, OptionQuery>;

    /// The open dispute of each `Disputed` escrow. An escrow disputed before
    /// this map existed has no entry: it never lapses and holds no deposit.
    #[pallet::storage]
    pub type Disputes<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        LeaseId,
        OpenDispute<T::AccountId, BalanceOf<T>, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// The last lapsed dispute of each escrow that had one.
    #[pallet::storage]
    pub type LapsedDisputes<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        LeaseId,
        LapsedDispute<T::AccountId, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// Count of this account's escrows currently holding reserved funds as
    /// `payer` (state `Funded`, or `Disputed` reached directly from
    /// `Funded` -- i.e. an escrow whose `max_charge` is still actually
    /// reserved on-chain, not yet repatriated/unreserved/written off).
    /// Backs the reverse half of the reserve-contamination guard: the
    /// runtime's `pallet-network-validator::register_validator` reads this
    /// directly (`PayerOpenEscrowCount::<Runtime>::get(who) > 0`) to refuse
    /// registering an account that currently has escrow funds locked as
    /// payer. Bounded per account (a `u32` counter, not an unbounded list),
    /// so no new unbounded storage is introduced.
    #[pallet::storage]
    pub type PayerOpenEscrowCount<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// ADR-030 Sec4: 100 bps (1%), a deliberately conservative MVP
    /// default -- easy to justify as negligible against a payer's total
    /// cost, a starting point for governance to raise deliberately as the
    /// network matures.
    #[pallet::type_value]
    pub fn DefaultFeeBasisPoints<T: Config>() -> u16 {
        100
    }

    /// Governed protocol usage fee rate, in basis points (0..=10_000,
    /// further bounded by `MaxFeeBasisPoints`). Deducted from the settled
    /// amount only at `complete_and_payout` / `resolve_dispute`'s
    /// `PayProvider` outcome (ADR-030 Sec2) -- never at `fund_escrow`,
    /// `refund_escrow`, or `resolve_dispute`'s `RefundPayer` outcome, all
    /// of which move zero fee regardless of this value.
    #[pallet::storage]
    #[pallet::getter(fn fee_basis_points)]
    pub type FeeBasisPoints<T: Config> = StorageValue<_, u16, ValueQuery, DefaultFeeBasisPoints<T>>;

    /// Governed destination for the protocol usage fee (ADR-030 Sec3).
    /// Starts unset (`OptionQuery`, no default) so a payout with a
    /// nonzero `FeeBasisPoints` and no configured treasury fails closed
    /// (`Error::TreasuryAccountNotConfigured`) rather than silently
    /// skipping the fee or crediting it nowhere.
    #[pallet::storage]
    #[pallet::getter(fn treasury_account)]
    pub type TreasuryAccount<T: Config> = StorageValue<_, T::AccountId, OptionQuery>;

    /// What a new chain starts with. Both fields left out keeps the storage
    /// defaults: `DefaultFeeBasisPoints` and no treasury, a state in which no
    /// escrow can be settled. The chain spec builders refuse that state; this
    /// build step only refuses a fee written out with no account, or above
    /// `MaxFeeBasisPoints`.
    #[pallet::genesis_config]
    #[derive(frame_support::DefaultNoBound)]
    pub struct GenesisConfig<T: Config> {
        pub treasury_account: Option<T::AccountId>,
        pub fee_basis_points: Option<u16>,
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            if let Some(fee) = self.fee_basis_points {
                assert!(
                    fee <= T::MaxFeeBasisPoints::get(),
                    "escrow genesis: the fee is above MaxFeeBasisPoints"
                );
                assert!(
                    fee == 0 || self.treasury_account.is_some(),
                    "escrow genesis: a non-zero fee needs a treasury account"
                );
                FeeBasisPoints::<T>::put(fee);
            }
            if let Some(account) = &self.treasury_account {
                TreasuryAccount::<T>::put(account);
            }
        }
    }

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        EscrowFunded {
            lease_id: LeaseId,
            payer: T::AccountId,
            provider: T::AccountId,
            max_charge: BalanceOf<T>,
            metering_schema_version: u16,
        },
        /// `evidence_hash` is a hash of the full submitted evidence, for
        /// #20's off-chain invoice ledger to correlate against -- the
        /// `MeteringSummary` itself is never stored past this call.
        EscrowSettled {
            lease_id: LeaseId,
            provider: T::AccountId,
            charged_amount: BalanceOf<T>,
            evidence_hash: [u8; 32],
        },
        EscrowRefunded {
            lease_id: LeaseId,
            payer: T::AccountId,
            amount: BalanceOf<T>,
        },
        /// Held charges left the payer's reserve: `amount` is the gross
        /// figure, split between provider and protocol fee.
        PayoutReleased {
            lease_id: LeaseId,
            provider: T::AccountId,
            amount: BalanceOf<T>,
        },
        EscrowDisputed {
            lease_id: LeaseId,
            disputed_by: T::AccountId,
            reason_hash: [u8; 32],
        },
        DisputeResolved {
            lease_id: LeaseId,
            outcome: DisputeOutcome<BalanceOf<T>>,
            provider_amount: BalanceOf<T>,
            payer_amount: BalanceOf<T>,
        },
        EscrowPausedSet {
            paused: bool,
        },
        /// A confirmed, irrecoverable shortfall between this escrow's own
        /// `max_charge` bookkeeping and what is actually reserved on-chain
        /// for `payer` was written off by [`Pallet::resolve_dispute`]
        /// rather than left permanently stuck. Only ever emitted from that
        /// root-gated path -- `complete_and_payout`/`refund_escrow` still
        /// fail closed (`Error::ReserveAccountingInconsistent`) on any such
        /// inconsistency, by design; this event exists specifically for the
        /// case that guard cannot self-resolve. `provider_amount`/
        /// `payer_amount` are what was actually moved from what was
        /// actually available (in the same priority order the outcome
        /// already implies -- `PayProvider` pays the provider first, any
        /// leftover reservation returns to the payer; `RefundPayer` returns
        /// whatever remains to the payer); `shortfall` is the portion of
        /// `expected_total` (`max_charge`) that could not be recovered at
        /// all, e.g. because it was already moved or burned elsewhere
        /// against the same shared reserved balance. No protocol fee
        /// (ADR-030) is ever taken on a write-off -- see
        /// [`Pallet::resolve_dispute`]'s doc comment.
        EscrowShortfallWrittenOff {
            lease_id: LeaseId,
            payer: T::AccountId,
            provider: T::AccountId,
            expected_total: BalanceOf<T>,
            provider_amount: BalanceOf<T>,
            payer_amount: BalanceOf<T>,
            shortfall: BalanceOf<T>,
        },
        /// Emitted by `set_fee_basis_points` on every change, carrying both
        /// the old and new rate so a rate change is always visible in the
        /// on-chain event log (ADR-030 Sec4).
        FeeBasisPointsUpdated {
            old: u16,
            new: u16,
        },
        /// Emitted by `set_treasury_account` on every change.
        TreasuryAccountUpdated {
            old: Option<T::AccountId>,
            new: T::AccountId,
        },
        /// The protocol usage fee portion actually transferred to
        /// `treasury_account`, alongside `EscrowSettled` /
        /// `DisputeResolved`'s `PayProvider` outcome -- a dedicated event,
        /// not a silently-added field on either of those, so the fee
        /// split is visible without needing to know to look for it.
        /// Never emitted for a zero fee (ADR-030 Sec2/Sec4): a `$0`
        /// "fee collected" event carries no information, matching this
        /// pallet's existing skip-the-zero-value-transfer behavior. Also
        /// never emitted alongside [`Event::EscrowShortfallWrittenOff`] --
        /// see [`Pallet::resolve_dispute`]'s doc comment.
        ProtocolFeeCollected {
            lease_id: LeaseId,
            fee_amount: BalanceOf<T>,
            treasury_account: T::AccountId,
        },
        /// Streaming settlement (issue #51): one [`Pallet::stream_settle`]
        /// call accepted and paid out a period's verified usage without
        /// closing the escrow. `period_charged` is what this specific call
        /// moved (net of nothing -- this is the gross charge before the
        /// ADR-030 fee split, matching `EscrowSettled.charged_amount`'s own
        /// convention of reporting the payer's charge, not the provider's
        /// net receipt); `cumulative_charged` is the running total across
        /// every period this escrow has ever streamed, so a consumer does
        /// not need to replay every prior event to know how much of
        /// `max_charge` remains. Emitted whether or not this call also
        /// triggered [`Event::EscrowDegraded`] below.
        EscrowStreamed {
            lease_id: LeaseId,
            provider: T::AccountId,
            period_charged: BalanceOf<T>,
            cumulative_charged: BalanceOf<T>,
            evidence_hash: [u8; 32],
        },
        /// Streaming settlement: a [`Pallet::stream_settle`] call's
        /// verified, computed charge for its period exceeded what remained
        /// of `max_charge`; the payout was capped at the remainder
        /// (`capped_amount`) instead of erroring the call outright, and the
        /// escrow moved to the terminal `EscrowState::Degraded`.
        /// `requested_amount` is the full charge the evidence computed to
        /// (informational only -- it was never owed beyond `capped_amount`,
        /// and no debt or further accrual attempt follows this event). See
        /// the module doc comment's "Explicit degradation" section.
        EscrowDegraded {
            lease_id: LeaseId,
            provider: T::AccountId,
            capped_amount: BalanceOf<T>,
            requested_amount: BalanceOf<T>,
        },
        /// Issue #271: one pre-#248-shaped `EscrowRecord` was moved out of
        /// `Escrows` into [`LegacyQuarantine`] by the runtime's migration.
        /// Emitted per quarantined entry; the sweep that produced them
        /// always ends with exactly one [`Event::LegacyQuarantineSweep`].
        EscrowQuarantined {
            lease_id: LeaseId,
            payer: T::AccountId,
            provider: T::AccountId,
        },
        /// Issue #271: end-of-sweep summary -- `quarantined` entries moved
        /// into [`LegacyQuarantine`] this run, `remaining_legacy` legacy-
        /// shaped entries still in `Escrows` afterwards (non-zero ONLY when
        /// the run hit the runtime's per-run cap --
        /// `MAX_LEGACY_QUARANTINE_PER_BLOCK`, 100 -- and the next runtime
        /// upgrade resumes the sweep: the storage version stays 0 until a
        /// sweep completes with nothing remaining), and `cap` the bound
        /// this run applied.
        LegacyQuarantineSweep {
            quarantined: u32,
            remaining_legacy: u64,
            cap: u32,
        },
        /// Issue #271: [`Pallet::release_quarantined_escrow`] released a
        /// quarantined escrow: `released_amount` is the still-reserved
        /// remainder (`max_charge - cumulative_charged`) unreserved back to
        /// `payer` -- zero for an entry whose funds already left the
        /// reservation pre-#248 (terminal state). The entry is removed, so
        /// the release can never run a second time.
        QuarantinedEscrowReleased {
            lease_id: LeaseId,
            payer: T::AccountId,
            provider: T::AccountId,
            released_amount: BalanceOf<T>,
        },
        /// Issue #184: a dispute was resolved on an escrow that had already
        /// been settled and held nothing, so the resolution could not move
        /// any funds, whatever its outcome. `paid_out` is what had reached
        /// the provider (fee included) before the dispute. Nothing is short:
        /// [`Event::EscrowShortfallWrittenOff`] is only for money that
        /// should still have been reserved and was not.
        DisputeMovedNoFunds {
            lease_id: LeaseId,
            paid_out: BalanceOf<T>,
        },
        /// No ruling came in time: the escrow is back in the state it was
        /// disputed from, and the usual rules finish it.
        DisputeLapsed {
            lease_id: LeaseId,
            opened_by: T::AccountId,
        },
        DisputeDepositReturned {
            lease_id: LeaseId,
            who: T::AccountId,
            amount: BalanceOf<T>,
        },
        /// The ruling went against the account that opened the dispute.
        DisputeDepositBurned {
            lease_id: LeaseId,
            who: T::AccountId,
            amount: BalanceOf<T>,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// `EscrowPaused` is set; no escrow may fund or change state.
        Paused,
        /// An escrow already exists for this `lease_id`.
        EscrowAlreadyFunded,
        /// `max_charge` is below `MinEscrowAmount`.
        EscrowBelowMinimum,
        /// `LeaseExists` reports no such lease.
        LeaseDoesNotExist,
        /// The payer's free balance could not cover `max_charge`.
        InsufficientFreeBalance,
        /// No `EscrowRecord` exists for this `lease_id`.
        EscrowNotFound,
        /// The escrow is not in `Funded` state (already completed,
        /// refunded, or under dispute).
        EscrowNotFunded,
        /// The evidence's own `lease_id` field does not match the
        /// `lease_id` this call names -- closes a cross-escrow replay
        /// where evidence signed for one lease is submitted against a
        /// different one.
        LeaseIdMismatch,
        /// `evidence.metering_schema_version` does not match the version
        /// committed at funding time.
        MeteringSchemaVersionMismatch,
        /// `ProviderKeyLookup` has no public key for this escrow's
        /// provider.
        ProviderKeyNotFound,
        /// `sp_io::crypto::ed25519_verify` rejected the evidence's
        /// signature.
        InvalidSignature,
        /// `evidence.sequence` is not strictly greater than
        /// `last_evidence_sequence`.
        EvidenceSequenceReplay,
        /// `period_end` precedes `period_start`.
        InvalidMeteringPeriod,
        /// `period_end - period_start` exceeds `MaxMeteringPeriodSeconds`.
        MeteringPeriodTooLong,
        /// A checked arithmetic operation over usage x price overflowed.
        ArithmeticOverflow,
        /// A counter of the statement is below the total already settled.
        TotalBelowSettled,
        /// A `ReservableCurrency` reserve/unreserve/repatriate call moved
        /// less than expected -- the reserved balance this pallet tracks
        /// no longer matches what is actually reserved on-chain for this
        /// account. Failing closed rather than silently under-crediting
        /// either party.
        ReserveAccountingInconsistent,
        /// `RefundWindow` blocks have not yet elapsed since `funded_at`.
        RefundWindowNotElapsed,
        /// The caller is not this escrow's `payer`.
        NotPayer,
        /// The caller is neither this escrow's `payer` nor its `provider`.
        NotPartyToEscrow,
        /// The escrow is already `Disputed`.
        AlreadyDisputed,
        /// This escrow has already used its one lifetime dispute
        /// opportunity (ADR-029 Sec4.4/Sec11 -- no appeals process).
        /// Raised regardless of `DisputeWindow` timing: a second dispute
        /// is never allowed, not even a second one still nominally inside
        /// a (re-armed) window.
        EscrowAlreadyDisputedOnce,
        /// `DisputeWindow` blocks have elapsed since the escrow settled.
        DisputeWindowElapsed,
        /// The escrow is not currently `Disputed`.
        NotDisputed,
        /// `resolve_dispute`'s `PayProvider(amount)` exceeds `max_charge`.
        PayoutExceedsCap,
        /// `payer` is currently a registered Network Validator (any
        /// status -- `Active`, `Suspended`, or `Exiting` all still hold
        /// reserved stake). Rejected because `pallet-escrow` and
        /// `pallet-network-validator` share one untagged, per-account
        /// `ReservableCurrency` reserved balance: a validator slash is not
        /// scoped to the validator's own stake, so an account holding both
        /// roles risks an unrelated slash consuming this escrow's reserved
        /// `max_charge`. See [`ValidatorRegistrationInspector`].
        PayerIsRegisteredValidator,
        /// ADR-036 §5: `payer` currently has an open bond in
        /// `pallet-provider-registry`. Rejected for the same
        /// reserve-contamination reason as [`Error::PayerIsRegisteredValidator`]
        /// -- a bonded provider and an escrow payer would otherwise share
        /// one untagged reserved balance.
        PayerIsBondedProvider,
        /// `set_fee_basis_points`'s `new_bps` exceeds `MaxFeeBasisPoints`.
        FeeExceedsCap,
        /// A payout with `FeeBasisPoints > 0` was attempted with no
        /// `TreasuryAccount` configured. Fails closed rather than silently
        /// skipping the fee or crediting it nowhere (ADR-030 Sec3).
        TreasuryAccountNotConfigured,
        /// Streaming settlement (issue #51): `evidence.period_start` is
        /// strictly less than `escrow.last_period_end` -- this evidence
        /// record claims to (at least partially) re-bill a period this
        /// escrow has already paid for. Closes a double-accrual vector the
        /// `sequence` replay check does not: `sequence` only has to
        /// increase, it says nothing about which period range it covers.
        MeteringPeriodOverlap,
        /// Streaming settlement: `resolve_dispute`'s `PayProvider(amount)`
        /// named a total lower than `escrow.cumulative_charged` --
        /// governance cannot adjudicate a lifetime total below what this
        /// escrow has already irreversibly streamed to the provider on
        /// verified evidence. Redirect only the still-reserved remainder
        /// instead.
        PayoutBelowAlreadyStreamed,
        /// Issue #271: no [`LegacyQuarantine`] entry exists for this
        /// `lease_id` -- either it was never legacy-shaped (never
        /// quarantined), or it was already released (releases are
        /// one-shot: the entry is removed on release).
        QuarantinedEscrowNotFound,
        /// `provider` is not the lease's provider.
        NotLeaseProvider,
        /// The caller of `fund_escrow` is not the lease's consumer.
        NotLeaseConsumer,
        /// The CPU, RAM or storage limits differ from the figures the
        /// scheduled lease committed.
        UsageLimitsMismatch,
        /// `complete_and_payout` needs a statement signed as final.
        StatementNotFinal,
        /// `stream_settle` does not take a final statement.
        StatementIsFinal,
        /// No held charge of this escrow is past its release date.
        NothingToRelease,
        /// Held charges wait for the dispute to be resolved.
        PayoutUnderDispute,
        /// The lease never started: nothing can be charged.
        LeaseNotStarted,
        /// The lease's term is over: only a final statement is accepted, and
        /// no new escrow.
        LeaseOver,
        /// A started lease is refunded only once its term is over.
        LeaseStillRunning,
        /// The time to rule on this dispute has passed.
        DisputeLapsed,
        /// Only the payer can dispute a settled escrow.
        SettledDisputeByProvider,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Reserve `max_charge` from the caller's **own** free balance and
        /// open an escrow for `lease_id`. The caller must be the lease's
        /// `consumer` and `provider` its provider (ADR-029 Amendment 1).
        /// Funds never leave the payer's account or enter a pooled account;
        /// they are merely earmarked. `limits` bounds what each second of
        /// chain time can be billed (see [`UsageLimits`]).
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::fund_escrow())]
        pub fn fund_escrow(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            provider: T::AccountId,
            max_charge: BalanceOf<T>,
            price: PriceSchedule,
            metering_schema_version: u16,
            limits: UsageLimits,
        ) -> DispatchResult {
            let payer = ensure_signed(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            ensure!(
                !Escrows::<T>::contains_key(lease_id),
                Error::<T>::EscrowAlreadyFunded
            );
            ensure!(
                max_charge >= T::MinEscrowAmount::get(),
                Error::<T>::EscrowBelowMinimum
            );
            let lease = T::LeaseInspector::lease(lease_id).ok_or(Error::<T>::LeaseDoesNotExist)?;
            // ADR-045 Amendment 7: a funding sent just before a cancel must
            // not lock money on a closed lease.
            ensure!(lease.over_since.is_none(), Error::<T>::LeaseOver);
            ensure!(lease.provider == provider, Error::<T>::NotLeaseProvider);
            ensure!(lease.consumer == payer, Error::<T>::NotLeaseConsumer);
            if let Some(resources) = lease.resources {
                ensure!(
                    limits.cpu_millicores == resources.cpu_millicores
                        && limits.ram_mb == resources.ram_mb
                        && limits.storage_gb == resources.storage_gb,
                    Error::<T>::UsageLimitsMismatch
                );
            }
            // Reserve-contamination guard: a registered Network Validator
            // (any status) may not also become an escrow payer, since both
            // pallets reserve against the same untagged per-account balance
            // (see `ValidatorRegistrationInspector`'s doc comment).
            ensure!(
                !T::ValidatorInspector::is_registered(&payer),
                Error::<T>::PayerIsRegisteredValidator
            );
            // ADR-036 §5: third edge of the same guard -- an account with
            // an open provider bond may not also become an escrow payer.
            ensure!(
                !T::ProviderBondInspector::has_open_bond(&payer),
                Error::<T>::PayerIsBondedProvider
            );

            T::Currency::reserve(&payer, max_charge)
                .map_err(|_| Error::<T>::InsufficientFreeBalance)?;

            let funded_at = frame_system::Pallet::<T>::block_number();
            Escrows::<T>::insert(
                lease_id,
                EscrowRecord {
                    payer: payer.clone(),
                    provider: provider.clone(),
                    lease_id,
                    max_charge,
                    price,
                    metering_schema_version,
                    last_evidence_sequence: 0,
                    state: EscrowState::Funded,
                    funded_at,
                    settled_at: None,
                    disputed_once: false,
                    cumulative_charged: Zero::zero(),
                    last_period_end: 0,
                    last_period_end_block: None,
                    last_streamed_at: None,
                },
            );
            EscrowTerms::<T>::insert(
                lease_id,
                BillingTerms {
                    limits,
                    funded_at_secs: T::UnixTime::now().as_secs(),
                },
            );
            PayerOpenEscrowCount::<T>::mutate(&payer, |count| *count = count.saturating_add(1));

            Self::deposit_event(Event::EscrowFunded {
                lease_id,
                payer,
                provider,
                max_charge,
                metering_schema_version,
            });
            Ok(())
        }

        /// Close an escrow on the provider's final [`MeteringSummary`]:
        /// hold the charge it computes to (at most `max_charge`) until the
        /// dispute window closes, and return the rest to the payer.
        /// Permissionless: any relayer holding the signed evidence --
        /// including but not limited to the Control Plane bridge account or
        /// the provider itself -- may submit it (ADR-029 Sec4.2/Sec9).
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::complete_and_payout())]
        pub fn complete_and_payout(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            evidence: MeteringSummary,
        ) -> DispatchResult {
            let _submitter = ensure_signed(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            ensure!(evidence.lease_id == lease_id, Error::<T>::LeaseIdMismatch);
            ensure!(evidence.final_statement, Error::<T>::StatementNotFinal);

            let mut escrow = Escrows::<T>::get(lease_id).ok_or(Error::<T>::EscrowNotFound)?;
            Self::lapse_if_due(lease_id, &mut escrow)?;
            ensure!(
                escrow.state == EscrowState::Funded,
                Error::<T>::EscrowNotFunded
            );
            let lease = T::LeaseInspector::lease(lease_id).ok_or(Error::<T>::LeaseDoesNotExist)?;
            ensure!(lease.started, Error::<T>::LeaseNotStarted);

            // Shared with `stream_settle`: schema check, signature
            // verification, sequence-replay and period-bound/overlap
            // checks, and the charge for what the totals add -- see
            // `verify_and_charge`'s own doc comment.
            let (requested_amount, settled) =
                Self::verify_and_charge(lease_id, &escrow, &evidence, lease.over_since)?;
            let remaining_cap = escrow.max_charge.saturating_sub(escrow.cumulative_charged);
            // Capped like `stream_settle`: one closing statement charges
            // what the partial ones it covers would have.
            let charged_amount = requested_amount.min(remaining_cap);
            let capped = requested_amount > remaining_cap;
            // Refuse a settlement that could not be paid out later (no
            // treasury configured) now, while nothing has changed.
            Self::split_fee(charged_amount)?;
            Self::try_release_matured(lease_id, &escrow);
            Self::hold_charge(lease_id, charged_amount);
            SettledUsage::<T>::insert(lease_id, settled);

            // Streaming: the remainder returned to the payer is measured
            // against `remaining_cap`, not the escrow's full `max_charge`
            // -- what was already streamed in earlier periods has already
            // left this escrow's reservation and must not be counted here
            // a second time. Reduces to the original `max_charge -
            // charged_amount` when `cumulative_charged == 0`.
            let remainder = remaining_cap.saturating_sub(charged_amount);
            if !remainder.is_zero() {
                let unreleased = T::Currency::unreserve(&escrow.payer, remainder);
                ensure!(
                    unreleased.is_zero(),
                    Error::<T>::ReserveAccountingInconsistent
                );
            }

            let evidence_hash = evidence.blake2_256();
            escrow.state = if capped {
                EscrowState::Degraded
            } else {
                EscrowState::Completed
            };
            escrow.last_evidence_sequence = evidence.sequence;
            escrow.last_period_end = evidence.period_end;
            escrow.cumulative_charged = escrow.cumulative_charged.saturating_add(charged_amount);
            let now = frame_system::Pallet::<T>::block_number();
            // ADR-047 Am.2 §2: the block-number counterpart of
            // `last_period_end`, written here exactly where the seconds
            // field is written (settle_provider_reward's streaming clip
            // anchor). Same acceptance block as `settled_at` below.
            escrow.last_period_end_block = Some(now);
            escrow.settled_at = Some(now);
            let provider = escrow.provider.clone();
            // The payer's slot stays open while a charge is still reserved.
            if !PayoutHolds::<T>::contains_key(lease_id) {
                Self::decrement_payer_open_count(&escrow.payer);
            }
            Escrows::<T>::insert(lease_id, escrow);
            // Only an accepted closing ends the lease.
            T::LeaseInspector::complete_on_closing(lease_id);

            Self::deposit_event(Event::EscrowSettled {
                lease_id,
                provider: provider.clone(),
                charged_amount,
                evidence_hash,
            });
            if capped {
                Self::deposit_event(Event::EscrowDegraded {
                    lease_id,
                    provider,
                    capped_amount: charged_amount,
                    requested_amount,
                });
            }
            Ok(())
        }

        /// Self-service refund. Restricted to this escrow's own `payer`,
        /// callable once `RefundWindow` blocks have elapsed since
        /// `funded_at` with no completion -- needs no governance origin at
        /// all, the block-height check is itself the authorization
        /// (ADR-029 Sec4.3).
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::refund_escrow())]
        pub fn refund_escrow(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            let mut escrow = Escrows::<T>::get(lease_id).ok_or(Error::<T>::EscrowNotFound)?;
            ensure!(who == escrow.payer, Error::<T>::NotPayer);
            Self::lapse_if_due(lease_id, &mut escrow)?;
            ensure!(
                escrow.state == EscrowState::Funded,
                Error::<T>::EscrowNotFunded
            );
            let now = frame_system::Pallet::<T>::block_number();
            // A started lease is refunded only once its term is over, one
            // window after its end alone (ADR-029 Amendment 2): no statement
            // moves that date. A lease that never started, or is unknown,
            // keeps the window from funding or from the last streamed charge.
            let anchor = match T::LeaseInspector::lease(lease_id) {
                Some(lease) if lease.started => {
                    let over: BlockNumberFor<T> = lease
                        .over_since
                        .ok_or(Error::<T>::LeaseStillRunning)?
                        .saturated_into();
                    over.max(escrow.funded_at)
                }
                _ => escrow.last_streamed_at.unwrap_or(escrow.funded_at),
            };
            let unlock_at =
                Self::counted_from(lease_id, anchor).saturating_add(T::RefundWindow::get());
            ensure!(now >= unlock_at, Error::<T>::RefundWindowNotElapsed);

            Self::close_by_refund(lease_id, escrow, now)
        }

        /// Freeze an escrow pending governance resolution. Callable by
        /// either the payer or the provider, from `Funded` at any time, or
        /// from `Completed`/`Refunded` within `DisputeWindow` blocks of
        /// settling (ADR-029 Sec4.4) -- but at most **once, ever**, per
        /// escrow (ADR-029 Sec4.4's "not disputable forever" combined with
        /// Sec11's "no appeals process"): once `disputed_once` is set,
        /// this call is rejected regardless of state or window timing, so
        /// `resolve_dispute` resetting `settled_at` on a resolution can
        /// never re-open a second dispute window.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::dispute_escrow())]
        pub fn dispute_escrow(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            reason_hash: [u8; 32],
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            let mut escrow = Escrows::<T>::get(lease_id).ok_or(Error::<T>::EscrowNotFound)?;
            ensure!(
                who == escrow.payer || who == escrow.provider,
                Error::<T>::NotPartyToEscrow
            );
            Self::lapse_if_due(lease_id, &mut escrow)?;
            // A lapsed dispute used up only its opener's right.
            let lapsed_own =
                LapsedDisputes::<T>::get(lease_id).is_some_and(|lapsed| lapsed.opener == who);

            match escrow.state {
                EscrowState::Funded => {
                    ensure!(
                        !escrow.disputed_once && !lapsed_own,
                        Error::<T>::EscrowAlreadyDisputedOnce
                    );
                }
                EscrowState::Completed | EscrowState::Refunded | EscrowState::Degraded => {
                    // Root-cause fix for the dispute re-arming finding: a
                    // second dispute of an escrow that already used its one
                    // lifetime dispute opportunity must be rejected
                    // outright, before even looking at timing -- otherwise
                    // `resolve_dispute` resetting `settled_at` on every
                    // resolution would re-open this window indefinitely.
                    // `Degraded` (streaming, issue #51) is treated exactly
                    // like `Completed`/`Refunded` here: it is just as
                    // terminal, and disputing "the cap-cutoff was unfair"
                    // deserves the same one-shot post-settlement window as
                    // any other settled outcome.
                    ensure!(
                        !escrow.disputed_once && !lapsed_own,
                        Error::<T>::EscrowAlreadyDisputedOnce
                    );
                    // Nothing above what was measured is still reserved, so no
                    // ruling could give the provider more: its dispute would
                    // only lose it the deposit.
                    ensure!(who == escrow.payer, Error::<T>::SettledDisputeByProvider);
                    let settled_at = escrow.settled_at.unwrap_or(escrow.funded_at);
                    let now = frame_system::Pallet::<T>::block_number();
                    let deadline = Self::counted_from(lease_id, settled_at)
                        .saturating_add(T::DisputeWindow::get());
                    ensure!(now <= deadline, Error::<T>::DisputeWindowElapsed);
                }
                EscrowState::Disputed => return Err(Error::<T>::AlreadyDisputed.into()),
            }

            // What is past its release date is no longer contested: pay it
            // out before freezing the rest. Best effort, so that an escrow
            // whose payment fails can still be brought to governance.
            Self::try_release_matured(lease_id, &escrow);

            let deposit = T::DisputeDeposit::get();
            T::DepositHolds::hold(&HoldReason::DisputeDeposit.into(), &who, deposit)
                .map_err(|_| Error::<T>::InsufficientFreeBalance)?;
            Disputes::<T>::insert(
                lease_id,
                OpenDispute {
                    opener: who.clone(),
                    since: frame_system::Pallet::<T>::block_number(),
                    from: escrow.state,
                    deposit,
                },
            );

            escrow.state = EscrowState::Disputed;
            escrow.disputed_once = true;
            Escrows::<T>::insert(lease_id, escrow);

            Self::deposit_event(Event::EscrowDisputed {
                lease_id,
                disputed_by: who,
                reason_hash,
            });
            Ok(())
        }

        /// Settle a disputed escrow. `DisputeOrigin`-gated -- the sole
        /// remaining sudo-key surface in this pallet (ADR-029 Sec4.5/Sec9).
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::resolve_dispute())]
        pub fn resolve_dispute(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            outcome: DisputeOutcome<BalanceOf<T>>,
        ) -> DispatchResult {
            T::DisputeOrigin::ensure_origin(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            let mut escrow = Escrows::<T>::get(lease_id).ok_or(Error::<T>::EscrowNotFound)?;
            ensure!(
                escrow.state == EscrowState::Disputed,
                Error::<T>::NotDisputed
            );
            // Before any balance is read: the deposit leaves the opener's
            // held funds here.
            if let Some(dispute) = Disputes::<T>::take(lease_id) {
                ensure!(
                    frame_system::Pallet::<T>::block_number() < Self::lapses_at(&dispute),
                    Error::<T>::DisputeLapsed
                );
                // Returned when the ruling gives the opener more than the
                // signed statements alone would.
                let measured = escrow.cumulative_charged;
                let upheld = match &outcome {
                    DisputeOutcome::RefundPayer => dispute.opener == escrow.payer,
                    DisputeOutcome::PayProvider(amount) => {
                        if dispute.opener == escrow.provider {
                            *amount > measured
                        } else {
                            *amount < measured
                        }
                    }
                };
                if upheld {
                    Self::return_deposit(lease_id, &dispute)?;
                } else {
                    Self::burn_deposit(lease_id, &dispute)?;
                }
            }
            let max_charge = escrow.max_charge;
            let held = Self::held_amount(lease_id);
            // What has already reached the provider (or the fee treasury).
            let released = escrow.cumulative_charged.saturating_sub(held);
            // What is still reserved for *this* escrow. Before settlement,
            // everything not yet paid out; after it, only the held charges
            // (the rest went back to the payer). The currency's reserved
            // balance is account-wide, so this figure must never be read
            // from it: that would draw on the payer's other escrows.
            let reserved = if escrow.settled_at.is_none() {
                max_charge.saturating_sub(released)
            } else {
                held
            };
            // Whether this escrow still occupies a slot in
            // `PayerOpenEscrowCount`.
            let counted = escrow.settled_at.is_none() || !held.is_zero();
            let nothing_to_move = !counted;
            // A confirmed shortfall on the account (see the module doc
            // comment's reserve-contamination note): pay what is actually
            // there, take no fee, and report the rest.
            let short = T::Currency::reserved_balance(&escrow.payer) < reserved;

            let (provider_amount, payer_amount, final_state, shortfall) = match outcome {
                DisputeOutcome::PayProvider(amount) => {
                    ensure!(amount <= max_charge, Error::<T>::PayoutExceedsCap);
                    // `amount` is the provider's lifetime total: never less
                    // than what already left the reserve, never more than
                    // that plus what is still reserved.
                    ensure!(amount >= released, Error::<T>::PayoutBelowAlreadyStreamed);
                    let incremental = amount.saturating_sub(released);
                    ensure!(incremental <= reserved, Error::<T>::PayoutExceedsCap);
                    let remainder = reserved.saturating_sub(incremental);
                    let (paid, returned) = if short {
                        let unmoved = T::Currency::repatriate_reserved(
                            &escrow.payer,
                            &escrow.provider,
                            incremental,
                            BalanceStatus::Free,
                        )
                        .map_err(|_| Error::<T>::ReserveAccountingInconsistent)?;
                        let unreleased = T::Currency::unreserve(&escrow.payer, remainder);
                        (
                            incremental.saturating_sub(unmoved),
                            remainder.saturating_sub(unreleased),
                        )
                    } else {
                        // The fee applies to what is paid now; what was
                        // released earlier already paid its own.
                        let paid = Self::pay_from_reserve(
                            lease_id,
                            &escrow.payer,
                            &escrow.provider,
                            incremental,
                        )?;
                        Self::return_to_payer(&escrow.payer, remainder)?;
                        (paid, remainder)
                    };
                    let shortfall = if short {
                        reserved.saturating_sub(paid.saturating_add(returned))
                    } else {
                        Zero::zero()
                    };
                    (paid, returned, EscrowState::Completed, shortfall)
                }
                DisputeOutcome::RefundPayer => {
                    // ADR-029 Sec5: the provider was found in the wrong --
                    // apply the bounded reliability penalty whether or not
                    // any currency still moves.
                    T::ReputationPenalty::apply(&escrow.provider, T::ReliabilityPenaltyBps::get())?;
                    let unreleased = T::Currency::unreserve(&escrow.payer, reserved);
                    (
                        Zero::zero(),
                        reserved.saturating_sub(unreleased),
                        EscrowState::Refunded,
                        unreleased,
                    )
                }
            };

            escrow.state = final_state;
            let now = frame_system::Pallet::<T>::block_number();
            escrow.settled_at = Some(now);
            // This call always fully terminates the escrow's fund
            // lifecycle (paid, refunded, or honestly written off) --
            // `cumulative_charged` is set to `max_charge` so
            // `max_charge - cumulative_charged` reads as zero for any
            // future observer, matching every other terminal exit path.
            escrow.cumulative_charged = max_charge;
            PayoutHolds::<T>::remove(lease_id);
            if counted {
                Self::decrement_payer_open_count(&escrow.payer);
            }
            let payer = escrow.payer.clone();
            let provider = escrow.provider.clone();
            Escrows::<T>::insert(lease_id, escrow);

            Self::deposit_event(Event::DisputeResolved {
                lease_id,
                outcome,
                provider_amount,
                payer_amount,
            });
            if nothing_to_move {
                Self::deposit_event(Event::DisputeMovedNoFunds {
                    lease_id,
                    paid_out: released,
                });
            }
            if !shortfall.is_zero() {
                Self::deposit_event(Event::EscrowShortfallWrittenOff {
                    lease_id,
                    payer,
                    provider,
                    expected_total: max_charge,
                    provider_amount,
                    payer_amount,
                    shortfall,
                });
            }
            Ok(())
        }

        /// Toggle the emergency pause. `PauseOrigin`-gated. While paused,
        /// no state transition below is possible on any escrow -- reserved
        /// funds stay frozen in place, never auto-refunded and never
        /// seized (ADR-029 Sec10).
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::set_paused())]
        pub fn set_paused(origin: OriginFor<T>, paused: bool) -> DispatchResult {
            T::PauseOrigin::ensure_origin(origin)?;
            if !paused && EscrowPaused::<T>::get() {
                ResumedAt::<T>::put(frame_system::Pallet::<T>::block_number());
            }
            EscrowPaused::<T>::put(paused);
            Self::deposit_event(Event::EscrowPausedSet { paused });
            Ok(())
        }

        /// Set the governed protocol usage fee rate (ADR-030 Sec4).
        /// `FeeGovernanceOrigin`-gated. Rejects anything above
        /// `MaxFeeBasisPoints`, leaving storage unchanged.
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::set_fee_basis_points())]
        pub fn set_fee_basis_points(origin: OriginFor<T>, new_bps: u16) -> DispatchResult {
            T::FeeGovernanceOrigin::ensure_origin(origin)?;
            ensure!(
                new_bps <= T::MaxFeeBasisPoints::get(),
                Error::<T>::FeeExceedsCap
            );
            let old = FeeBasisPoints::<T>::get();
            FeeBasisPoints::<T>::put(new_bps);
            Self::deposit_event(Event::FeeBasisPointsUpdated { old, new: new_bps });
            Ok(())
        }

        /// Set the governed protocol treasury account (ADR-030 Sec3).
        /// `FeeGovernanceOrigin`-gated. This is the sole way a nonzero
        /// `FeeBasisPoints` becomes actionable -- with no configured
        /// treasury, `complete_and_payout` / `resolve_dispute` fail
        /// closed instead (`Error::TreasuryAccountNotConfigured`).
        #[pallet::call_index(7)]
        #[pallet::weight(T::WeightInfo::set_treasury_account())]
        pub fn set_treasury_account(
            origin: OriginFor<T>,
            new_account: T::AccountId,
        ) -> DispatchResult {
            T::FeeGovernanceOrigin::ensure_origin(origin)?;
            let old = TreasuryAccount::<T>::get();
            TreasuryAccount::<T>::put(&new_account);
            Self::deposit_event(Event::TreasuryAccountUpdated {
                old,
                new: new_account,
            });
            Ok(())
        }

        /// Streaming settlement (issue #51): verify a provider-signed
        /// [`MeteringSummary`] on-chain exactly like `complete_and_payout`
        /// does, and pay out that period's charge -- but, unlike
        /// `complete_and_payout`, **without** closing the escrow: it stays
        /// `Funded` and may accept another period next time this is called.
        /// Permissionless, same trust model as `complete_and_payout`
        /// (ADR-029 Sec4.2/Sec9). See the module doc comment's "Streaming
        /// settlement" section for the full design, including why this is
        /// a distinct call rather than a flag on `complete_and_payout`
        /// (this one leaves the escrow open). Both cap an over-cap charge
        /// and move to [`EscrowState::Degraded`].
        #[pallet::call_index(8)]
        #[pallet::weight(T::WeightInfo::stream_settle())]
        pub fn stream_settle(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            evidence: MeteringSummary,
        ) -> DispatchResult {
            let _submitter = ensure_signed(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            ensure!(evidence.lease_id == lease_id, Error::<T>::LeaseIdMismatch);
            ensure!(!evidence.final_statement, Error::<T>::StatementIsFinal);

            let mut escrow = Escrows::<T>::get(lease_id).ok_or(Error::<T>::EscrowNotFound)?;
            Self::lapse_if_due(lease_id, &mut escrow)?;
            ensure!(
                escrow.state == EscrowState::Funded,
                Error::<T>::EscrowNotFunded
            );
            let lease = T::LeaseInspector::lease(lease_id).ok_or(Error::<T>::LeaseDoesNotExist)?;
            ensure!(lease.started, Error::<T>::LeaseNotStarted);
            ensure!(lease.over_since.is_none(), Error::<T>::LeaseOver);

            let (period_charge, settled) =
                Self::verify_and_charge(lease_id, &escrow, &evidence, None)?;
            let remaining_cap = escrow.max_charge.saturating_sub(escrow.cumulative_charged);

            // Explicit degradation (module doc comment): cap the payout at
            // what remains instead of erroring the whole call, so verified
            // usage that *is* affordable is never lost. Only strictly
            // exceeding the cap counts as degraded -- a period that exactly
            // exhausts `remaining_cap` is a full, honored payout, handled
            // identically to `complete_and_payout`'s own "exact max_charge"
            // case (`EscrowState::Completed`, not `Degraded`).
            let (this_charge, capped) = if period_charge > remaining_cap {
                (remaining_cap, true)
            } else {
                (period_charge, false)
            };

            Self::split_fee(this_charge)?;
            Self::try_release_matured(lease_id, &escrow);
            Self::hold_charge(lease_id, this_charge);
            SettledUsage::<T>::insert(lease_id, settled);

            let evidence_hash = evidence.blake2_256();
            let now = frame_system::Pallet::<T>::block_number();
            escrow.cumulative_charged = escrow.cumulative_charged.saturating_add(this_charge);
            escrow.last_evidence_sequence = evidence.sequence;
            escrow.last_period_end = evidence.period_end;
            // ADR-047 Am.2 §2: the block-number counterpart of
            // `last_period_end`, written here exactly where the seconds
            // field is written (settle_provider_reward's streaming clip
            // anchor). Same acceptance block as `last_streamed_at` below.
            escrow.last_period_end_block = Some(now);
            escrow.last_streamed_at = Some(now);
            let provider = escrow.provider.clone();
            let cumulative_charged = escrow.cumulative_charged;
            let exhausted = cumulative_charged == escrow.max_charge;
            if capped {
                escrow.state = EscrowState::Degraded;
            } else if exhausted {
                escrow.state = EscrowState::Completed;
            }
            if capped || exhausted {
                escrow.settled_at = Some(now);
                if !PayoutHolds::<T>::contains_key(lease_id) {
                    Self::decrement_payer_open_count(&escrow.payer);
                }
            }
            // Otherwise the escrow stays `Funded`: no `settled_at`, still
            // counted as an open escrow for `PayerOpenEscrowCount`.
            Escrows::<T>::insert(lease_id, escrow);

            Self::deposit_event(Event::EscrowStreamed {
                lease_id,
                provider: provider.clone(),
                period_charged: this_charge,
                cumulative_charged,
                evidence_hash,
            });
            if capped {
                Self::deposit_event(Event::EscrowDegraded {
                    lease_id,
                    provider,
                    capped_amount: this_charge,
                    requested_amount: period_charge,
                });
            }
            Ok(())
        }

        /// Issue #271: release a legacy-quarantined escrow's reserved
        /// remainder back to its payer. `DisputeOrigin`-gated -- the same
        /// adjudication origin as `resolve_dispute` (root today, governance
        /// per ADR-049 §2): releasing quarantined funds is an explicit,
        /// human-checked decision about funds the chain can no longer read
        /// faithfully.
        ///
        /// The released amount is DETERMINED BY THE RECORD, never by the
        /// caller: the still-reserved remainder `max_charge -
        /// cumulative_charged` (both fields decode faithfully in the legacy
        /// layout), and only when the record's `settled_at` is `None` (the
        /// funds-still-reserved signal `resolve_dispute` uses) -- an entry
        /// whose escrow already settled pre-#248 had its reservation fully
        /// released then, so it releases zero and is simply cleared. The
        /// destination is always the record's own `payer` (the account that
        /// reserved the funds at `fund_escrow` time) -- the caller names no
        /// account and no amount, so a release can never be misdirected or
        /// oversized. A short actual reservation (the #160
        /// reserve-contamination class) fails the call closed with
        /// [`Error::ReserveAccountingInconsistent`] BEFORE any currency
        /// moves, so it can never draw on the payer's other escrows'
        /// reservation either. The entry is removed on success: one
        /// release, ever.
        #[pallet::call_index(9)]
        #[pallet::weight(T::WeightInfo::release_quarantined_escrow())]
        pub fn release_quarantined_escrow(
            origin: OriginFor<T>,
            lease_id: LeaseId,
        ) -> DispatchResult {
            T::DisputeOrigin::ensure_origin(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            let entry = LegacyQuarantine::<T>::get(lease_id)
                .ok_or(Error::<T>::QuarantinedEscrowNotFound)?;

            // Funds-still-reserved signal: `settled_at` unset means this
            // escrow never reached a terminal state pre-#248, so its
            // reservation is still on-chain. Same signal `resolve_dispute`
            // uses for the same question.
            let funds_still_reserved = entry.settled_at.is_none();
            let remainder = if funds_still_reserved {
                entry.max_charge.saturating_sub(entry.cumulative_charged)
            } else {
                Zero::zero()
            };

            if !remainder.is_zero() {
                // Fail-closed pre-check: `unreserve` draws on the payer's
                // ACCOUNT-WIDE reserved balance (untagged -- this pallet's
                // fundamental limitation, see the module doc comment), so
                // releasing into a shortfall would silently consume the
                // payer's OTHER escrows' reservations. Check first, move
                // nothing on a shortfall.
                ensure!(
                    T::Currency::reserved_balance(&entry.payer) >= remainder,
                    Error::<T>::ReserveAccountingInconsistent
                );
                let unreleased = T::Currency::unreserve(&entry.payer, remainder);
                ensure!(
                    unreleased.is_zero(),
                    Error::<T>::ReserveAccountingInconsistent
                );
            }

            if funds_still_reserved {
                // The escrow's fund lifecycle ends here (its reservation is
                // released or was already gone): close its slot in the
                // contamination guard's counter, exactly like every other
                // release path. Entries that settled pre-#248 had their
                // count decremented back then -- `funds_still_reserved`
                // keeps that from happening twice.
                Self::decrement_payer_open_count(&entry.payer);
            }
            LegacyQuarantine::<T>::remove(lease_id);

            let payer = entry.payer;
            let provider = entry.provider;
            Self::deposit_event(Event::QuarantinedEscrowReleased {
                lease_id,
                payer,
                provider,
                released_amount: remainder,
            });
            Ok(())
        }

        /// Pay out the charges of an escrow whose dispute window has closed.
        /// Permissionless: the amounts and the accounts come from the
        /// record, never from the caller.
        #[pallet::call_index(10)]
        #[pallet::weight(T::WeightInfo::release_payout())]
        pub fn release_payout(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            let _submitter = ensure_signed(origin)?;
            ensure!(!EscrowPaused::<T>::get(), Error::<T>::Paused);
            let mut escrow = Escrows::<T>::get(lease_id).ok_or(Error::<T>::EscrowNotFound)?;
            let was_disputed = escrow.state == EscrowState::Disputed;
            Self::lapse_if_due(lease_id, &mut escrow)?;
            ensure!(
                escrow.state != EscrowState::Disputed,
                Error::<T>::PayoutUnderDispute
            );
            // A call that applied a lapse succeeds with nothing to pay: the
            // escrow may be back in a state that no other call can act on,
            // and the opener's deposit comes back with the lapse.
            if was_disputed {
                Self::try_release_matured(lease_id, &escrow);
                return Ok(());
            }
            let released = Self::release_matured(lease_id, &escrow)?;
            ensure!(!released.is_zero(), Error::<T>::NothingToRelease);
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// ADR-045 Amendment 7: closes the escrow of a lease its tenant
        /// cancelled, without waiting for `RefundWindow`. A runtime entry
        /// point, not an extrinsic. A disputed escrow is left to its ruling,
        /// and a paused pallet moves no money (the payer can still refund
        /// after the window). It does nothing unless the lease never started
        /// and is over: any other caller would skip the refund window of a
        /// lease that can still owe the provider a statement.
        pub fn close_for_cancelled_lease(lease_id: LeaseId) -> DispatchResult {
            if EscrowPaused::<T>::get() {
                return Ok(());
            }
            let Some(escrow) = Escrows::<T>::get(lease_id) else {
                return Ok(());
            };
            if escrow.state != EscrowState::Funded {
                return Ok(());
            }
            if !T::LeaseInspector::lease(lease_id)
                .is_some_and(|lease| !lease.started && lease.over_since.is_some())
            {
                return Ok(());
            }
            Self::close_by_refund(lease_id, escrow, frame_system::Pallet::<T>::block_number())
        }

        /// Returns the reservation not yet charged to the payer and marks the
        /// escrow refunded.
        fn close_by_refund(
            lease_id: LeaseId,
            mut escrow: EscrowRecord<T>,
            now: BlockNumberFor<T>,
        ) -> DispatchResult {
            // Streaming: only the unstreamed remainder is still genuinely
            // reserved for this escrow -- `cumulative_charged` has already
            // left the reservation via `stream_settle` and cannot be
            // reclaimed by a refund (settles exactly once, no double
            // payment; see the module doc comment). Reduces to the
            // original `max_charge` when nothing has streamed.
            let remaining = escrow.max_charge.saturating_sub(escrow.cumulative_charged);
            if !remaining.is_zero() {
                let unreleased = T::Currency::unreserve(&escrow.payer, remaining);
                ensure!(
                    unreleased.is_zero(),
                    Error::<T>::ReserveAccountingInconsistent
                );
            }

            // Charges already held stay reserved for the provider.
            escrow.state = EscrowState::Refunded;
            escrow.settled_at = Some(now);
            let amount = remaining;
            let payer = escrow.payer.clone();
            if !PayoutHolds::<T>::contains_key(lease_id) {
                Self::decrement_payer_open_count(&escrow.payer);
            }
            Escrows::<T>::insert(lease_id, escrow);

            Self::deposit_event(Event::EscrowRefunded {
                lease_id,
                payer,
                amount,
            });
            Ok(())
        }

        /// The exact byte sequence a [`MeteringSummary`]'s `signature`
        /// field must cover: the canonical off-chain metering signing
        /// layout itself (issue #234, option A) -- NOT a SCALE encoding of
        /// the struct.
        ///
        /// ```text
        /// METERING_SIGNING_DOMAIN
        ///   ++ genesis_hash                        (32 bytes)
        ///   ++ be_u32(len(workload_id)) ++ workload_id
        ///   ++ be_u32(len(lease_id)) ++ lease_id   (canonical decimal ASCII)
        ///   ++ be_u64(sequence)
        ///   ++ be_u64(period_start)                (Unix seconds)
        ///   ++ be_u64(period_end)                  (Unix seconds)
        ///   ++ be_u32(metering_schema_version)
        ///   ++ be_u64(cpu_core_seconds)
        ///   ++ be_u64(ram_mb_seconds)
        ///   ++ be_u64(storage_gb_seconds)
        ///   ++ be_u64(network_egress_mb)
        ///   ++ be_u64(network_ingress_mb)
        ///   ++ be_u64(gpu_seconds)
        ///   ++ u8(final_statement)                 (0 or 1)
        /// ```
        ///
        /// `genesis_hash` is this chain's: a statement holds on one chain
        /// only (ADR-029 Amendment 3).
        ///
        /// Byte-for-byte identical to what the Provider Agent signs
        /// (`provider-agent/crates/agent-api/src/lib.rs`,
        /// `metering_signed_bytes`) and what the Control Plane verifies
        /// (`control-plane/internal/metering/signing.go`) -- those two are
        /// this function's twins, and this is deliberately the third copy
        /// of one contract rather than a shared abstraction: the
        /// off-chain layout is the SHIPPED contract with real consumers
        /// (ADR-029 Sec6's evidence trail), so the chain aligns to it
        /// (#234, option A -- reversible, review-owner checkpoint). The
        /// agent-api and `internal/metering` fixture tests pin the exact
        /// bytes cross-language; `tests.rs` pins this function against
        /// the same fixture hex. Changing this requires changing both
        /// twins in the same PR -- a mismatch here means every metering
        /// signature fails on-chain verification.
        ///
        /// `pub` so tests construct precisely the bytes this pallet will
        /// verify -- one source of truth for the on-chain side, not two
        /// encodings that could silently drift apart.
        pub fn metering_signing_payload(evidence: &MeteringSummary) -> alloc::vec::Vec<u8> {
            let genesis_hash = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero());
            let mut payload = alloc::vec::Vec::with_capacity(
                METERING_SIGNING_DOMAIN.len()
                    + genesis_hash.as_ref().len()
                    + 4
                    + evidence.workload_id.len()
                    + 4
                    + 20 // max decimal digits of a u64 lease_id (+ length prefix accounted below)
                    + 9 * 8 // sequence + two period endpoints + six usage counters
                    + 4
                    + 1,
            );
            payload.extend_from_slice(METERING_SIGNING_DOMAIN);
            payload.extend_from_slice(genesis_hash.as_ref());
            payload.extend_from_slice(&(evidence.workload_id.len() as u32).to_be_bytes());
            payload.extend_from_slice(&evidence.workload_id);
            append_lease_id_decimal(&mut payload, evidence.lease_id);
            payload.extend_from_slice(&evidence.sequence.to_be_bytes());
            payload.extend_from_slice(&evidence.period_start.to_be_bytes());
            payload.extend_from_slice(&evidence.period_end.to_be_bytes());
            // The off-chain layout carries the schema version as be_u32;
            // the on-chain struct carries it as u16 (the width
            // `fund_escrow` commits and the relay range-checks) -- the
            // encoded bytes are identical for every value representable
            // in u16.
            payload.extend_from_slice(&u32::from(evidence.metering_schema_version).to_be_bytes());
            payload.extend_from_slice(&evidence.cpu_core_seconds.to_be_bytes());
            payload.extend_from_slice(&evidence.ram_mb_seconds.to_be_bytes());
            payload.extend_from_slice(&evidence.storage_gb_seconds.to_be_bytes());
            payload.extend_from_slice(&evidence.network_egress_mb.to_be_bytes());
            payload.extend_from_slice(&evidence.network_ingress_mb.to_be_bytes());
            payload.extend_from_slice(&evidence.gpu_seconds.to_be_bytes());
            payload.push(u8::from(evidence.final_statement));
            payload
        }

        /// Shared verification pipeline for `complete_and_payout` and
        /// `stream_settle` (issue #51): schema-version match, on-chain
        /// Ed25519 signature verification against the provider's
        /// registered key, sequence-replay protection, period-bound
        /// checks, and the new period-overlap check (see
        /// [`Error::MeteringPeriodOverlap`]'s doc comment), ending with
        /// [`Self::compute_charge`]. Returns the *period's own* charge,
        /// bounded by the escrow's usage limits (and the billing record to
        /// store if the caller accepts it) but not by `max_charge`: each
        /// caller caps it at what remains (`complete_and_payout` and
        /// `stream_settle` alike; see the module doc comment).
        /// One source of truth for every check both extrinsics must apply
        /// identically, so they cannot silently drift apart.
        fn verify_and_charge(
            lease_id: LeaseId,
            escrow: &EscrowRecord<T>,
            evidence: &MeteringSummary,
            over_since: Option<u64>,
        ) -> Result<(BalanceOf<T>, UsageTotals), DispatchError> {
            ensure!(
                evidence.metering_schema_version == escrow.metering_schema_version,
                Error::<T>::MeteringSchemaVersionMismatch
            );

            let public_key = T::ProviderKeyLookup::public_key(&escrow.provider)
                .ok_or(Error::<T>::ProviderKeyNotFound)?;
            let message = Self::metering_signing_payload(evidence);
            let signature = sp_core::ed25519::Signature::from_raw(evidence.signature);
            let public = sp_core::ed25519::Public::from_raw(public_key);
            ensure!(
                sp_io::crypto::ed25519_verify(&signature, &message, &public),
                Error::<T>::InvalidSignature
            );

            ensure!(
                evidence.sequence > escrow.last_evidence_sequence,
                Error::<T>::EvidenceSequenceReplay
            );
            ensure!(
                evidence.period_end >= evidence.period_start,
                Error::<T>::InvalidMeteringPeriod
            );
            let period_len = evidence.period_end.saturating_sub(evidence.period_start);
            // The period endpoints are signed Unix seconds (#234), and so
            // is the bound: a plain u64 comparison.
            ensure!(
                period_len <= T::MaxMeteringPeriodSeconds::get(),
                Error::<T>::MeteringPeriodTooLong
            );
            ensure!(
                evidence.period_start >= escrow.last_period_end,
                Error::<T>::MeteringPeriodOverlap
            );

            let totals = UsageTotals {
                cpu_core_seconds: evidence.cpu_core_seconds,
                ram_mb_seconds: evidence.ram_mb_seconds,
                storage_gb_seconds: evidence.storage_gb_seconds,
                network_mb: evidence
                    .network_egress_mb
                    .checked_add(evidence.network_ingress_mb)
                    .ok_or(Error::<T>::ArithmeticOverflow)?,
                gpu_seconds: evidence.gpu_seconds,
            };
            let settled = SettledUsage::<T>::get(lease_id);
            ensure!(totals.covers(&settled), Error::<T>::TotalBelowSettled);

            // The limits cover all the time since funding, so a statement
            // that catches up on skipped ones is bounded like them. No usage
            // counts after the lease's end.
            let mut billable = totals;
            if let Some(terms) = EscrowTerms::<T>::get(lease_id) {
                let elapsed = Self::billable_until(over_since).saturating_sub(terms.funded_at_secs);
                billable.bound(&terms.limits, elapsed);
            }
            // The bound only grows with time; `max` keeps the stored totals
            // from going back should the chain clock ever do.
            let billed = billable.max(settled);

            Ok((
                Self::compute_charge(&escrow.price, &billed.since(&settled))?,
                billed,
            ))
        }

        /// Chain seconds up to which usage counts: now, or the end of a term
        /// that is over, dated back from now at one block time a block.
        /// Blocks that were never produced make this later than the true end,
        /// never earlier, so honest usage is not cut.
        fn billable_until(over_since: Option<u64>) -> u64 {
            let now_secs = T::UnixTime::now().as_secs();
            let Some(over) = over_since else {
                return now_secs;
            };
            let now: u64 = frame_system::Pallet::<T>::block_number().saturated_into();
            let since_end = now
                .saturating_sub(over)
                .saturating_mul(T::BlockTimeMillis::get())
                / 1_000;
            now_secs.saturating_sub(since_end)
        }

        /// The block an escrow's deadlines last started again at: the end of
        /// a pause or of a lapsed dispute.
        fn reopened_at(lease_id: LeaseId) -> Option<BlockNumberFor<T>> {
            ResumedAt::<T>::get()
                .max(LapsedDisputes::<T>::get(lease_id).map(|lapsed| lapsed.lapsed_at))
        }

        /// The block the payer's right to contest an escrow settled at
        /// `settled_at` counts from. While the escrows are paused nobody can, so
        /// it has not started.
        pub fn dispute_window_from(
            lease_id: LeaseId,
            settled_at: BlockNumberFor<T>,
        ) -> BlockNumberFor<T> {
            if EscrowPaused::<T>::get() {
                frame_system::Pallet::<T>::block_number()
            } else {
                Self::counted_from(lease_id, settled_at)
            }
        }

        /// Where a deadline counted from `anchor` starts, so that paused and
        /// disputed time counts for none.
        fn counted_from(lease_id: LeaseId, anchor: BlockNumberFor<T>) -> BlockNumberFor<T> {
            Self::reopened_at(lease_id).map_or(anchor, |at| anchor.max(at))
        }

        /// The block an open dispute lapses at without a ruling.
        fn lapses_at(
            dispute: &OpenDispute<T::AccountId, BalanceOf<T>, BlockNumberFor<T>>,
        ) -> BlockNumberFor<T> {
            ResumedAt::<T>::get()
                .map_or(dispute.since, |at| dispute.since.max(at))
                .saturating_add(T::DisputeLapse::get())
        }

        /// Apply the lapse of a dispute nobody ruled on in time. There is no
        /// block hook: the next call that needs the escrow does it, and a
        /// call that then fails leaves it to the one after.
        fn lapse_if_due(lease_id: LeaseId, escrow: &mut EscrowRecord<T>) -> DispatchResult {
            if escrow.state != EscrowState::Disputed {
                return Ok(());
            }
            let Some(dispute) = Disputes::<T>::get(lease_id) else {
                return Ok(());
            };
            let lapsed_at = Self::lapses_at(&dispute);
            if frame_system::Pallet::<T>::block_number() < lapsed_at {
                return Ok(());
            }
            Self::return_deposit(lease_id, &dispute)?;
            Disputes::<T>::remove(lease_id);
            // The second party to see its dispute lapse was the last one.
            escrow.disputed_once = LapsedDisputes::<T>::contains_key(lease_id);
            escrow.state = dispute.from;
            LapsedDisputes::<T>::insert(
                lease_id,
                LapsedDispute {
                    opener: dispute.opener.clone(),
                    lapsed_at,
                },
            );
            Escrows::<T>::insert(lease_id, escrow.clone());
            Self::deposit_event(Event::DisputeLapsed {
                lease_id,
                opened_by: dispute.opener,
            });
            Ok(())
        }

        fn return_deposit(
            lease_id: LeaseId,
            dispute: &OpenDispute<T::AccountId, BalanceOf<T>, BlockNumberFor<T>>,
        ) -> DispatchResult {
            let amount = T::DepositHolds::release(
                &HoldReason::DisputeDeposit.into(),
                &dispute.opener,
                dispute.deposit,
                Precision::BestEffort,
            )?;
            Self::deposit_event(Event::DisputeDepositReturned {
                lease_id,
                who: dispute.opener.clone(),
                amount,
            });
            Ok(())
        }

        fn burn_deposit(
            lease_id: LeaseId,
            dispute: &OpenDispute<T::AccountId, BalanceOf<T>, BlockNumberFor<T>>,
        ) -> DispatchResult {
            let amount = T::DepositHolds::burn_held(
                &HoldReason::DisputeDeposit.into(),
                &dispute.opener,
                dispute.deposit,
                Precision::BestEffort,
                Fortitude::Force,
            )?;
            Self::deposit_event(Event::DisputeDepositBurned {
                lease_id,
                who: dispute.opener.clone(),
                amount,
            });
            Ok(())
        }

        /// Pay what is due, if it can be paid. A payment that fails (an
        /// account that does not exist) is undone and tried again later: it
        /// refuses neither a new statement nor a dispute.
        fn try_release_matured(lease_id: LeaseId, escrow: &EscrowRecord<T>) {
            let _ = frame_support::storage::with_storage_layer(|| {
                Self::release_matured(lease_id, escrow)
            });
        }

        /// The sum of an escrow's held charges.
        fn held_amount(lease_id: LeaseId) -> BalanceOf<T> {
            PayoutHolds::<T>::get(lease_id)
                .map(|hold| {
                    hold.older.amount.saturating_add(
                        hold.newer
                            .map(|tranche| tranche.amount)
                            .unwrap_or_else(Zero::zero),
                    )
                })
                .unwrap_or_else(Zero::zero)
        }

        /// Hold `amount`, already reserved on the payer, until the dispute
        /// window starting now has closed.
        fn hold_charge(lease_id: LeaseId, amount: BalanceOf<T>) {
            if amount.is_zero() {
                return;
            }
            let release_at =
                frame_system::Pallet::<T>::block_number().saturating_add(T::DisputeWindow::get());
            PayoutHolds::<T>::mutate(lease_id, |maybe_hold| match maybe_hold {
                Some(hold) => {
                    let earlier = hold
                        .newer
                        .map(|tranche| tranche.amount)
                        .unwrap_or_else(Zero::zero);
                    hold.newer = Some(Tranche {
                        amount: earlier.saturating_add(amount),
                        release_at,
                    });
                }
                None => {
                    *maybe_hold = Some(PayoutHold {
                        older: Tranche { amount, release_at },
                        newer: None,
                    });
                }
            });
        }

        /// Pay out every held charge past its release date and return their
        /// sum (zero if none is). Frees the payer's slot when this empties
        /// an already-settled escrow.
        fn release_matured(
            lease_id: LeaseId,
            escrow: &EscrowRecord<T>,
        ) -> Result<BalanceOf<T>, DispatchError> {
            let Some(hold) = PayoutHolds::<T>::get(lease_id) else {
                return Ok(Zero::zero());
            };
            let now = frame_system::Pallet::<T>::block_number();
            // A pause or a lapsed dispute gives a full window again.
            let not_before = Self::reopened_at(lease_id)
                .map_or_else(Zero::zero, |at| at.saturating_add(T::DisputeWindow::get()));
            if now <= hold.older.release_at.max(not_before) {
                return Ok(Zero::zero());
            }
            let mut due = hold.older.amount;
            let kept = match hold.newer {
                Some(newer) if now > newer.release_at.max(not_before) => {
                    due = due.saturating_add(newer.amount);
                    None
                }
                newer => newer,
            };

            Self::pay_from_reserve(lease_id, &escrow.payer, &escrow.provider, due)?;
            match kept {
                Some(older) => {
                    PayoutHolds::<T>::insert(lease_id, PayoutHold { older, newer: None })
                }
                None => {
                    PayoutHolds::<T>::remove(lease_id);
                    if escrow.settled_at.is_some() {
                        Self::decrement_payer_open_count(&escrow.payer);
                    }
                }
            }
            Self::deposit_event(Event::PayoutReleased {
                lease_id,
                provider: escrow.provider.clone(),
                amount: due,
            });
            Ok(due)
        }

        /// Move `gross` out of the payer's reserve: the protocol fee to the
        /// treasury, the rest to the provider. Returns the provider's share.
        /// Fails closed if the reserve no longer holds the amount.
        fn pay_from_reserve(
            lease_id: LeaseId,
            payer: &T::AccountId,
            provider: &T::AccountId,
            gross: BalanceOf<T>,
        ) -> Result<BalanceOf<T>, DispatchError> {
            let (provider_amount, fee_amount, treasury_account) = Self::split_fee(gross)?;
            if !provider_amount.is_zero() {
                let shortfall = T::Currency::repatriate_reserved(
                    payer,
                    provider,
                    provider_amount,
                    BalanceStatus::Free,
                )
                .map_err(|_| Error::<T>::ReserveAccountingInconsistent)?;
                ensure!(
                    shortfall.is_zero(),
                    Error::<T>::ReserveAccountingInconsistent
                );
            }
            if !fee_amount.is_zero() {
                // `split_fee` only ever returns a nonzero `fee_amount`
                // alongside `Some(treasury_account)`.
                let treasury = treasury_account.ok_or(Error::<T>::TreasuryAccountNotConfigured)?;
                let shortfall = T::Currency::repatriate_reserved(
                    payer,
                    &treasury,
                    fee_amount,
                    BalanceStatus::Free,
                )
                .map_err(|_| Error::<T>::ReserveAccountingInconsistent)?;
                ensure!(
                    shortfall.is_zero(),
                    Error::<T>::ReserveAccountingInconsistent
                );
                Self::deposit_event(Event::ProtocolFeeCollected {
                    lease_id,
                    fee_amount,
                    treasury_account: treasury,
                });
            }
            Ok(provider_amount)
        }

        fn return_to_payer(payer: &T::AccountId, amount: BalanceOf<T>) -> DispatchResult {
            if !amount.is_zero() {
                let unreleased = T::Currency::unreserve(payer, amount);
                ensure!(
                    unreleased.is_zero(),
                    Error::<T>::ReserveAccountingInconsistent
                );
            }
            Ok(())
        }

        /// `cpu_core_seconds * price.cpu_core_second + ram_mb_seconds *
        /// price.ram_mb_second + storage_gb_seconds *
        /// price.storage_gb_second + (network_egress_mb +
        /// network_ingress_mb) * price.network_mb`, entirely `checked_*`
        /// over `u64` (ADR-029 Sec1/Sec4.2) -- `gpu_seconds` is
        /// deliberately never added: reserved, priced at 0 in v1.
        /// Converted to `BalanceOf<T>` only at the very end, via the
        /// `TryFrom<u64>` every `Currency::Balance` already guarantees
        /// through `AtLeast32BitUnsigned`.
        fn compute_charge(
            price: &PriceSchedule,
            usage: &UsageTotals,
        ) -> Result<BalanceOf<T>, DispatchError> {
            // A sum too large for the type is over every cap, so it stops at
            // the maximum and the escrow's cap then applies to it.
            let total = usage
                .cpu_core_seconds
                .saturating_mul(price.cpu_core_second)
                .saturating_add(usage.ram_mb_seconds.saturating_mul(price.ram_mb_second))
                .saturating_add(
                    usage
                        .storage_gb_seconds
                        .saturating_mul(price.storage_gb_second),
                )
                .saturating_add(usage.network_mb.saturating_mul(price.network_mb));
            BalanceOf::<T>::try_from(total).map_err(|_| Error::<T>::ArithmeticOverflow.into())
        }

        /// Decrement [`PayerOpenEscrowCount`] for `payer` by one,
        /// saturating at zero. Called exactly once per escrow, at the
        /// point its reserved funds are actually released --
        /// `complete_and_payout`, `refund_escrow`, `resolve_dispute`
        /// (guarded there by `funds_still_reserved` so a `Completed`/
        /// `Refunded` escrow re-disputed and resolved again within
        /// `DisputeWindow` is not double-decremented), or (issue #271)
        /// `release_quarantined_escrow`.
        fn decrement_payer_open_count(payer: &T::AccountId) {
            PayerOpenEscrowCount::<T>::mutate(payer, |count| *count = count.saturating_sub(1));
        }

        /// Issue #271 -- internal API for the runtime's
        /// `MigrateEscrowStorageVersion` migration: insert one
        /// legacy-quarantined entry and emit its event. `pub` (not a
        /// `#[pallet::call]`) because the quarantine is filled by the
        /// runtime migration, never by a signed extrinsic; the pallet
        /// macro's `deposit_event` stays `pub(super)`, so the migration
        /// goes through this helper rather than depositing events itself.
        pub fn quarantine_legacy_entry(lease_id: LeaseId, entry: QuarantinedEscrow<T>) {
            let payer = entry.payer.clone();
            let provider = entry.provider.clone();
            LegacyQuarantine::<T>::insert(lease_id, entry);
            Self::deposit_event(Event::EscrowQuarantined {
                lease_id,
                payer,
                provider,
            });
        }

        /// Issue #271 -- end-of-sweep summary event for the runtime's
        /// migration (same `pub`-helper reason as
        /// [`Self::quarantine_legacy_entry`]). `remaining_legacy > 0` means
        /// the run hit the cap and the next runtime upgrade resumes it.
        pub fn note_quarantine_sweep(quarantined: u32, remaining_legacy: u64, cap: u32) {
            Self::deposit_event(Event::LegacyQuarantineSweep {
                quarantined,
                remaining_legacy,
                cap,
            });
        }

        /// Splits a settled amount into `(provider_amount, fee_amount,
        /// treasury_account)` per ADR-030 Sec2/Sec4 -- the one shared
        /// helper both `complete_and_payout` and `resolve_dispute`'s
        /// `PayProvider` outcome call, so they apply identical fee logic
        /// rather than two independent copies that could drift.
        ///
        /// `fee_amount = charged_amount * fee_bps / 10_000`, entirely
        /// `checked_*` over `BalanceOf<T>`; integer division truncates,
        /// so the fee rounds **down** and the provider receives the
        /// remainder -- rounding in the provider's favor, matching this
        /// workspace's only other basis-points-of-a-value precedent
        /// (`pallet-reputation`'s `value * bps / 10_000`, also
        /// truncating).
        ///
        /// When `FeeBasisPoints` is `0`, returns `(charged_amount, 0,
        /// None)` without touching `TreasuryAccount` at all -- a
        /// zero-rate network need not have a treasury configured.
        /// Otherwise, fails closed with `TreasuryAccountNotConfigured`
        /// whenever no treasury account is set, regardless of whether
        /// the computed fee itself would round down to zero for a given
        /// call: a governance-set nonzero rate must always resolve to a
        /// real destination, not depend on a per-call rounding outcome.
        fn split_fee(charged_amount: BalanceOf<T>) -> Result<FeeSplit<T>, DispatchError> {
            let fee_bps = FeeBasisPoints::<T>::get();
            if fee_bps.is_zero() {
                return Ok((charged_amount, Zero::zero(), None));
            }
            let treasury =
                TreasuryAccount::<T>::get().ok_or(Error::<T>::TreasuryAccountNotConfigured)?;
            let fee_amount = charged_amount
                .checked_mul(&BalanceOf::<T>::from(fee_bps))
                .ok_or(Error::<T>::ArithmeticOverflow)?
                .checked_div(&BalanceOf::<T>::from(10_000u32))
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            // `fee_bps <= MaxFeeBasisPoints` is enforced at
            // `set_fee_basis_points` time; as long as that cap is itself
            // configured to <= 10_000 (ADR-030 Sec4's 2,000 default), the
            // division above guarantees `fee_amount <= charged_amount`.
            // `checked_sub` (rather than `saturating_sub`) still fails
            // closed instead of silently clamping if that invariant is
            // ever violated by a misconfigured runtime.
            let provider_amount = charged_amount
                .checked_sub(&fee_amount)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            Ok((provider_amount, fee_amount, Some(treasury)))
        }
    }
}

#[cfg(test)]
mod tests;
