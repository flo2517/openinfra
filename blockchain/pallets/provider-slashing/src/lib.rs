#![cfg_attr(not(feature = "std"), no_std)]

//! Provider stake slashing for missed availability commitments (ADR-036).
//!
//! Reads the existing, quorum-gated, disputable `RoundResult` aggregate
//! already committed by `pallet-network-validator::close_round` -- no new
//! evidence type, no new signature scheme, the same accepted source of
//! truth for "a provider's score for round R, attributable to a quorum of
//! independent validators" that ADR-018 already reused for validator-side
//! slashing. A **breach round** is a closed, undisputed (or dispute-
//! rejected) round whose dispute window has already elapsed, scored below
//! [`Config::AvailabilityBreachThresholdBps`], with a materially higher
//! confidence bar than the bare quorum needed merely to close a round
//! ([`Config::SlashConfidenceThresholdBps`]) -- so a round that closes on
//! the bare minimum quorum, fully valid for reputation purposes, never by
//! itself becomes slash-eligible (ADR-036 §2: "degraded quorum reduces
//! confidence rather than producing a slash").
//!
//! [`Pallet::record_breach`] requires [`Config::BreachRounds`] strictly
//! consecutive round numbers, each independently satisfying every
//! condition above, before it will open a [`PendingSlash`]. Two backstops
//! sit between a recorded breach and any fund actually moving:
//! [`Pallet::appeal_slash`] (the provider's own, ADR-036 §6) and the
//! round-level `dispute_round`/`resolve_dispute` this pallet reuses
//! unchanged (ADR-036 §4) -- a round that is `Disputed` or later
//! `DisputeUpheld` can never satisfy a breach round's own conditions, so
//! there is no path from an open or successful round-level dispute into a
//! completed slash, never a race against one.
//!
//! [`Pallet::execute_slash`] mutates `pallet-provider-registry`'s bond
//! through its internal, non-extrinsic `slash_bond` entry point (mirrors
//! `pallet-reputation::set_dimension_score`'s "internal-only" pattern), so
//! that pallet stays the only writer of `ProviderBonds` regardless of
//! which pallet triggers a change. Slashed funds are burned, never
//! redistributed, for the same reasoning ADR-018 §4 already gives for
//! validator slashing.

pub use pallet::*;

use frame_support::{
    pallet_prelude::*,
    sp_runtime::traits::{AtLeast32BitUnsigned, Saturating},
    traits::{
        fungible::MutateHold,
        tokens::{Fortitude, Precision},
        EnsureOrigin, Get,
    },
    weights::Weight,
};
use frame_system::pallet_prelude::*;

/// A component of a provider's reputation vector that validators score
/// independently. Redeclared here rather than depending on
/// `pallet-network-validator` directly (no crate dependency between the
/// two -- the runtime bridges [`AvailabilityRoundOracle`] onto its real
/// `Rounds` storage), mirroring `pallet-reputation::VectorDimension`'s own
/// "redeclared per pallet, mapped by the runtime" pattern.
#[derive(
    Clone,
    Copy,
    Encode,
    Decode,
    DecodeWithMemTracking,
    Eq,
    MaxEncodedLen,
    PartialEq,
    Debug,
    TypeInfo,
)]
pub enum ScoreDimension {
    Compute,
    Storage,
    Network,
    Availability,
    Reliability,
}

/// A closed round's lifecycle, mirroring
/// `pallet-network-validator::RoundStatus` exactly -- redeclared for the
/// same no-hard-dependency reason as [`ScoreDimension`].
#[derive(
    Clone,
    Copy,
    Encode,
    Decode,
    DecodeWithMemTracking,
    Eq,
    MaxEncodedLen,
    PartialEq,
    Debug,
    TypeInfo,
)]
pub enum RoundViewStatus {
    Final,
    Disputed,
    DisputeUpheld,
    DisputeRejected,
}

/// The narrow slice of `pallet-network-validator::RoundResult` a breach
/// eligibility check needs (ADR-036 §2's four conditions), read through
/// [`AvailabilityRoundOracle`] rather than the full struct.
#[derive(Clone, Encode, Decode, DecodeWithMemTracking, Eq, PartialEq, Debug, TypeInfo)]
pub struct RoundView<BlockNumber> {
    pub status: RoundViewStatus,
    pub score_bps: u16,
    pub submissions: u32,
    pub committee_target: u32,
    pub closed_at: BlockNumber,
    /// Whether the round may be part of a breach at all. A round that
    /// challenged the provider on stored data costs the day's pay and no part
    /// of the bond, and so does one too old to tell (ADR-080 §6).
    pub counts_toward_breach: bool,
}

/// Narrow, read-only interface into `pallet-network-validator`'s closed
/// rounds -- the oracle can only ever return an already-committed
/// `RoundResult`, never a raw, unaggregated submission (ADR-036 §2:
/// "slashing triggers only on evidence that is attributable,
/// non-repudiable, and already on-chain"). `dispute_window` mirrors
/// `pallet-network-validator::Config::DisputeWindow` so a breach round's
/// own dispute window can be checked without this pallet depending on that
/// pallet's crate.
pub trait AvailabilityRoundOracle<AccountId, BlockNumber> {
    fn round(
        provider: &AccountId,
        round: u64,
        dimension: ScoreDimension,
    ) -> Option<RoundView<BlockNumber>>;
    fn dispute_window() -> BlockNumber;
}

impl<AccountId, BlockNumber: Default> AvailabilityRoundOracle<AccountId, BlockNumber> for () {
    fn round(_: &AccountId, _: u64, _: ScoreDimension) -> Option<RoundView<BlockNumber>> {
        None
    }

    fn dispute_window() -> BlockNumber {
        BlockNumber::default()
    }
}

/// Removes bonded stake from a provider's `pallet-provider-registry` bond.
/// The runtime wires this to that pallet's internal, non-extrinsic
/// `slash_bond` entry point, so `pallet-provider-registry` stays the only
/// writer of `ProviderBonds` regardless of which pallet triggers a change
/// (mirrors `pallet-network-validator`'s `ReputationUpdater`/
/// `ValidatorRewards` pattern). Returns
/// `(amount_actually_slashed, force_suspended)`.
pub trait ProviderStakeSlasher<AccountId, Balance> {
    fn slash(provider: &AccountId, amount: Balance) -> (Balance, bool);
    /// Whether [`Self::slash`] would find anything to take.
    fn has_bond(provider: &AccountId) -> bool;
}

impl<AccountId, Balance: Default> ProviderStakeSlasher<AccountId, Balance> for () {
    fn slash(_: &AccountId, _: Balance) -> (Balance, bool) {
        (Balance::default(), false)
    }
    fn has_bond(_: &AccountId) -> bool {
        false
    }
}

pub trait WeightInfo {
    fn record_breach() -> Weight;
    fn appeal_slash() -> Weight;
    fn resolve_slash_appeal() -> Weight;
    fn execute_slash() -> Weight;
}

impl WeightInfo for () {
    fn record_breach() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn appeal_slash() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn resolve_slash_appeal() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn execute_slash() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;

    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The deposit of an open slash appeal (ADR-036 Amendment 2).
        AppealDeposit,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// The unit of [`Config::ProviderSlashAmount`] and
        /// [`Config::AppealDeposit`]. The bond itself is moved only by
        /// `pallet-provider-registry`, through [`Config::ProviderStakeSlasher`].
        type Balance: Parameter + Member + AtLeast32BitUnsigned + Default + Copy + MaxEncodedLen;
        /// Backs every breach-eligibility read (ADR-036 §2); the runtime
        /// wires this to `pallet-network-validator::Rounds`.
        type AvailabilityRoundOracle: AvailabilityRoundOracle<Self::AccountId, BlockNumberFor<Self>>;
        /// Backs [`Pallet::execute_slash`]/[`Pallet::resolve_slash_appeal`];
        /// the runtime wires this to
        /// `pallet-provider-registry::Pallet::slash_bond`.
        type ProviderStakeSlasher: ProviderStakeSlasher<Self::AccountId, Self::Balance>;
        /// Governs [`Pallet::resolve_slash_appeal`]. `EnsureRoot` for the
        /// MVP, the same reused-origin choice every dispute/suspension path
        /// in this codebase already makes (ADR-036 §6).
        type SlashAppealOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// A closed round scoring below this basis-points threshold is a
        /// candidate breach round (ADR-036 §3: `AvailabilityBreachThresholdBps`).
        #[pallet::constant]
        type AvailabilityBreachThresholdBps: Get<u16>;
        /// Minimum confidence -- `submissions * 10_000 / committee_target`
        /// -- a closed round must clear to be slash-eligible, strictly
        /// higher than the bare quorum needed merely to close a round
        /// (ADR-036 §3: `SlashConfidenceThresholdBps`).
        #[pallet::constant]
        type SlashConfidenceThresholdBps: Get<u16>;
        /// Strictly consecutive breach rounds required before
        /// [`Pallet::record_breach`] will open a [`PendingSlash`]
        /// (ADR-036 §3: `BreachRounds`).
        #[pallet::constant]
        type BreachRounds: Get<u32>;
        /// Flat amount slashed per executed breach streak (ADR-036 §3:
        /// `ProviderSlashAmount`), not a percentage of current stake --
        /// capped at whatever is actually reserved regardless of this
        /// value (see [`ProviderStakeSlasher`]).
        #[pallet::constant]
        type ProviderSlashAmount: Get<Self::Balance>;
        /// Blocks a provider has to call [`Pallet::appeal_slash`] after
        /// [`Pallet::record_breach`] before [`Pallet::execute_slash`] may
        /// proceed unopposed (ADR-036 §3: `SlashAppealWindow`).
        #[pallet::constant]
        type SlashAppealWindow: Get<BlockNumberFor<Self>>;
        /// Blocks governance has, after `SlashAppealWindow`, to answer an
        /// appeal. An unanswered one is then rejected by
        /// [`Pallet::execute_slash`] (ADR-036 Amendment 2).
        #[pallet::constant]
        type AppealResolutionPeriod: Get<BlockNumberFor<Self>>;
        /// Held from the provider's free balance while its appeal is open.
        /// Burned if governance rejects the appeal, returned otherwise.
        #[pallet::constant]
        type AppealDeposit: Get<Self::Balance>;
        /// Holds that deposit under its own reason (ADR-046 §3).
        type Currency: MutateHold<
            Self::AccountId,
            Reason = Self::RuntimeHoldReason,
            Balance = Self::Balance,
        >;
        type RuntimeHoldReason: From<HoldReason>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[derive(
        Clone,
        Copy,
        Encode,
        Decode,
        DecodeWithMemTracking,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub enum SlashState {
        Proposed,
        Appealed,
    }

    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct PendingSlash<BlockNumber> {
        pub first_round: u64,
        pub created_at: BlockNumber,
        pub state: SlashState,
    }

    /// A live, not-yet-executed slash proposal for (provider, dimension).
    /// At most one at a time per (provider, dimension) -- `record_breach`
    /// refuses to open a second while one is already pending.
    #[pallet::storage]
    #[pallet::getter(fn pending_slash)]
    pub type PendingSlashes<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        PendingSlash<BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// High-water mark: the highest round number already consumed by an
    /// *executed or appeal-resolved* breach streak for (provider,
    /// dimension), never decreased. `None` means no streak has ever
    /// completed. Every round in a candidate streak must exceed this,
    /// unconditionally -- the direct mechanism behind ADR-036's
    /// "double-slash for the same round" requirement.
    #[pallet::storage]
    #[pallet::getter(fn last_slashed_round)]
    pub type LastSlashedRound<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        u64,
        OptionQuery,
    >;

    /// What is held for an open appeal.
    #[pallet::storage]
    pub type AppealDeposits<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        T::Balance,
        OptionQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        BreachRecorded {
            provider: T::AccountId,
            dimension: ScoreDimension,
            first_round: u64,
        },
        SlashAppealed {
            provider: T::AccountId,
            dimension: ScoreDimension,
        },
        SlashAppealResolved {
            provider: T::AccountId,
            dimension: ScoreDimension,
            upheld: bool,
        },
        /// `amount` is what was actually removed (never more than the
        /// provider's reserved bond, regardless of `ProviderSlashAmount`).
        /// `force_suspended` is true when this slash brought the
        /// provider's bond below `MinStake`.
        ProviderSlashed {
            provider: T::AccountId,
            dimension: ScoreDimension,
            first_round: u64,
            amount: T::Balance,
            force_suspended: bool,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// One of the `BreachRounds` consecutive rounds does not satisfy
        /// ADR-036 §2's eligibility conditions (not closed, still within
        /// its own dispute window, disputed/upheld, above the breach
        /// score threshold, or below the confidence threshold), or does not
        /// count toward a breach (ADR-080 §6).
        RoundNotEligible,
        /// A candidate round has already been consumed by a previously
        /// executed or resolved breach streak.
        RoundAlreadySlashed,
        /// `record_breach` called while a pending slash already exists for
        /// this (provider, dimension).
        SlashAlreadyPending,
        /// No pending slash exists for this (provider, dimension).
        NoPendingSlash,
        /// Only the scored provider itself may appeal a slash against it.
        NotSlashSubject,
        /// The pending slash is not in the state this call requires
        /// (`appeal_slash`/`execute_slash` need `Proposed`;
        /// `resolve_slash_appeal` needs `Appealed`).
        UnexpectedSlashState,
        /// `SlashAppealWindow` after `record_breach` has already elapsed.
        AppealWindowClosed,
        /// `SlashAppealWindow` has not yet elapsed.
        AppealWindowNotElapsed,
        /// The provider cannot pay [`Config::AppealDeposit`].
        InsufficientFreeBalance,
        /// The provider has no bond, so no penalty can be opened against it.
        NoBond,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Open a slash proposal for `BreachRounds` strictly consecutive
        /// rounds starting at `first_round`, if and only if every one
        /// independently satisfies ADR-036 §2. Permissionless
        /// (`ensure_signed`, any caller): a deterministic function of
        /// already-committed state, mirroring `close_round`'s own
        /// "needs no privileged origin" reasoning.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::record_breach())]
        pub fn record_breach(
            origin: OriginFor<T>,
            provider: T::AccountId,
            dimension: ScoreDimension,
            first_round: u64,
        ) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            ensure!(
                !PendingSlashes::<T>::contains_key((&provider, dimension)),
                Error::<T>::SlashAlreadyPending
            );
            ensure!(
                T::ProviderStakeSlasher::has_bond(&provider),
                Error::<T>::NoBond
            );

            let last_slashed = LastSlashedRound::<T>::get((&provider, dimension));
            let now = frame_system::Pallet::<T>::block_number();
            let dispute_window = T::AvailabilityRoundOracle::dispute_window();
            let breach_rounds = T::BreachRounds::get();
            ensure!(breach_rounds > 0, Error::<T>::RoundNotEligible);

            for offset in 0..breach_rounds {
                let round = first_round
                    .checked_add(u64::from(offset))
                    .ok_or(Error::<T>::RoundNotEligible)?;
                ensure!(
                    last_slashed.is_none_or(|last| round > last),
                    Error::<T>::RoundAlreadySlashed
                );
                let view = T::AvailabilityRoundOracle::round(&provider, round, dimension)
                    .ok_or(Error::<T>::RoundNotEligible)?;
                ensure!(
                    matches!(
                        view.status,
                        RoundViewStatus::Final | RoundViewStatus::DisputeRejected
                    ),
                    Error::<T>::RoundNotEligible
                );
                // Strictly after: a dispute is still accepted at the last block
                // of the window (ADR-036 Amendment 2).
                ensure!(
                    now > view.closed_at.saturating_add(dispute_window),
                    Error::<T>::RoundNotEligible
                );
                ensure!(view.counts_toward_breach, Error::<T>::RoundNotEligible);
                ensure!(
                    view.score_bps < T::AvailabilityBreachThresholdBps::get(),
                    Error::<T>::RoundNotEligible
                );
                let confidence_bps = u64::from(view.submissions)
                    .saturating_mul(10_000)
                    .checked_div(u64::from(view.committee_target))
                    .unwrap_or(0);
                ensure!(
                    confidence_bps >= u64::from(T::SlashConfidenceThresholdBps::get()),
                    Error::<T>::RoundNotEligible
                );
            }

            PendingSlashes::<T>::insert(
                (&provider, dimension),
                PendingSlash {
                    first_round,
                    created_at: now,
                    state: SlashState::Proposed,
                },
            );
            Self::deposit_event(Event::BreachRecorded {
                provider,
                dimension,
                first_round,
            });
            Ok(())
        }

        /// Only the scored provider itself may appeal, only while the
        /// pending slash is still `Proposed`, only strictly before
        /// `SlashAppealWindow` of `record_breach` elapses (ADR-036 §6).
        ///
        /// Strictly `now < deadline`, not `now <= deadline`: `execute_slash`
        /// below permits execution from `now >= deadline` onward, so the two
        /// checks must be complementary rather than both true at the single
        /// `now == deadline` block. Before this fix they overlapped there,
        /// letting a permissionless `execute_slash` race a same-block appeal
        /// and silently foreclose it -- exactly the race an internal
        /// security review reproduced against this pallet before merge.
        ///
        /// Holds `AppealDeposit` from the provider (ADR-036 Amendment 2).
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::appeal_slash())]
        pub fn appeal_slash(
            origin: OriginFor<T>,
            provider: T::AccountId,
            dimension: ScoreDimension,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(who == provider, Error::<T>::NotSlashSubject);
            PendingSlashes::<T>::try_mutate((&provider, dimension), |maybe| -> DispatchResult {
                let pending = maybe.as_mut().ok_or(Error::<T>::NoPendingSlash)?;
                ensure!(
                    matches!(pending.state, SlashState::Proposed),
                    Error::<T>::UnexpectedSlashState
                );
                let now = frame_system::Pallet::<T>::block_number();
                let deadline = pending
                    .created_at
                    .saturating_add(T::SlashAppealWindow::get());
                ensure!(now < deadline, Error::<T>::AppealWindowClosed);
                pending.state = SlashState::Appealed;
                Ok(())
            })?;
            let deposit = T::AppealDeposit::get();
            T::Currency::hold(&HoldReason::AppealDeposit.into(), &provider, deposit)
                .map_err(|_| Error::<T>::InsufficientFreeBalance)?;
            AppealDeposits::<T>::insert((&provider, dimension), deposit);
            Self::deposit_event(Event::SlashAppealed {
                provider,
                dimension,
            });
            Ok(())
        }

        /// `SlashAppealOrigin`-gated (`EnsureRoot` for the MVP).
        /// `uphold = true` removes the pending slash with no funds ever
        /// moved -- nothing to reverse, because none were ever taken -- and
        /// returns the deposit. `uphold = false` proceeds straight to
        /// execution and burns it. Either way,
        /// `LastSlashedRound` advances past the streak so it cannot be
        /// re-litigated by a fresh `record_breach`.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::resolve_slash_appeal())]
        pub fn resolve_slash_appeal(
            origin: OriginFor<T>,
            provider: T::AccountId,
            dimension: ScoreDimension,
            uphold: bool,
        ) -> DispatchResult {
            T::SlashAppealOrigin::ensure_origin(origin)?;
            let pending = PendingSlashes::<T>::get((&provider, dimension))
                .ok_or(Error::<T>::NoPendingSlash)?;
            ensure!(
                matches!(pending.state, SlashState::Appealed),
                Error::<T>::UnexpectedSlashState
            );

            Self::advance_watermark(&provider, dimension, pending.first_round);
            Self::settle_deposit(&provider, dimension, uphold);
            if !uphold {
                Self::do_execute_slash(&provider, dimension, pending.first_round);
            }
            PendingSlashes::<T>::remove((&provider, dimension));
            Self::deposit_event(Event::SlashAppealResolved {
                provider,
                dimension,
                upheld: uphold,
            });
            Ok(())
        }

        /// Permissionless, same reasoning as `record_breach`. A `Proposed`
        /// slash runs once `SlashAppealWindow` has elapsed unopposed. An
        /// `Appealed` one waits for governance until `AppealResolutionPeriod`
        /// after that; an appeal nobody answered by then lapses: the slash runs
        /// and the deposit goes back.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::execute_slash())]
        pub fn execute_slash(
            origin: OriginFor<T>,
            provider: T::AccountId,
            dimension: ScoreDimension,
        ) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            let pending = PendingSlashes::<T>::get((&provider, dimension))
                .ok_or(Error::<T>::NoPendingSlash)?;
            let now = frame_system::Pallet::<T>::block_number();
            let appeals_end = pending
                .created_at
                .saturating_add(T::SlashAppealWindow::get());
            let appealed = matches!(pending.state, SlashState::Appealed);
            if appealed {
                ensure!(
                    now >= appeals_end.saturating_add(T::AppealResolutionPeriod::get()),
                    Error::<T>::UnexpectedSlashState
                );
            } else {
                ensure!(now >= appeals_end, Error::<T>::AppealWindowNotElapsed);
            }

            Self::advance_watermark(&provider, dimension, pending.first_round);
            Self::do_execute_slash(&provider, dimension, pending.first_round);
            PendingSlashes::<T>::remove((&provider, dimension));
            if appealed {
                // Nobody ruled against the provider: its deposit goes back.
                Self::settle_deposit(&provider, dimension, true);
                Self::deposit_event(Event::SlashAppealResolved {
                    provider,
                    dimension,
                    upheld: false,
                });
            }
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// No round up to `round` counts for a breach of `provider` any more.
        pub fn count_rounds_after(provider: &T::AccountId, dimension: ScoreDimension, round: u64) {
            LastSlashedRound::<T>::mutate((provider, dimension), |last| {
                *last = Some(last.map_or(round, |last| last.max(round)));
            });
        }

        /// Returns or burns what is held for this appeal. Best effort: the bond
        /// decision never waits for the deposit. An appeal opened before there
        /// were deposits has none.
        fn settle_deposit(provider: &T::AccountId, dimension: ScoreDimension, returned: bool) {
            let Some(deposit) = AppealDeposits::<T>::take((provider, dimension)) else {
                return;
            };
            let reason = HoldReason::AppealDeposit.into();
            let _ = if returned {
                T::Currency::release(&reason, provider, deposit, Precision::BestEffort)
            } else {
                T::Currency::burn_held(
                    &reason,
                    provider,
                    deposit,
                    Precision::BestEffort,
                    Fortitude::Force,
                )
            };
        }

        fn advance_watermark(provider: &T::AccountId, dimension: ScoreDimension, first_round: u64) {
            let breach_rounds = T::BreachRounds::get();
            let last_round = first_round.saturating_add(u64::from(breach_rounds.saturating_sub(1)));
            Self::count_rounds_after(provider, dimension, last_round);
        }

        fn do_execute_slash(provider: &T::AccountId, dimension: ScoreDimension, first_round: u64) {
            let (amount, force_suspended) =
                T::ProviderStakeSlasher::slash(provider, T::ProviderSlashAmount::get());
            Self::deposit_event(Event::ProviderSlashed {
                provider: provider.clone(),
                dimension,
                first_round,
                amount,
                force_suspended,
            });
        }
    }
}

#[cfg(test)]
mod tests;
