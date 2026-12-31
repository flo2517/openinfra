#![cfg_attr(not(feature = "std"), no_std)]

//! Network Validator identity, stake, lifecycle, and worker scoring
//! (ADR-011).
//!
//! Two responsibilities, deliberately in one pallet because ADR-011 §5
//! places round aggregation here:
//!
//! 1. **Registry**: who is a bonded, active Network Validator
//!    ([`NetworkValidatorInspector`], consumed by `pallet-availability`
//!    and `pallet-reputation` to gate their submission origins).
//! 2. **Scoring**: a deterministic committee is assigned per
//!    (provider, round); its members submit per-dimension integer
//!    evidence; an ended round closes with the median of its committee, a
//!    silent seat counting for the score held (ADR-011 Amendment 3), pushed into `pallet-reputation` through
//!    [`ReputationUpdater`], and submitters that survive trimming accrue
//!    Reward Points through [`ValidatorRewards`]. Closed rounds can be
//!    contested within a bounded window, which rolls the dimension back
//!    pending governance resolution. An upheld dispute (ADR-018) also
//!    slashes the bonded stake of every validator whose submission is far
//!    from the score the ruling names -- see [`Pallet::resolve_dispute`] and
//!    [`RoundScores`].
//!
//! **Rounds belong to the runtime, not to callers** (ADR-047 §1, issue
//! #240): `round = block_number / RoundLength`, with `RoundLength` a
//! runtime constant. [`Pallet::submit_evidence`] only admits evidence
//! for the current round or the immediately preceding one (one round of
//! grace for evidence gathered at a boundary), and
//! [`Pallet::close_round`] only for rounds that have ended and are still
//! inside the bounded closing window ([`ROUND_CLOSE_WINDOW_ROUNDS`]).
//! Before this, `round` was a plain caller-supplied number the runtime
//! never tied to the block, so a cartel could search round numbers
//! offline for one whose committee favoured it and close it with chosen
//! scores.
//!
//! **Committees are unpredictable until their round starts** (ADR-047
//! §2, issue #231): at the first block of each round the pallet's
//! `on_initialize` hook stores [`RoundSeed`] -- that round's committee
//! seed, the block's `parent_hash` -- one bounded write per round,
//! pruned once the closing window has passed, and [`Pallet::committee`]
//! folds the seed into its draw:
//! `blake2_256((provider, round, nth, RoundSeed[round]))`. A round's
//! committee therefore cannot be computed before that round begins.
//! The residual the ADR names honestly: the Aura block author of a
//! round's first block can influence `parent_hash` slightly, which
//! takes Chain-Authority/validator collusion; removing that bias needs
//! a VRF (BABE) or a validator commit-reveal scheme -- named follow-up
//! work (ADR-047 §2), not this mechanism.
//!
//! **A round's committee is fixed at its first block.** The `on_initialize`
//! hook stores the active set ([`RoundValidators`]) next to the seed, and
//! [`Pallet::committee`] draws from that stored set. A validator that
//! registers, exits or is suspended during a round changes nothing about
//! that round's seats; it counts from the next round on.
//!
//! **Disputes carry a bond** (ADR-047 Amendment 3). Opening one reserves
//! [`Config::DisputeBond`] from the disputer; it is burned only if governance
//! rules against the dispute, and returned otherwise. Once governance has not
//! ruled within [`Config::DisputeResolutionPeriod`] it can no longer do so,
//! and [`Pallet::expire_dispute`] rejects the dispute and returns the bond. An
//! account may have one dispute open per (provider, dimension) and at most
//! [`Config::MaxOpenDisputesPerAccount`] in all. While a validator's accepted submission can still
//! be disputed, or is under dispute, its stake cannot be withdrawn
//! ([`ValidatorHolds`]).
//!
//! **A suspension follows the account** (ADR-018 Amendment 1). A suspended
//! validator may leave with its bond; if it registers again it is still
//! suspended, until governance reinstates it ([`CarriedSuspensions`]).
//!
//! **Reputation follows the highest-numbered closed round** of a (provider,
//! dimension), tracked in [`LatestClosedRound`]: closing or settling an
//! older round never overwrites a newer round's score.
//!
//! **Reserve-balance contamination guard.** [`Pallet::register_validator`]
//! refuses to bond stake for an account that currently has funds locked in
//! an open `pallet-escrow` escrow as `payer` ([`EscrowPayerInspector`]),
//! symmetric to `pallet-escrow::fund_escrow`'s own guard against the same
//! account holding both roles. Both pallets reserve against the same
//! untagged, per-account `pallet_balances` reserved balance, and
//! [`Pallet::slash_round_submitters`]'s `slash_reserved` call is scoped
//! only to the account, not to this pallet's own `stake` bookkeeping -- see
//! `pallet-escrow`'s module doc comment for the full mechanism this guards
//! against.
//!
//! Separating the roles is not complete: a provider that disputes holds its
//! dispute bond next to its provider bond, and the guard above is checked at
//! registration only. What protects each amount is that every operation on the
//! reserve is capped to its own recorded figure: a slash, a burn, a return and
//! a withdrawal take at most the recorded stake or bond, and escrow moves only
//! its own amounts.

extern crate alloc;

use frame_support::{
    dispatch::Pays,
    pallet_prelude::*,
    sp_runtime::traits::{Saturating, UniqueSaturatedInto, Zero},
    traits::{Currency, EnsureOrigin, Get, Hooks, ReservableCurrency, StorageVersion},
    weights::Weight,
    Hashable,
};
use frame_system::pallet_prelude::*;
pub use pallet::*;

/// ADR-047 §1 (issue #240): how many rounds past a round's end it may
/// still be closed. `close_round(provider, round, …)` is admitted while
/// `current_round()` lies in `(round, round + ROUND_CLOSE_WINDOW_ROUNDS]`
/// -- i.e. the round has ended (the first condition) and is no more than
/// this many rounds old (the second).
///
/// **Why 3.** Evidence for round `r` is admissible while the chain is in
/// round `r` or `r + 1` (the one-round grace), so a quorum can only be
/// complete as late as the end of round `r + 1` -- block `(r + 2) *
/// RoundLength`. A window of one round past the end (k = 1) would expire
/// exactly when the last grace-period evidence lands, leaving no room to
/// close a round whose slowest committee member submitted at the grace
/// boundary; k = 2 would leave nothing for a daemon that restarted
/// mid-window. Three rounds (~15 minutes at the runtime's 100-block
/// rounds and ~3s block time) covers both with margin, while keeping the
/// stale-close surface small: ADR-047 §2 prunes its per-round seeds
/// after this same window (the `on_initialize` hook removes exactly one
/// seed per round -- the one whose window has just closed), and a longer
/// window would extend both that state's lifetime and how long a round's
/// aggregate can be contested after the fact. It is a plain constant,
/// deliberately not a `Config`
/// item: this is a security bound chosen with the ADR, not a per-chain
/// deployment knob, and a runtime misconfiguring it to 0 would silently
/// disable closing entirely.
pub const ROUND_CLOSE_WINDOW_ROUNDS: u64 = 3;

/// Rounds a [`RoundSeed`] outlives the closing window of its own round. The
/// seed of a storage challenge window's first round decides who is challenged
/// in it, and is read until the window's third round can no longer close
/// (ADR-080 §3).
pub const SEED_EXTRA_ROUNDS: u64 = 2;

/// Longest service address a validator may record, in bytes: a host name and
/// port.
pub const MAX_SERVICE_ADDRESS: u32 = 128;

/// How far from the score an upheld dispute names a submission may be without
/// being slashed (ADR-018 Amendment 2), in basis points.
pub const SLASH_TOLERANCE_BPS: u16 = 500;

/// A component of a provider's reputation vector that validators score
/// independently. Mapped by the runtime onto `pallet-reputation`'s own
/// dimension enum, so neither pallet depends on the other's types.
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

/// Applies an aggregated round result to a provider's reputation.
/// `pallet-reputation` stays the only writer of the reputation vector and
/// keeps enforcing its own bounds (ADR-011 §5).
pub trait ReputationUpdater<AccountId> {
    fn record_dimension_score(
        provider: &AccountId,
        dimension: ScoreDimension,
        score_bps: u16,
    ) -> DispatchResult;

    /// The dimension's current value, in basis points. Captured before a
    /// round is applied so a dispute can restore it (ADR-011 §5).
    fn dimension_score(provider: &AccountId, dimension: ScoreDimension) -> u16;
}

impl<AccountId> ReputationUpdater<AccountId> for () {
    fn record_dimension_score(_: &AccountId, _: ScoreDimension, _: u16) -> DispatchResult {
        Ok(())
    }
    fn dimension_score(_: &AccountId, _: ScoreDimension) -> u16 {
        0
    }
}

/// Credits Reward Points to validators whose submission survived a
/// round's outlier trimming. `pallet-rewards` stays the only writer of
/// reward balances (ADR-011 §5).
pub trait ValidatorRewards<AccountId> {
    fn accrue(validator: &AccountId, points: u64) -> DispatchResult;
}

impl<AccountId> ValidatorRewards<AccountId> for () {
    fn accrue(_: &AccountId, _: u64) -> DispatchResult {
        Ok(())
    }
}

/// What depends on a validator staying: asked before one exits of its own
/// accord, and told when it begins to exit so that anything granted to it as
/// a sitting validator ends there. Suspension never asks.
pub trait ValidatorDeparture<AccountId> {
    /// False if the chain cannot spare `validator`.
    fn may_leave(validator: &AccountId) -> bool;

    fn on_exit(validator: &AccountId);

    /// The cost of the two calls above.
    fn weight() -> Weight;
}

impl<AccountId> ValidatorDeparture<AccountId> for () {
    fn may_leave(_: &AccountId) -> bool {
        true
    }

    fn on_exit(_: &AccountId) {}

    fn weight() -> Weight {
        Weight::zero()
    }
}

/// Told what `Storage` rounds come to, so that a node's challenge rounds can be
/// counted per day (ADR-080 §4). `pallet-storage` decides which rounds those
/// are.
pub trait StorageRounds<AccountId> {
    fn closed(provider: &AccountId, round: u64, score_bps: u16, submissions: u32);

    /// A dispute was opened on a closed round.
    fn disputed(provider: &AccountId, round: u64);

    /// The dispute is over, by a ruling or for lack of one. `overturned`: it
    /// was upheld, with the score the ruling gave the round, if it gave one.
    fn settled(
        provider: &AccountId,
        round: u64,
        overturned: bool,
        corrected_score_bps: Option<u16>,
    );
}

impl<AccountId> StorageRounds<AccountId> for () {
    fn closed(_: &AccountId, _: u64, _: u16, _: u32) {}
    fn disputed(_: &AccountId, _: u64) {}
    fn settled(_: &AccountId, _: u64, _: bool, _: Option<u16>) {}
}

/// Narrow interface for pallets that only need to know whether an account is
/// currently an active, bonded Network Validator (e.g. an origin check on
/// availability/reputation submission calls).
pub trait NetworkValidatorInspector<AccountId> {
    fn is_active(validator: &AccountId) -> bool;
}

impl<AccountId> NetworkValidatorInspector<AccountId> for () {
    fn is_active(_: &AccountId) -> bool {
        false
    }
}

/// Narrow, read-only check for whether an account currently has funds
/// locked in an open `pallet-escrow` escrow as `payer`. Backs
/// [`Pallet::register_validator`]'s reserve-contamination guard: registering
/// bonds `stake` into the same untagged, per-account `pallet_balances`
/// reserved balance an escrow payer's `max_charge` is already sitting in,
/// and `slash_round_submitters`'s `slash_reserved` is scoped only to the
/// account, not to this pallet's own `stake` bookkeeping -- so an account
/// that is both an escrow payer and a Network Validator risks an upheld
/// dispute against the validator role slashing funds an unrelated escrow
/// still depends on. Symmetric to `pallet-escrow`'s own
/// `ValidatorRegistrationInspector` guard on `fund_escrow`.
pub trait EscrowPayerInspector<AccountId> {
    fn has_open_escrow(payer: &AccountId) -> bool;
}

impl<AccountId> EscrowPayerInspector<AccountId> for () {
    fn has_open_escrow(_: &AccountId) -> bool {
        false
    }
}

pub trait WeightInfo {
    fn register_validator() -> Weight;
    fn request_exit() -> Weight;
    fn withdraw_unbonded() -> Weight;
    fn suspend() -> Weight;
    fn reinstate() -> Weight;
    fn submit_evidence() -> Weight;
    fn close_round() -> Weight;
    fn dispute_round() -> Weight;
    fn resolve_dispute() -> Weight;
    fn expire_dispute() -> Weight;
    fn clear_round() -> Weight;
    fn set_service_address() -> Weight;
}

impl WeightInfo for () {
    fn register_validator() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn request_exit() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn withdraw_unbonded() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn suspend() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn reinstate() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn submit_evidence() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn close_round() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn dispute_round() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn resolve_dispute() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn expire_dispute() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn clear_round() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn set_service_address() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

/// Whether an account is a registered provider, the only kind of account a
/// validator may score.
pub trait ProviderInspector<AccountId> {
    fn is_registered(provider: &AccountId) -> bool;
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use pallet_provider_registry::ProviderBondInspector;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// Bonds a validator's stake. Reused from the runtime's existing
        /// `pallet_balances` -- a real reservation, not a self-reported
        /// number, so stake is an actual Sybil deterrent (see ADR-011 §1).
        type Currency: ReservableCurrency<Self::AccountId>;
        /// Governs forced suspend/reinstate (e.g. dispute resolution).
        /// `EnsureRoot` for the MVP; a validator committee/governance origin
        /// is future work (ADR-011 §5).
        type SuspensionOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// Receives closed-round aggregates; the runtime wires this to
        /// `pallet-reputation`.
        type ReputationUpdater: ReputationUpdater<Self::AccountId>;
        /// Credits Reward Points to non-outlier submitters; the runtime
        /// wires this to `pallet-rewards`.
        type ValidatorRewards: ValidatorRewards<Self::AccountId>;
        /// The runtime wires this to `pallet-governance`, which ends the
        /// exiting validator's admission.
        type Departure: ValidatorDeparture<Self::AccountId>;
        /// Backs [`Pallet::register_validator`]'s reserve-contamination
        /// guard; the runtime wires this to
        /// `pallet-escrow::PayerOpenEscrowCount`.
        type EscrowInspector: EscrowPayerInspector<Self::AccountId>;
        /// ADR-036 §5: backs `register_validator`'s reserve-contamination
        /// guard against the third role, a bonded provider -- the runtime
        /// wires this directly to
        /// `pallet-provider-registry::Pallet::has_open_bond`.
        type ProviderBondInspector: pallet_provider_registry::ProviderBondInspector<Self::AccountId>;
        type ProviderInspector: ProviderInspector<Self::AccountId>;
        type StorageRounds: StorageRounds<Self::AccountId>;
        #[pallet::constant]
        type MinStake: Get<BalanceOf<Self>>;
        #[pallet::constant]
        type UnbondingPeriod: Get<BlockNumberFor<Self>>;
        /// Hard bound on stored submissions per (provider, round,
        /// dimension) -- keeps the aggregation loop and storage item
        /// bounded, as consensus state must be.
        #[pallet::constant]
        type MaxSubmissionsPerRound: Get<u32>;
        /// Minimum independent submissions before a round may close. Below
        /// this, the round is explicitly degraded rather than silently
        /// accepted (ADR-011 §5).
        #[pallet::constant]
        type MinQuorum: Get<u32>;
        /// ADR-047 §1 (issue #240): how many blocks make up one round --
        /// `current_round() = block_number / RoundLength`. The runtime
        /// wires this to the same value the Go validator daemon uses to
        /// derive its round (`DefaultRoundLengthBlocks` in
        /// `control-plane/internal/networkvalidator/round.go`, which the
        /// daemon reads back from this constant via runtime metadata), so
        /// daemon and chain can never disagree about which round a block
        /// belongs to. Must be nonzero: a zero value would make every
        /// round undefined, and [`Pallet::current_round`] fails closed
        /// with [`Error::RoundLengthZero`] rather than dividing by zero.
        #[pallet::constant]
        type RoundLength: Get<u64>;
        /// Committee size a fully-attested round is expected to reach.
        /// Doubles as the confidence denominator: a round closed with
        /// fewer submissions than this is visibly under-attested.
        #[pallet::constant]
        type TargetCommitteeSize: Get<u32>;
        /// Hard bound on the enumerable active-validator set. Committee
        /// selection iterates it, so it must stay bounded.
        #[pallet::constant]
        type MaxValidators: Get<u32>;
        /// How long after a round closes it may still be disputed.
        #[pallet::constant]
        type DisputeWindow: Get<BlockNumberFor<Self>>;
        /// Reward Points credited per submission that survived trimming.
        #[pallet::constant]
        type PointsPerAcceptedSubmission: Get<u64>;
        /// ADR-018: bonded stake slashed, per responsible validator, when a
        /// dispute is upheld (`resolve_dispute(uphold: true)`). A bounded
        /// per-incident amount, not the validator's full stake -- a single
        /// governance call should not be able to destroy 100% of a bond on
        /// one adjudicated incident (see ADR-018 §3). Capped at whatever
        /// the validator currently has reserved: `slash_reserved` cannot
        /// slash more than that regardless of this value.
        #[pallet::constant]
        type SlashAmount: Get<BalanceOf<Self>>;
        /// Reserved from whoever opens a dispute: burned if governance rules
        /// against it, returned if it is upheld or expires.
        #[pallet::constant]
        type DisputeBond: Get<BalanceOf<Self>>;
        /// Blocks governance has to rule on a dispute. After that it cannot,
        /// and anyone may call [`Pallet::expire_dispute`]. Must be
        /// longer than a proposal's voting period plus its timelock.
        #[pallet::constant]
        type DisputeResolutionPeriod: Get<BlockNumberFor<Self>>;
        /// How many disputes one account may have open at once.
        #[pallet::constant]
        type MaxOpenDisputesPerAccount: Get<u32>;
        type WeightInfo: WeightInfo;
    }

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Currency<<T as frame_system::Config>::AccountId>>::Balance;

    /// How a dispute ends.
    #[derive(Clone, Copy)]
    enum Ruling {
        Upheld,
        Rejected,
        /// Governance did not rule in time.
        Unruled,
    }

    /// 1: [`RoundValidators`] added, seeded for the rounds in flight by
    /// the runtime's migration.
    pub const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub enum ValidatorStatus<BlockNumber> {
        Active,
        Suspended,
        Exiting { available_at: BlockNumber },
    }

    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct ValidatorRecord<Balance, BlockNumber> {
        pub status: ValidatorStatus<BlockNumber>,
        pub stake: Balance,
        pub registered_at: BlockNumber,
    }

    #[pallet::storage]
    pub type Validators<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        ValidatorRecord<BalanceOf<T>, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// Accounts whose suspension has to outlast their [`Validators`] record
    /// (ADR-018 Amendment 1): each asked to exit while suspended, or was
    /// suspended while exiting. [`Pallet::register_validator`] turns the entry
    /// back into the `Suspended` status, and [`Pallet::reinstate`] ends it.
    #[pallet::storage]
    pub type CarriedSuspensions<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, (), OptionQuery>;

    /// Enumerable set of currently-`Active` validators, kept in step with
    /// [`Validators`] on every status transition. `Validators` is a
    /// StorageMap and cannot be iterated within a bounded weight, so
    /// committee selection reads this instead.
    #[pallet::storage]
    pub type ActiveValidatorSet<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxValidators>, ValueQuery>;

    /// One validator's attributable, signed-by-extrinsic observation.
    /// `payload_hash` addresses the full evidence off-chain; only this
    /// bounded integer summary is ever kept in consensus state.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct Submission<AccountId> {
        pub validator: AccountId,
        /// 0..=10_000, never a float.
        pub score_bps: u16,
        pub sample_count: u32,
        pub payload_hash: [u8; 32],
    }

    /// Lifecycle of a closed round (ADR-011 §5).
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
    pub enum RoundStatus {
        /// Closed and applied to reputation.
        Final,
        /// Contested within the dispute window; the dimension has been
        /// rolled back to `previous_score_bps` pending resolution.
        Disputed,
        /// Governance agreed with the disputer; the rollback stands.
        DisputeUpheld,
        /// Governance rejected the dispute; the aggregate was re-applied.
        DisputeRejected,
    }

    /// The aggregate committed when a round closes.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct RoundResult<BlockNumber> {
        /// Trimmed-mean score in basis points.
        pub score_bps: u16,
        /// The dimension's value immediately before this round applied, so
        /// a dispute can restore it exactly.
        pub previous_score_bps: u16,
        /// How many independent validators contributed.
        pub submissions: u32,
        /// `TargetCommitteeSize` at closing time, so a reader can compute
        /// confidence without assuming today's configuration.
        pub committee_target: u32,
        pub closed_at: BlockNumber,
        pub status: RoundStatus,
    }

    /// Open submissions, keyed by (provider, round, dimension).
    #[pallet::storage]
    pub type Evidence<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, u64>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        BoundedVec<Submission<T::AccountId>, T::MaxSubmissionsPerRound>,
        ValueQuery,
    >;

    /// Closed rounds, keyed identically. A present entry means the round
    /// is final: further submissions are rejected and it cannot re-close.
    #[pallet::storage]
    pub type Rounds<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, u64>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        RoundResult<BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// The validators whose stake a closed round holds while it can be
    /// disputed: every submitter. A round closed before [`RoundScores`]
    /// existed lists only those that survived trimming. A separate storage item
    /// from [`Rounds`], not a field on [`RoundResult`], so `RoundResult`'s
    /// existing fixed-width SCALE layout (already decoded byte-for-byte by
    /// `control-plane/internal/blockchainbridge/roundresult.go`) stays
    /// unchanged; only `resolve_dispute` ever reads this map. Written
    /// alongside `Rounds` at `close_round` time; removed once the round
    /// can no longer be disputed ([`Pallet::clear_round`]).
    #[pallet::storage]
    pub type RoundSubmitters<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, u64>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        BoundedVec<T::AccountId, T::MaxSubmissionsPerRound>,
        ValueQuery,
    >;

    /// What each submitter of a closed round observed, in basis points: what
    /// an upheld dispute is judged against (ADR-018 Amendment 2). Removed
    /// with [`RoundSubmitters`].
    #[pallet::storage]
    pub type RoundScores<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, u64>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        BoundedVec<(T::AccountId, u16), T::MaxSubmissionsPerRound>,
        OptionQuery,
    >;

    /// ADR-047 §2 (issue #231): the per-round committee seed.
    ///
    /// Written by the pallet's `on_initialize` hook at the first block of
    /// each round -- `RoundSeed[round] = parent_hash`, one bounded write
    /// per round -- and read by [`Pallet::committee`], which folds it
    /// into the committee draw so a round's committee is unpredictable
    /// until that round starts. Without the seed the draw would be
    /// `blake2_256((provider, round, nth))`, a pure function of public
    /// inputs that anyone can compute for any round number ahead of time
    /// -- the "committees known in advance" threat ADR-047 §2 closes.
    ///
    /// **Lifetime (the bound).** A seed for round `r` is needed while
    /// round `r` can still take evidence (rounds `r` and `r + 1`, the
    /// one-round grace) or still be closed (rounds `r + 1` through
    /// `r + ROUND_CLOSE_WINDOW_ROUNDS`), and, when `r` is the first of a
    /// storage challenge window, while the window's later rounds can: up to
    /// [`SEED_EXTRA_ROUNDS`] more. The hook prunes it at the first block
    /// after that, so the map holds exactly `ROUND_CLOSE_WINDOW_ROUNDS +
    /// SEED_EXTRA_ROUNDS + 1` entries in steady state: one insert and one
    /// removal per round, no unbounded growth.
    ///
    /// **Absent = the pre-§2 draw.** [`Pallet::committee`] falls back to
    /// the original `blake2_256((provider, round, nth))` selection for a
    /// round with no stored seed. That covers exactly two cases, both
    /// outside the mechanism's reach: round 0 (its first block is
    /// genesis, and genesis storage is built without executing the
    /// block, so no `on_initialize` ever runs for it), and the round in
    /// progress when a runtime upgrade installs this mechanism --
    /// ADR-047 §7 step 2's "committees change only for rounds that start
    /// after the upgrade" is that fallback made literal: an in-flight
    /// round keeps the committee it already had.
    #[pallet::storage]
    pub type RoundSeed<T: Config> =
        StorageMap<_, Twox64Concat, u64, <T as frame_system::Config>::Hash, OptionQuery>;

    /// The active set as it stood at each round's first block: the list
    /// [`Pallet::committee`] draws from. Written together with [`RoundSeed`]
    /// and pruned once the round's closing window has passed, so it holds at
    /// most `ROUND_CLOSE_WINDOW_ROUNDS + 1` entries, each bounded by
    /// `MaxValidators`. A round with no entry
    /// (round 0, whose first block is genesis) draws from the live set.
    #[pallet::storage]
    pub type RoundValidators<T: Config> =
        StorageMap<_, Twox64Concat, u64, BoundedVec<T::AccountId, T::MaxValidators>, OptionQuery>;

    /// The committee of each closed round, kept so that who may dispute it
    /// does not change once the round's seed and set have been pruned.
    /// Removed once the round can no longer be disputed
    /// ([`Pallet::clear_round`]).
    #[pallet::storage]
    pub type RoundCommittee<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, u64>,
            NMapKey<Twox64Concat, ScoreDimension>,
        ),
        BoundedVec<T::AccountId, T::MaxSubmissionsPerRound>,
        OptionQuery,
    >;

    /// The highest round number closed for a (provider, dimension). Only
    /// that round may write the dimension, when it closes or when a dispute
    /// against it opens or settles.
    #[pallet::storage]
    pub type LatestClosedRound<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Twox64Concat,
        ScoreDimension,
        u64,
        OptionQuery,
    >;

    /// The dispute currently open against a (provider, dimension).
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct OpenDispute<AccountId, Balance, BlockNumber> {
        pub disputer: AccountId,
        pub bond: Balance,
        /// First block at which `expire_dispute` is admitted.
        pub expires_at: BlockNumber,
    }

    /// The open dispute on a round, keyed by provider then (round, dimension).
    #[pallet::storage]
    pub type OpenDisputes<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Twox64Concat,
        (u64, ScoreDimension),
        OpenDispute<T::AccountId, BalanceOf<T>, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// The (provider, dimension) pairs each account has a dispute open on: one
    /// per pair and at most [`Config::MaxOpenDisputesPerAccount`].
    #[pallet::storage]
    pub type DisputesOf<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<(T::AccountId, ScoreDimension), T::MaxOpenDisputesPerAccount>,
        ValueQuery,
    >;

    /// What currently keeps a validator's stake from being withdrawn.
    #[derive(
        Clone,
        Encode,
        Decode,
        DecodeWithMemTracking,
        Default,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct ValidatorHold<BlockNumber> {
        /// Disputes open against rounds this validator was counted in.
        pub open_disputes: u32,
        /// Last block of the latest dispute window among the rounds this
        /// validator was counted in.
        pub disputable_until: BlockNumber,
    }

    #[pallet::storage]
    pub type ValidatorHolds<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        ValidatorHold<BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// Where storage nodes reach a validator to be challenged: the host name
    /// and port of a public service, as the validator typed it (ADR-080 §5).
    /// Readers must refuse an address that is not public.
    #[pallet::storage]
    pub type ServiceAddresses<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<u8, ConstU32<MAX_SERVICE_ADDRESS>>,
        OptionQuery,
    >;

    /// ADR-047 §2 (issue #231): the per-round seed writer.
    ///
    /// At the first block of each round (`block_number % RoundLength ==
    /// 0`), store that round's committee seed = the block's
    /// `parent_hash`, and prune the seed whose closing window has just
    /// passed (see [`RoundSeed`]'s doc for the exact lifetime). The
    /// hook is deterministic by construction: no clock, no network, no
    /// external state -- `n` is the block the executive is initializing
    /// (frame_system has already recorded it, and the parent hash,
    /// before any pallet hook runs), and the round derivation is the
    /// same `block_number / RoundLength` [`Pallet::current_round`] uses.
    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_initialize(n: BlockNumberFor<T>) -> Weight {
            // Fail closed on a misconfigured runtime: RoundLength = 0
            // makes rounds undefined, and the modulo below would trap
            // the block. Writing nothing leaves committee() on its
            // pre-seed fallback, exactly as for any unseeded round --
            // an on_initialize hook must never halt the chain.
            let round_length = T::RoundLength::get();
            if round_length == 0 {
                return Weight::zero();
            }
            let block: u64 = n.unique_saturated_into();
            if !block.is_multiple_of(round_length) {
                // Not a round's first block: no write, no prune. The
                // overwhelming majority of blocks take this path.
                return Weight::zero();
            }
            let round = block / round_length;
            RoundSeed::<T>::insert(round, frame_system::Pallet::<T>::parent_hash());
            // Taken before any extrinsic of this block runs: the round's
            // candidates are fixed from here on.
            RoundValidators::<T>::insert(round, ActiveValidatorSet::<T>::get());
            // Prune the set whose closing window has passed: round
            // `round` is starting, so round `round - (k + 1)` can no
            // longer be closed (close_round admits at most k =
            // ROUND_CLOSE_WINDOW_ROUNDS rounds past a round's end) and
            // its set is dead weight. A seed goes SEED_EXTRA_ROUNDS later.
            // checked_sub: the first rounds have nothing to prune yet. One
            // removal per round pairs with each insert above, keeping both
            // maps bounded.
            if let Some(expired) = round.checked_sub(ROUND_CLOSE_WINDOW_ROUNDS + 1) {
                RoundValidators::<T>::remove(expired);
                if let Some(expired) = expired.checked_sub(SEED_EXTRA_ROUNDS) {
                    RoundSeed::<T>::remove(expired);
                }
            }
            // Weight (owner review, 2026-12-10): the boundary work is
            // charged, not free. TWO reads (ParentHash and the active set)
            // and FOUR writes (the two inserts and the two prune removals
            // -- a removal is charged as a write even when the key is
            // already absent). The non-boundary and misconfigured paths
            // above do no storage work at all and stay at Weight::zero().
            T::DbWeight::get().reads_writes(2, 4)
        }
    }

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        ValidatorRegistered {
            validator: T::AccountId,
            stake: BalanceOf<T>,
        },
        ValidatorExitRequested {
            validator: T::AccountId,
            available_at: BlockNumberFor<T>,
        },
        ValidatorExited {
            validator: T::AccountId,
            stake: BalanceOf<T>,
        },
        ValidatorSuspended {
            validator: T::AccountId,
        },
        ValidatorReinstated {
            validator: T::AccountId,
        },
        EvidenceSubmitted {
            provider: T::AccountId,
            validator: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            score_bps: u16,
        },
        RoundClosed {
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            score_bps: u16,
            submissions: u32,
            committee_target: u32,
            /// How many submitters survived trimming and were rewarded.
            rewarded: u32,
        },
        RoundDisputed {
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            disputed_by: T::AccountId,
            /// The dimension's value once the dispute is open: the value
            /// before the round if it was rolled back, unchanged if a
            /// newer round has closed since.
            effective_score_bps: u16,
        },
        DisputeResolved {
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            upheld: bool,
            effective_score_bps: u16,
        },
        /// ADR-018: a validator whose submission was counted into a round
        /// that governance upheld a dispute against. `amount` is what was
        /// actually removed (never more than the validator's reserved
        /// balance, regardless of `SlashAmount`). `force_suspended` is
        /// true when this slash brought the validator's stake to zero.
        ValidatorSlashed {
            validator: T::AccountId,
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            amount: BalanceOf<T>,
            force_suspended: bool,
        },
        /// Governance did not rule in time: the dispute was rejected.
        DisputeExpired {
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
        },
        /// Where storage nodes reach the validator changed, or was removed.
        ServiceAddressSet {
            validator: T::AccountId,
        },
        /// What a round no longer needed was removed from storage.
        RoundCleared {
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        AlreadyRegistered,
        NotRegistered,
        InsufficientStake,
        InsufficientFreeBalance,
        AlreadyExiting,
        NotExiting,
        UnbondingNotComplete,
        UnbondingPeriodOverflow,
        NotActive,
        NotSuspended,
        /// The submitting account is not an active Network Validator.
        NotAnActiveValidator,
        /// A validator may never score itself (ADR-011 §4).
        SelfScoringForbidden,
        /// This validator already submitted for this provider/round/dimension.
        DuplicateSubmission,
        /// Not returned (ADR-011 Amendment 1). Kept so that the errors after it
        /// keep their index.
        CopiedEvidence,
        /// `MaxSubmissionsPerRound` reached for this round.
        TooManySubmissions,
        /// Scores are basis points and must be 0..=10_000.
        ScoreOutOfBounds,
        /// A submission must be backed by at least one sample.
        InvalidSampleCount,
        /// The round is already closed; it can neither accept new evidence
        /// nor be closed twice.
        RoundAlreadyClosed,
        /// ADR-047 §1 (issue #240): the submitted `round` is neither the
        /// round the chain is in nor the one immediately before it.
        /// Rounds are defined by the runtime (`current_round()`), so a
        /// caller-supplied round number cannot be chosen after the fact --
        /// this is what stops a cartel from searching offline for a round
        /// whose committee favours it. The immediately previous round is
        /// admitted as a one-round grace for evidence gathered at a
        /// boundary.
        RoundNotOpen,
        /// ADR-047 §1 (issue #240): `close_round` was called for a round
        /// that has not ended yet (`current_round() <= round`). A round's
        /// scores are only final once the round is over.
        RoundNotEnded,
        /// ADR-047 §1 (issue #240): the round has ended but is older than
        /// [`ROUND_CLOSE_WINDOW_ROUNDS`] rounds -- closing it now would
        /// write reputation from evidence the network can no longer be
        /// expected to have observed in time.
        RoundOutsideClosingWindow,
        /// ADR-047 §1 (issue #240): the runtime wired `RoundLength` to
        /// zero, so rounds are undefined. Every round-bound extrinsic
        /// fails closed with this error rather than dividing by zero; it
        /// signals a misconfigured runtime, not a caller mistake.
        RoundLengthZero,
        /// Fewer than `MinQuorum` independent submissions -- closing would
        /// report a score the network cannot stand behind.
        QuorumNotReached,
        /// This validator is not in the committee selected for this
        /// provider/round -- slots are assigned, not self-selected.
        NotAssignedToRound,
        /// `MaxValidators` reached; the active set cannot grow.
        TooManyValidators,
        /// No closed round exists for this (provider, round, dimension).
        RoundNotFound,
        /// The `DisputeWindow` after closing has elapsed.
        DisputeWindowClosed,
        /// Only the scored provider or a validator that was on the
        /// round's committee may dispute it.
        NotEntitledToDispute,
        /// The round is already under dispute or already resolved.
        AlreadyDisputed,
        /// The round is not under dispute, so there is nothing to resolve.
        NotDisputed,
        /// The caller currently has funds locked in an open `pallet-escrow`
        /// escrow as `payer`. Rejected because registering would reserve
        /// `stake` into the same untagged, per-account reserved balance
        /// that escrow's `max_charge` is already sitting in -- see
        /// [`EscrowPayerInspector`].
        PayerHasOpenEscrow,
        /// ADR-036 §5: the caller currently has an open bond in
        /// `pallet-provider-registry`. Rejected for the same
        /// reserve-contamination reason as [`Error::PayerHasOpenEscrow`] --
        /// a bonded provider and a Network Validator would otherwise share
        /// one untagged reserved balance.
        CallerIsBondedProvider,
        /// The caller already has a dispute open on this (provider,
        /// dimension).
        DisputeAlreadyOpen,
        /// The caller has [`Config::MaxOpenDisputesPerAccount`] disputes open.
        TooManyOpenDisputes,
        /// The resolution period is over: the dispute can only expire.
        DisputeDeadlinePassed,
        /// The dispute's resolution period has not elapsed.
        DisputeNotExpired,
        /// A round this validator was counted in is under dispute.
        StakeHeldByDispute,
        /// A round this validator was counted in can still be disputed.
        StakeHeldByDisputeWindow,
        /// The validator cannot leave: too few would remain for what
        /// depends on the set (governance, ADR-049 Amendment 4).
        ValidatorRequired,
        /// The scored account is not a registered provider.
        ProviderNotRegistered,
        /// The round holds nothing that can be removed now.
        NothingToClear,
        /// The round still accepts evidence and not every seat of its
        /// committee has submitted.
        RoundAwaitingSubmissions,
        /// Upholding this dispute needs the score the round should have had.
        CorrectedScoreRequired,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Register the caller as a Network Validator, reserving `stake`
        /// from its free balance. Fails below `MinStake` or if already
        /// registered -- re-registration after exit requires
        /// `withdraw_unbonded` to have cleared the previous record first. An
        /// account that left while suspended registers as `Suspended`, until
        /// [`Pallet::reinstate`].
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::register_validator())]
        pub fn register_validator(origin: OriginFor<T>, stake: BalanceOf<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                !Validators::<T>::contains_key(&who),
                Error::<T>::AlreadyRegistered
            );
            ensure!(stake >= T::MinStake::get(), Error::<T>::InsufficientStake);
            // Reserve-contamination guard: an account with funds locked in
            // an open escrow as payer may not also bond validator stake,
            // since both reserve against the same untagged per-account
            // balance (see `EscrowPayerInspector`'s doc comment).
            ensure!(
                !T::EscrowInspector::has_open_escrow(&who),
                Error::<T>::PayerHasOpenEscrow
            );
            // ADR-036 §5: third edge of the same guard -- an account with
            // an open provider bond may not also become a Network
            // Validator, since both reserve against the same untagged
            // per-account balance.
            ensure!(
                !T::ProviderBondInspector::has_open_bond(&who),
                Error::<T>::CallerIsBondedProvider
            );
            let suspended = CarriedSuspensions::<T>::take(&who).is_some();
            if !suspended {
                Self::join_active_set(&who)?;
            }
            T::Currency::reserve(&who, stake).map_err(|_| Error::<T>::InsufficientFreeBalance)?;
            let now = frame_system::Pallet::<T>::block_number();
            Validators::<T>::insert(
                &who,
                ValidatorRecord {
                    status: if suspended {
                        ValidatorStatus::Suspended
                    } else {
                        ValidatorStatus::Active
                    },
                    stake,
                    registered_at: now,
                },
            );
            Self::deposit_event(Event::ValidatorRegistered {
                validator: who.clone(),
                stake,
            });
            if suspended {
                Self::deposit_event(Event::ValidatorSuspended { validator: who });
            }
            Ok(())
        }

        /// Begin unbonding. The stake stays reserved (and the validator
        /// stays ineligible for new committee assignments -- enforced by
        /// callers checking `is_active`, which is false while `Exiting`)
        /// until `UnbondingPeriod` has elapsed. A suspended validator may
        /// leave too; its suspension stays with the account.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::request_exit().saturating_add(T::Departure::weight()))]
        pub fn request_exit(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(T::Departure::may_leave(&who), Error::<T>::ValidatorRequired);
            let available_at = Validators::<T>::try_mutate(
                &who,
                |maybe_record| -> Result<BlockNumberFor<T>, DispatchError> {
                    let record = maybe_record.as_mut().ok_or(Error::<T>::NotRegistered)?;
                    ensure!(
                        !matches!(record.status, ValidatorStatus::Exiting { .. }),
                        Error::<T>::AlreadyExiting
                    );
                    if matches!(record.status, ValidatorStatus::Suspended) {
                        CarriedSuspensions::<T>::insert(&who, ());
                    }
                    let now = frame_system::Pallet::<T>::block_number();
                    let available_at = now
                        .checked_add(&T::UnbondingPeriod::get())
                        .ok_or(Error::<T>::UnbondingPeriodOverflow)?;
                    record.status = ValidatorStatus::Exiting { available_at };
                    Ok(available_at)
                },
            )?;
            // An exiting validator takes no new committee assignments.
            Self::leave_active_set(&who);
            ServiceAddresses::<T>::remove(&who);
            T::Departure::on_exit(&who);
            Self::deposit_event(Event::ValidatorExitRequested {
                validator: who,
                available_at,
            });
            Ok(())
        }

        /// Release the reserved stake once unbonding has completed and
        /// remove the validator record.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::withdraw_unbonded())]
        pub fn withdraw_unbonded(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let record = Validators::<T>::get(&who).ok_or(Error::<T>::NotRegistered)?;
            match record.status {
                ValidatorStatus::Exiting { available_at } => {
                    let now = frame_system::Pallet::<T>::block_number();
                    ensure!(now >= available_at, Error::<T>::UnbondingNotComplete);
                }
                _ => return Err(Error::<T>::NotExiting.into()),
            }
            if let Some(hold) = ValidatorHolds::<T>::get(&who) {
                ensure!(hold.open_disputes == 0, Error::<T>::StakeHeldByDispute);
                ensure!(
                    frame_system::Pallet::<T>::block_number() > hold.disputable_until,
                    Error::<T>::StakeHeldByDisputeWindow
                );
            }
            T::Currency::unreserve(&who, record.stake);
            Validators::<T>::remove(&who);
            ValidatorHolds::<T>::remove(&who);
            // Defensive: request_exit already removed it, but keep the two
            // stores consistent even if that ever changes.
            Self::leave_active_set(&who);
            Self::deposit_event(Event::ValidatorExited {
                validator: who,
                stake: record.stake,
            });
            Ok(())
        }

        /// Force-suspend a validator (dispute resolution / detected
        /// misbehavior). `SuspensionOrigin`-gated; not self-service. One that
        /// is already exiting still leaves, and is suspended if it registers
        /// again.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::suspend())]
        pub fn suspend(origin: OriginFor<T>, validator: T::AccountId) -> DispatchResult {
            T::SuspensionOrigin::ensure_origin(origin)?;
            Validators::<T>::try_mutate(&validator, |maybe_record| -> DispatchResult {
                let record = maybe_record.as_mut().ok_or(Error::<T>::NotRegistered)?;
                match record.status {
                    ValidatorStatus::Active => record.status = ValidatorStatus::Suspended,
                    ValidatorStatus::Exiting { .. }
                        if !CarriedSuspensions::<T>::contains_key(&validator) =>
                    {
                        CarriedSuspensions::<T>::insert(&validator, ())
                    }
                    _ => return Err(Error::<T>::NotActive.into()),
                }
                Ok(())
            })?;
            Self::leave_active_set(&validator);
            Self::deposit_event(Event::ValidatorSuspended { validator });
            Ok(())
        }

        /// Reinstate a previously suspended validator, or end the suspension of
        /// one that is exiting or has left. `SuspensionOrigin`-gated.
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::reinstate())]
        pub fn reinstate(origin: OriginFor<T>, validator: T::AccountId) -> DispatchResult {
            T::SuspensionOrigin::ensure_origin(origin)?;
            if CarriedSuspensions::<T>::take(&validator).is_none() {
                Validators::<T>::try_mutate(&validator, |maybe_record| -> DispatchResult {
                    let record = maybe_record.as_mut().ok_or(Error::<T>::NotRegistered)?;
                    ensure!(
                        matches!(record.status, ValidatorStatus::Suspended),
                        Error::<T>::NotSuspended
                    );
                    // A bond that was slashed away vouches for nothing: such a
                    // validator leaves and registers again (ADR-018 Amendment 4).
                    ensure!(!record.stake.is_zero(), Error::<T>::InsufficientStake);
                    record.status = ValidatorStatus::Active;
                    Ok(())
                })?;
                Self::join_active_set(&validator)?;
            }
            Self::deposit_event(Event::ValidatorReinstated { validator });
            Ok(())
        }

        /// Submit one validator's integer observation for a provider in a
        /// round. Attributable (the extrinsic signer is recorded), bounded,
        /// replay-resistant, and never self-scoring. The round itself is
        /// not caller-chosen authority: ADR-047 §1 (issue #240) admits
        /// only the current round or the immediately previous one.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::submit_evidence())]
        pub fn submit_evidence(
            origin: OriginFor<T>,
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            score_bps: u16,
            sample_count: u32,
            payload_hash: [u8; 32],
        ) -> DispatchResultWithPostInfo {
            let validator = ensure_signed(origin)?;
            ensure!(
                Self::is_active(&validator),
                Error::<T>::NotAnActiveValidator
            );
            // A validator scoring its own provider account is the cheapest
            // possible self-dealing; reject it outright. Checked before
            // assignment so the error stays specific (committee selection
            // already excludes the provider, but this keeps the guarantee
            // explicit rather than emergent).
            ensure!(validator != provider, Error::<T>::SelfScoringForbidden);
            ensure!(
                T::ProviderInspector::is_registered(&provider),
                Error::<T>::ProviderNotRegistered
            );
            // ADR-047 §1 (issue #240): the round must be the one the chain
            // is in, or the one immediately before it -- one round of
            // grace for evidence gathered at a boundary. Checked before
            // the (hash-heavy) committee computation so an out-of-window
            // round is rejected cheaply and with a specific error, and so
            // no evidence for any other round number can ever be stored --
            // the round-grinding search this closes operated on exactly
            // that freedom.
            let current = Self::current_round()?;
            ensure!(
                current >= round && current - round <= 1,
                Error::<T>::RoundNotOpen
            );
            // Slots are assigned, not self-selected: a Sybil cluster cannot
            // fill a round by submitting first (ADR-011 §1).
            ensure!(
                Self::is_assigned(&provider, round, &validator),
                Error::<T>::NotAssignedToRound
            );
            ensure!(score_bps <= 10_000, Error::<T>::ScoreOutOfBounds);
            ensure!(sample_count > 0, Error::<T>::InvalidSampleCount);
            ensure!(
                Rounds::<T>::get((&provider, round, dimension)).is_none(),
                Error::<T>::RoundAlreadyClosed
            );

            Evidence::<T>::try_mutate(
                (&provider, round, dimension),
                |submissions| -> DispatchResult {
                    ensure!(
                        !submissions.iter().any(|entry| entry.validator == validator),
                        Error::<T>::DuplicateSubmission
                    );
                    submissions
                        .try_push(Submission {
                            validator: validator.clone(),
                            score_bps,
                            sample_count,
                            payload_hash,
                        })
                        .map_err(|_| Error::<T>::TooManySubmissions)?;
                    Ok(())
                },
            )?;

            let pays_fee = Self::duty_fee(&provider);
            Self::deposit_event(Event::EvidenceSubmitted {
                provider,
                validator,
                round,
                dimension,
                score_bps,
            });
            Ok(pays_fee.into())
        }

        /// Close an ended round with at least `MinQuorum` submissions and
        /// push its score into reputation (ADR-011 Amendment 3). In the round right after
        /// it, every seat of its committee must have submitted (ADR-011
        /// Amendment 2). Callable by any active validator: closing is a
        /// deterministic function of already-committed state, so it needs
        /// no privileged origin -- only a bounded, quorum-gated trigger.
        /// ADR-047 §1 (issue #240) bounds which rounds may be closed:
        /// only rounds that have ended, and no more than
        /// [`ROUND_CLOSE_WINDOW_ROUNDS`] rounds past their end.
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::close_round())]
        pub fn close_round(
            origin: OriginFor<T>,
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
        ) -> DispatchResultWithPostInfo {
            let caller = ensure_signed(origin)?;
            ensure!(Self::is_active(&caller), Error::<T>::NotAnActiveValidator);
            ensure!(
                Rounds::<T>::get((&provider, round, dimension)).is_none(),
                Error::<T>::RoundAlreadyClosed
            );
            // ADR-047 §1 (issue #240): only rounds that have ended, and
            // only inside the bounded closing window. `current > round`
            // is exactly "the round is over"; `current - round <= k`
            // (safe: current > round here, so no underflow) is the window.
            let current = Self::current_round()?;
            ensure!(current > round, Error::<T>::RoundNotEnded);
            ensure!(
                current - round <= ROUND_CLOSE_WINDOW_ROUNDS,
                Error::<T>::RoundOutsideClosingWindow
            );

            let submissions = Evidence::<T>::get((&provider, round, dimension));
            let count = submissions.len() as u32;
            ensure!(count >= T::MinQuorum::get(), Error::<T>::QuorumNotReached);

            // While the round still accepts evidence, it closes only with
            // every seat's submission.
            let committee = Self::committee(&provider, round);
            ensure!(
                current.saturating_sub(round) > 1
                    || committee
                        .iter()
                        .all(|member| submissions.iter().any(|entry| entry.validator == *member)),
                Error::<T>::RoundAwaitingSubmissions
            );

            let accepted = Self::trimmed(&submissions);
            let committee_target = T::TargetCommitteeSize::get();
            let closed_at = frame_system::Pallet::<T>::block_number();
            // Captured before applying, so a dispute restores the
            // exact prior value rather than guessing at it.
            let previous_score_bps = T::ReputationUpdater::dimension_score(&provider, dimension);
            let score_bps = Self::score(&submissions, committee.len(), previous_score_bps);

            Rounds::<T>::insert(
                (&provider, round, dimension),
                RoundResult {
                    score_bps,
                    previous_score_bps,
                    submissions: count,
                    committee_target,
                    closed_at,
                    status: RoundStatus::Final,
                },
            );
            // Fixed here because both the seed and the set are still stored:
            // the closing window is what they are pruned against.
            RoundCommittee::<T>::insert(
                (&provider, round, dimension),
                BoundedVec::truncate_from(committee),
            );
            // The stake of every submitter stays held while the round can be
            // disputed.
            let disputable_until = closed_at.saturating_add(T::DisputeWindow::get());
            for entry in submissions.iter() {
                ValidatorHolds::<T>::mutate(&entry.validator, |hold| {
                    let hold = hold.get_or_insert_with(Default::default);
                    hold.disputable_until = hold.disputable_until.max(disputable_until);
                });
            }
            // ADR-018: record who submitted what, should governance later
            // uphold a dispute. Bounded by Evidence's own bound, so
            // truncate_from never actually truncates.
            RoundScores::<T>::insert(
                (&provider, round, dimension),
                BoundedVec::truncate_from(
                    submissions
                        .iter()
                        .map(|entry| (entry.validator.clone(), entry.score_bps))
                        .collect::<alloc::vec::Vec<_>>(),
                ),
            );
            RoundSubmitters::<T>::insert(
                (&provider, round, dimension),
                BoundedVec::truncate_from(
                    submissions
                        .iter()
                        .map(|entry| entry.validator.clone())
                        .collect::<alloc::vec::Vec<_>>(),
                ),
            );
            if dimension == ScoreDimension::Storage {
                // A challenge is judged on what was observed in it, so a silent
                // seat counts for nothing there (ADR-011 Amendment 3).
                let observed = Self::score(&submissions, submissions.len(), 0);
                T::StorageRounds::closed(&provider, round, observed, count);
            }
            // Raw submissions are no longer needed once the aggregate is
            // committed; the off-chain evidence remains addressable by
            // each submission's payload_hash in the emitted events.
            Evidence::<T>::remove((&provider, round, dimension));

            // One old round is cleared for each round closed, so what is
            // stored per provider and dimension stays bounded.
            if let Some(old) = round.checked_sub(Self::clearing_lag()) {
                Self::do_clear_round(&provider, old, dimension)?;
            }

            // An older round closed after a newer one is recorded and
            // rewarded, but does not overwrite the newer score.
            let newest = LatestClosedRound::<T>::get(&provider, dimension)
                .is_none_or(|latest| round > latest);
            if newest {
                LatestClosedRound::<T>::insert(&provider, dimension, round);
                T::ReputationUpdater::record_dimension_score(&provider, dimension, score_bps)?;
            }

            // Reward only the submissions that survived trimming: an
            // outlier -- whether colluding or merely malfunctioning --
            // earns nothing for that round.
            let points = T::PointsPerAcceptedSubmission::get();
            for entry in &accepted {
                T::ValidatorRewards::accrue(&entry.validator, points)?;
            }

            let pays_fee = Self::duty_fee(&provider);
            Self::deposit_event(Event::RoundClosed {
                provider,
                round,
                dimension,
                score_bps,
                submissions: count,
                committee_target,
                rewarded: accepted.len() as u32,
            });
            Ok(pays_fee.into())
        }

        /// Contest a closed round within `DisputeWindow` blocks. Callable
        /// by the scored provider or by any validator that sat on the
        /// round's committee, against a [`Config::DisputeBond`]. If the
        /// round is the latest closed one for its dimension, the dimension
        /// is rolled back to the value it held before the round applied --
        /// a contested score must not keep influencing scheduling while it
        /// is unresolved -- pending `resolve_dispute`.
        #[pallet::call_index(7)]
        #[pallet::weight(T::WeightInfo::dispute_round())]
        pub fn dispute_round(
            origin: OriginFor<T>,
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let mut result =
                Rounds::<T>::get((&provider, round, dimension)).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                matches!(result.status, RoundStatus::Final),
                Error::<T>::AlreadyDisputed
            );
            let now = frame_system::Pallet::<T>::block_number();
            let deadline = result.closed_at.saturating_add(T::DisputeWindow::get());
            ensure!(now <= deadline, Error::<T>::DisputeWindowClosed);
            // Rounds closed before committees were stored are recomputed. A
            // suspended validator is stopped: its old seat gives it nothing.
            let suspended = Validators::<T>::get(&who).is_some_and(|record| match record.status {
                ValidatorStatus::Active => false,
                ValidatorStatus::Suspended => true,
                ValidatorStatus::Exiting { .. } => CarriedSuspensions::<T>::contains_key(&who),
            });
            ensure!(!suspended, Error::<T>::NotEntitledToDispute);
            let entitled = who == provider
                || match RoundCommittee::<T>::get((&provider, round, dimension)) {
                    Some(committee) => committee.contains(&who),
                    None => Self::is_assigned(&provider, round, &who),
                };
            ensure!(entitled, Error::<T>::NotEntitledToDispute);
            let mut open = DisputesOf::<T>::get(&who);
            ensure!(
                !open
                    .iter()
                    .any(|(other, on)| *other == provider && *on == dimension),
                Error::<T>::DisputeAlreadyOpen
            );
            open.try_push((provider.clone(), dimension))
                .map_err(|_| Error::<T>::TooManyOpenDisputes)?;

            let bond = T::DisputeBond::get();
            T::Currency::reserve(&who, bond).map_err(|_| Error::<T>::InsufficientFreeBalance)?;
            DisputesOf::<T>::insert(&who, open);
            OpenDisputes::<T>::insert(
                &provider,
                (round, dimension),
                OpenDispute {
                    disputer: who.clone(),
                    bond,
                    expires_at: now.saturating_add(T::DisputeResolutionPeriod::get()),
                },
            );
            for validator in RoundSubmitters::<T>::get((&provider, round, dimension)).iter() {
                ValidatorHolds::<T>::mutate(validator, |hold| {
                    let hold = hold.get_or_insert_with(Default::default);
                    hold.open_disputes = hold.open_disputes.saturating_add(1);
                });
            }

            if LatestClosedRound::<T>::get(&provider, dimension) == Some(round) {
                Self::replace_score(
                    &provider,
                    dimension,
                    result.score_bps,
                    result.previous_score_bps,
                )?;
            }
            if dimension == ScoreDimension::Storage {
                T::StorageRounds::disputed(&provider, round);
            }
            result.status = RoundStatus::Disputed;
            Rounds::<T>::insert((&provider, round, dimension), result);

            let effective_score_bps = T::ReputationUpdater::dimension_score(&provider, dimension);
            Self::deposit_event(Event::RoundDisputed {
                provider,
                round,
                dimension,
                disputed_by: who,
                effective_score_bps,
            });
            Ok(())
        }

        /// Settle a dispute. `SuspensionOrigin`-gated: full on-chain
        /// adjudication is deferred (ADR-011 §5), so a governance origin
        /// decides. Upholding returns the bond, gives the provider the
        /// corrected score if no newer round has closed, and
        /// slashes (ADR-018 Amendment 2) every submitter further than
        /// [`SLASH_TOLERANCE_BPS`] from `corrected_score_bps`, the score the
        /// round should have had; rejecting ignores it, burns the
        /// bond, re-applies the aggregate if no newer round has closed, and
        /// slashes no one. Refused once the resolution period is over.
        #[pallet::call_index(8)]
        #[pallet::weight(T::WeightInfo::resolve_dispute())]
        pub fn resolve_dispute(
            origin: OriginFor<T>,
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            uphold: bool,
            corrected_score_bps: Option<u16>,
        ) -> DispatchResult {
            T::SuspensionOrigin::ensure_origin(origin)?;
            // A round closed before scores were kept is slashed by the list
            // of those it counted, and needs no corrected score.
            if uphold {
                match corrected_score_bps {
                    Some(corrected) => {
                        ensure!(corrected <= 10_000, Error::<T>::ScoreOutOfBounds);
                    }
                    None => ensure!(
                        !RoundScores::<T>::contains_key((&provider, round, dimension)),
                        Error::<T>::CorrectedScoreRequired
                    ),
                }
            }
            if let Some(dispute) = OpenDisputes::<T>::get(&provider, (round, dimension)) {
                ensure!(
                    frame_system::Pallet::<T>::block_number() < dispute.expires_at,
                    Error::<T>::DisputeDeadlinePassed
                );
            }
            let ruling = if uphold {
                Ruling::Upheld
            } else {
                Ruling::Rejected
            };
            Self::settle_dispute(provider, round, dimension, ruling, corrected_score_bps)
        }

        /// Reject a dispute that governance has not ruled on within
        /// [`Config::DisputeResolutionPeriod`] and return its bond.
        /// Permissionless.
        #[pallet::call_index(9)]
        #[pallet::weight(T::WeightInfo::expire_dispute())]
        pub fn expire_dispute(
            origin: OriginFor<T>,
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
        ) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            let dispute = OpenDisputes::<T>::get(&provider, (round, dimension))
                .ok_or(Error::<T>::NotDisputed)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= dispute.expires_at,
                Error::<T>::DisputeNotExpired
            );
            Self::deposit_event(Event::DisputeExpired {
                provider: provider.clone(),
                round,
                dimension,
            });
            Self::settle_dispute(provider, round, dimension, Ruling::Unruled, None)
        }

        /// Remove what a round no longer needs: its submissions once it can
        /// no longer close, its committee and submitters once it can no
        /// longer be disputed and no dispute on it is open. The result in
        /// [`Rounds`] stays. Permissionless; the caller pays the fee.
        #[pallet::call_index(10)]
        #[pallet::weight(T::WeightInfo::clear_round())]
        pub fn clear_round(
            origin: OriginFor<T>,
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
        ) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            ensure!(
                Self::do_clear_round(&provider, round, dimension)?,
                Error::<T>::NothingToClear
            );
            Self::deposit_event(Event::RoundCleared {
                provider,
                round,
                dimension,
            });
            Ok(())
        }

        /// Records where storage nodes reach the calling validator, replacing
        /// what was there. An empty address removes it, and so does
        /// [`Pallet::request_exit`]. It must be a public service, never a
        /// person's or a home address: what is written here stays readable.
        #[pallet::call_index(11)]
        #[pallet::weight(T::WeightInfo::set_service_address())]
        pub fn set_service_address(
            origin: OriginFor<T>,
            address: BoundedVec<u8, ConstU32<MAX_SERVICE_ADDRESS>>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let record = Validators::<T>::get(&who).ok_or(Error::<T>::NotRegistered)?;
            ensure!(
                !matches!(record.status, ValidatorStatus::Exiting { .. }),
                Error::<T>::AlreadyExiting
            );
            if address.is_empty() {
                ServiceAddresses::<T>::remove(&who);
            } else {
                ServiceAddresses::<T>::insert(&who, address);
            }
            Self::deposit_event(Event::ServiceAddressSet { validator: who });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// ADR-047 §1 (issue #240): the round the chain is currently in --
        /// `current_round() = block_number / RoundLength`, the exact
        /// derivation the Go validator daemon applies off-chain (it reads
        /// `RoundLength` back from this runtime's metadata, so the two can
        /// never disagree about which round a block belongs to). Round 0
        /// covers blocks `[0, RoundLength)`, round 1 covers
        /// `[RoundLength, 2 * RoundLength)`, and so on.
        ///
        /// The block number is widened through
        /// `UniqueSaturatedInto<u64>`: every block number type this
        /// runtime's `frame_system::Config` admits fits u64 exactly, and
        /// saturation only matters for hypothetical wider types, where a
        /// block height beyond u64 is not a state anyone can reach.
        ///
        /// Fails closed with [`Error::RoundLengthZero`] if the runtime
        /// wired `RoundLength` to zero -- rounds would be undefined, and
        /// dividing by zero here would trap the block instead of
        /// rejecting an extrinsic.
        pub fn current_round() -> Result<u64, Error<T>> {
            let round_length = T::RoundLength::get();
            ensure!(round_length > 0, Error::<T>::RoundLengthZero);
            let block_number: u64 =
                frame_system::Pallet::<T>::block_number().unique_saturated_into();
            Ok(block_number / round_length)
        }

        /// Whether anything was removed.
        fn do_clear_round(
            provider: &T::AccountId,
            round: u64,
            dimension: ScoreDimension,
        ) -> Result<bool, DispatchError> {
            let key = (provider, round, dimension);
            if let Some(result) = Rounds::<T>::get(key) {
                let deadline = result.closed_at.saturating_add(T::DisputeWindow::get());
                let disputable = frame_system::Pallet::<T>::block_number() <= deadline;
                if disputable
                    || result.status == RoundStatus::Disputed
                    || !RoundSubmitters::<T>::contains_key(key)
                {
                    return Ok(false);
                }
                RoundCommittee::<T>::remove(key);
                RoundSubmitters::<T>::remove(key);
                RoundScores::<T>::remove(key);
                return Ok(true);
            }
            let closable =
                Self::current_round()?.saturating_sub(round) <= ROUND_CLOSE_WINDOW_ROUNDS;
            if closable || !Evidence::<T>::contains_key(key) {
                return Ok(false);
            }
            Evidence::<T>::remove(key);
            Ok(true)
        }

        /// How many rounds before the one being closed a round is certain to
        /// be past its closing and dispute windows.
        pub fn clearing_lag() -> u64 {
            let window: u64 = T::DisputeWindow::get().unique_saturated_into();
            window
                .div_ceil(T::RoundLength::get().max(1))
                .saturating_add(ROUND_CLOSE_WINDOW_ROUNDS)
        }

        fn join_active_set(who: &T::AccountId) -> DispatchResult {
            ActiveValidatorSet::<T>::try_mutate(|set| -> DispatchResult {
                if !set.contains(who) {
                    set.try_push(who.clone())
                        .map_err(|_| Error::<T>::TooManyValidators)?;
                }
                Ok(())
            })
        }

        fn leave_active_set(who: &T::AccountId) {
            ActiveValidatorSet::<T>::mutate(|set| {
                if let Some(index) = set.iter().position(|entry| entry == who) {
                    // Order-preserving: committee selection indexes into
                    // this set, so a swap_remove would silently reshuffle
                    // assignments for unrelated providers.
                    set.remove(index);
                }
            });
        }

        /// The committee expected to score `provider` in `round`:
        /// `TargetCommitteeSize` distinct validators, drawn
        /// deterministically from [`RoundValidators`] (the active set at
        /// the round's first block, or the live set for a round without
        /// one) and never including the provider itself. A seat whose
        /// holder has since stopped being active stays theirs and empty:
        /// `submit_evidence` still requires an active validator.
        ///
        /// Selection is `blake2_256((provider, round, nth,
        /// RoundSeed[round]))` reduced modulo the remaining candidates,
        /// drawing without replacement. It is a pure function of
        /// committed state (the round's set and seed), so
        /// every node derives the same committee without extra
        /// coordination.
        ///
        /// **Unpredictable until the round starts (ADR-047 §2, issue
        /// #231).** The fourth tuple element -- [`RoundSeed`] -- is
        /// written by the `on_initialize` hook at the round's first
        /// block, so the committee for round `r` cannot be computed
        /// before round `r` begins: an attacker who knows the provider,
        /// the round number, and the active set still does not know the
        /// seed until the block whose parent hash it is. The residual
        /// the ADR names honestly: the Aura block author of that first
        /// block can influence `parent_hash` slightly, which takes
        /// Chain-Authority/validator collusion; removing that bias needs
        /// a VRF (BABE) or a validator commit-reveal scheme -- named
        /// follow-up, not this mechanism.
        ///
        /// **No seed = the pre-§2 draw.** Rounds with no stored seed
        /// (round 0, and the round in progress when the mechanism's
        /// runtime upgrade lands) keep the original
        /// `blake2_256((provider, round, nth))` selection -- see
        /// [`RoundSeed`]'s doc for why that is exactly ADR-047 §7 step
        /// 2's "committees change only for rounds that start after the
        /// upgrade".
        pub fn committee(provider: &T::AccountId, round: u64) -> alloc::vec::Vec<T::AccountId> {
            let mut candidates: alloc::vec::Vec<T::AccountId> = RoundValidators::<T>::get(round)
                .unwrap_or_else(ActiveValidatorSet::<T>::get)
                .into_iter()
                .filter(|candidate| candidate != provider)
                .collect();
            let wanted = (T::TargetCommitteeSize::get() as usize).min(candidates.len());
            // Read once per call, not per draw: the seed is fixed for
            // the round. None (unseeded rounds) keeps the original draw.
            let round_seed = RoundSeed::<T>::get(round);
            let mut committee = alloc::vec::Vec::with_capacity(wanted);
            for nth in 0..wanted {
                let seed = match round_seed {
                    Some(seed) => (provider.clone(), round, nth as u32, seed).blake2_256(),
                    None => (provider.clone(), round, nth as u32).blake2_256(),
                };
                // Fold the first 8 bytes into an index over what's left;
                // drawing without replacement keeps members distinct.
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&seed[..8]);
                let index = (u64::from_le_bytes(raw) % candidates.len() as u64) as usize;
                committee.push(candidates.remove(index));
            }
            committee
        }

        /// Whether `validator` holds a slot for `provider` in `round`.
        pub fn is_assigned(provider: &T::AccountId, round: u64, validator: &T::AccountId) -> bool {
            Self::committee(provider, round)
                .iter()
                .any(|member| member == validator)
        }

        /// A round's score (ADR-011 Amendment 3): the median of the committee,
        /// where a seat that did not submit counts for `held`, the score the
        /// provider has. With an even number of seats, the mean of the two
        /// middle ones, rounded down.
        fn score(submissions: &[Submission<T::AccountId>], seats: usize, held: u16) -> u16 {
            let mut scores: alloc::vec::Vec<u16> =
                submissions.iter().map(|entry| entry.score_bps).collect();
            scores.resize(seats.max(scores.len()).max(1), held);
            scores.sort_unstable();
            let middle = scores.len() / 2;
            let upper = u32::from(scores[middle]);
            let lower = if scores.len().is_multiple_of(2) {
                u32::from(scores[middle.saturating_sub(1)])
            } else {
                upper
            };
            (lower.saturating_add(upper) / 2).min(10_000) as u16
        }

        /// The submissions that are rewarded and answer for the round: with
        /// three or more, all but one lowest and one highest.
        ///
        /// Sorting is by `(score_bps, validator)` rather than score alone:
        /// with tied scores that makes the choice of which entry gets
        /// trimmed total-ordered and therefore identical on every node.
        fn trimmed(
            submissions: &[Submission<T::AccountId>],
        ) -> alloc::vec::Vec<Submission<T::AccountId>> {
            let mut sorted = submissions.to_vec();
            sorted.sort_by(|left, right| {
                left.score_bps
                    .cmp(&right.score_bps)
                    .then_with(|| left.validator.cmp(&right.validator))
            });
            if sorted.len() >= 3 {
                sorted[1..sorted.len() - 1].to_vec()
            } else {
                sorted
            }
        }

        /// Who pays for a validator duty that succeeded (ADR-046 §2):
        /// refunded when the scored account holds a provider bond. The
        /// calls accept any account as `provider`, so without that
        /// condition a validator could write evidence about invented
        /// accounts at no cost. A refused or repeated call returns an
        /// error and keeps its fee.
        fn duty_fee(provider: &T::AccountId) -> Pays {
            if T::ProviderBondInspector::has_open_bond(provider) {
                Pays::No
            } else {
                Pays::Yes
            }
        }

        /// True only for a registered validator whose status is `Active`
        /// (not `Suspended`, not `Exiting`).
        pub fn is_active(validator: &T::AccountId) -> bool {
            matches!(
                Validators::<T>::get(validator),
                Some(ValidatorRecord {
                    status: ValidatorStatus::Active,
                    ..
                })
            )
        }

        /// Records `new_bps` in place of `old_bps`. What the provider has lost
        /// since `old_bps` was recorded is taken off: a penalty outside the
        /// rounds, such as a lost escrow dispute, stays.
        fn replace_score(
            provider: &T::AccountId,
            dimension: ScoreDimension,
            old_bps: u16,
            new_bps: u16,
        ) -> DispatchResult {
            let lost_since =
                old_bps.saturating_sub(T::ReputationUpdater::dimension_score(provider, dimension));
            T::ReputationUpdater::record_dimension_score(
                provider,
                dimension,
                new_bps.saturating_sub(lost_since),
            )
        }

        /// The common end of `resolve_dispute` and `expire_dispute`. A
        /// round disputed before disputes carried a bond has no
        /// [`OpenDisputes`] entry: it settles with no bond and no hold.
        fn settle_dispute(
            provider: T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            ruling: Ruling,
            corrected_score_bps: Option<u16>,
        ) -> DispatchResult {
            let uphold = matches!(ruling, Ruling::Upheld);
            let mut result =
                Rounds::<T>::get((&provider, round, dimension)).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                matches!(result.status, RoundStatus::Disputed),
                Error::<T>::NotDisputed
            );
            let dispute = OpenDisputes::<T>::get(&provider, (round, dimension));
            let latest = LatestClosedRound::<T>::get(&provider, dimension);

            let settled_score_bps = if uphold {
                result.status = RoundStatus::DisputeUpheld;
                Self::slash_round_submitters(&provider, round, dimension, corrected_score_bps);
                corrected_score_bps
            } else {
                result.status = RoundStatus::DisputeRejected;
                Some(result.score_bps)
            };
            // Without an open-dispute entry, no recorded latest round means
            // nothing has closed since the upgrade.
            let newest = latest == Some(round) || (dispute.is_none() && latest.is_none());
            if let (true, Some(score_bps)) = (newest, settled_score_bps) {
                Self::replace_score(&provider, dimension, result.previous_score_bps, score_bps)?;
            }

            if dimension == ScoreDimension::Storage {
                T::StorageRounds::settled(&provider, round, uphold, corrected_score_bps);
            }

            if let Some(dispute) = dispute {
                if matches!(ruling, Ruling::Rejected) {
                    let (burned, _) = T::Currency::slash_reserved(&dispute.disputer, dispute.bond);
                    drop(burned);
                } else {
                    T::Currency::unreserve(&dispute.disputer, dispute.bond);
                }
                DisputesOf::<T>::mutate_exists(&dispute.disputer, |open| {
                    if let Some(entries) = open {
                        entries.retain(|(other, on)| *other != provider || *on != dimension);
                        if entries.is_empty() {
                            *open = None;
                        }
                    }
                });
                for validator in RoundSubmitters::<T>::get((&provider, round, dimension)).iter() {
                    ValidatorHolds::<T>::mutate(validator, |hold| {
                        if let Some(hold) = hold {
                            hold.open_disputes = hold.open_disputes.saturating_sub(1);
                        }
                    });
                }
                OpenDisputes::<T>::remove(&provider, (round, dimension));
            }
            Rounds::<T>::insert((&provider, round, dimension), result);

            let effective_score_bps = T::ReputationUpdater::dimension_score(&provider, dimension);
            Self::deposit_event(Event::DisputeResolved {
                provider,
                round,
                dimension,
                upheld: uphold,
                effective_score_bps,
            });
            Ok(())
        }

        /// ADR-018 Amendment 2: slash every submitter of (provider, round,
        /// dimension) further than [`SLASH_TOLERANCE_BPS`] from the corrected
        /// score -- or, for a round with no [`RoundScores`], everyone in
        /// [`RoundSubmitters`]. Called only from `resolve_dispute(uphold:
        /// true)`. Best-effort per validator: a missing `Validators`
        /// record (should not happen -- only ever populated with
        /// then-registered validators -- but this must not panic on a
        /// stale/corrupt entry) is silently skipped rather than failing
        /// the whole dispatch, since `resolve_dispute` must not be
        /// blockable by one bad entry among potentially several.
        fn slash_round_submitters(
            provider: &T::AccountId,
            round: u64,
            dimension: ScoreDimension,
            corrected_score_bps: Option<u16>,
        ) {
            let key = (provider, round, dimension);
            let submitters: alloc::vec::Vec<T::AccountId> =
                match (RoundScores::<T>::get(key), corrected_score_bps) {
                    (Some(scores), Some(corrected)) => scores
                        .into_iter()
                        .filter(|(_, score)| score.abs_diff(corrected) > SLASH_TOLERANCE_BPS)
                        .map(|(validator, _)| validator)
                        .collect(),
                    _ => RoundSubmitters::<T>::get(key).into_inner(),
                };
            let requested = T::SlashAmount::get();
            for validator in submitters.iter() {
                let Some(mut record) = Validators::<T>::get(validator) else {
                    continue;
                };
                // slash_reserved cannot remove more than is actually
                // reserved regardless of `requested`; `shortfall` is what
                // it could *not* slash, so `requested - shortfall` is the
                // real amount removed.
                // Capped to the bond: the account's reserved balance also
                // holds unrelated deposits, which a slash must not reach.
                let requested = requested.min(record.stake);
                let (imbalance, shortfall) = T::Currency::slash_reserved(validator, requested);
                drop(imbalance); // burned: no `resolves` call, matching ADR-018 §3
                let slashed = requested.saturating_sub(shortfall);
                if slashed.is_zero() {
                    continue;
                }
                record.stake = record.stake.saturating_sub(slashed);
                let force_suspended =
                    record.stake.is_zero() && matches!(record.status, ValidatorStatus::Active);
                if force_suspended {
                    record.status = ValidatorStatus::Suspended;
                } else if record.stake.is_zero()
                    && matches!(record.status, ValidatorStatus::Exiting { .. })
                {
                    CarriedSuspensions::<T>::insert(validator, ());
                }
                Validators::<T>::insert(validator, record);
                if force_suspended {
                    Self::leave_active_set(validator);
                }
                Self::deposit_event(Event::ValidatorSlashed {
                    validator: validator.clone(),
                    provider: provider.clone(),
                    round,
                    dimension,
                    amount: slashed,
                    force_suspended,
                });
            }
        }
    }

    impl<T: Config> super::NetworkValidatorInspector<T::AccountId> for Pallet<T> {
        fn is_active(validator: &T::AccountId) -> bool {
            Pallet::<T>::is_active(validator)
        }
    }
}

#[cfg(test)]
mod tests;
