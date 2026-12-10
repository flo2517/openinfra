#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

use frame_support::weights::Weight;

pub trait WeightInfo {
    fn calculate_reward() -> Weight;
    fn claim_reward() -> Weight;
    /// ADR-047 §4 (issue #231 slice 3): the permissionless
    /// `settle_provider_reward` call. The `()` impl below carries a
    /// HAND-WRITTEN upper bound (owner fix 2026-12-10, PR #323 review):
    /// the call is open to everyone and reads ~ten storage entries before
    /// it can fail, so a zero weight would let invalid, nearly-free calls
    /// fill blocks. A measured weight (the pallet has no benchmark suite
    /// yet) stays the named follow-up; the bound below is the honest
    /// interim, derived key-by-key from the success path.
    fn settle_provider_reward() -> Weight;
}

/// Owner fix 2026-12-10 (PR #323 review): the audited storage counts of
/// `settle_provider_reward`'s SUCCESS path -- the most expensive path a
/// permissionless call can walk (every eligibility check passes), so the
/// bound prices the worst case, not the cheapest refusal.
///
/// READS (10), in execution order:
/// 1.  `ProcessedLeases::contains_key` -- the once-per-lease guard;
/// 2.  `pallet-lease::Leases` -- via `LeaseInspector` (§4's provider +
///     consumer + terminal facts);
/// 3.  `pallet-scheduling::DeployConfirmations` -- via
///     `SchedulingInspector` (§4's duration start);
/// 4.  `pallet-scheduling::TerminalLeaseBlocks` -- via
///     `SchedulingInspector` (§4's duration end);
/// 5.  `pallet-scheduling::ScheduledLeases` -- via
///     `SchedulingInspector` (§4's resource units);
/// 6.  `pallet-escrow::Escrows` -- via `EscrowInspector` (Amendment 1's
///     payment conditions);
/// 7.  `frame_system` block number -- the dispute-window check;
/// 8.  `pallet-reputation::ReputationScores` -- via
///     `ReputationInspector` (§4's reputation input);
/// 9.  `pallet-reputation::ReputationVectors` -- via
///     `ReputationInspector` (the availability dimension, bps);
/// 10. `RewardBalances::get` -- the credit's starting balance.
///
/// WRITES (3):
/// 1.  `RewardBalances::insert` -- the provider's new balance;
/// 2.  `ProcessedLeases::insert` -- the once-per-lease mark;
/// 3.  the `RewardSettled` event deposit -- counted as ONE write, this
///     repo's established hand-count convention for event appends (#271's
///     sweep: "per-entry event append"); the `deposit_event_indexed`
///     bookkeeping inside frame_system (its own block-number read,
///     ExecutionPhase, EventCount) is not counted item-by-item, matching
///     every other hand-counted weight here.
///
/// The tests pin these constants AND count the seam reads (2-6, 8, 9)
/// live on a fully successful settle, so a read added without a bump
/// fails the suite.
pub const SETTLE_PROVIDER_REWARD_SUCCESS_READS: u64 = 10;
pub const SETTLE_PROVIDER_REWARD_SUCCESS_WRITES: u64 = 3;

/// Owner fix 2026-12-10 (PR #323 review), same treatment for
/// `claim_reward` -- it IS `ensure_signed` (permissionless): reads 1
/// (`RewardBalances::get`), writes 2 (`RewardBalances::remove` + the
/// `RewardClaimed` event deposit, one-write convention above). An empty
/// claim refuses after the single read (`InsufficientPoints`), so the
/// bound covers the success path like settle's does.
pub const CLAIM_REWARD_SUCCESS_READS: u64 = 1;
pub const CLAIM_REWARD_SUCCESS_WRITES: u64 = 2;

/// The repo's hand-written base ref_time convention: 10 µs, the same base
/// pallet-escrow's and pallet-provider-registry's `()` weight impls use --
/// it pays for the call's own bytes (the SCALE-decoded argument and the
/// dispatch frame), on top of the DB-term bound.
pub const BASE_REF_TIME: u64 = 10_000;

impl WeightInfo for () {
    /// Root-gated (`RewardOrigin`), so not a spam surface -- and §7 step 4
    /// removes it one release after this slice lands. Left at the pre-
    /// existing zero stub on purpose: deriving a bound for a call that is
    /// scheduled for removal is churn (named in the PR body).
    fn calculate_reward() -> Weight {
        Weight::zero()
    }
    fn claim_reward() -> Weight {
        frame_support::weights::constants::RocksDbWeight::get()
            .reads_writes(CLAIM_REWARD_SUCCESS_READS, CLAIM_REWARD_SUCCESS_WRITES)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }
    fn settle_provider_reward() -> Weight {
        // The `()` impl has no `T` in scope, so it prices the DB term with
        // the SDK's RocksDbWeight constants -- the exact values the runtime
        // wires as frame_system's `DbWeight` (issue #217:
        // `type DbWeight = frame_support::weights::constants::RocksDbWeight`,
        // read 25 µs / write 100 µs of reference time), i.e. the same
        // numbers `T::DbWeight::get()` resolves to for this runtime. If that
        // wiring ever changes, this bound's DB term must be re-derived (the
        // test pins the arithmetic, so the drift is a loud test failure, not
        // a silent fee change). The R/W enumeration is on the constants
        // above; the base term is the repo's 10 µs hand-written convention.
        frame_support::weights::constants::RocksDbWeight::get()
            .reads_writes(
                SETTLE_PROVIDER_REWARD_SUCCESS_READS,
                SETTLE_PROVIDER_REWARD_SUCCESS_WRITES,
            )
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }
}

// ---------------------------------------------------------------------------
// ADR-047 §4's read-only cross-pallet seams (issue #231 slice 3)
// ---------------------------------------------------------------------------
//
// `settle_provider_reward` reads every reward input from finalized state
// instead of taking it from the caller (§4's input table). The four facts
// live in four other pallets, so -- the same narrow-trait-per-concern
// discipline every other cross-pallet seam in this codebase uses
// (pallet-escrow's `ProviderKeyLookup`/`LeaseExists`, pallet-lease's
// `OnLeaseTerminal`) -- each is declared here as a read-only trait and
// bridged by the runtime to the pallet that owns it. pallet-rewards keeps
// NO compile dependency on pallet-lease, pallet-scheduling, pallet-escrow,
// or pallet-reputation; the dependency graph stays acyclic.
//
// The view types carry DERIVED facts where the settlement logic only
// needs the derived fact (`streamed`, `charged_nonzero`): the bridges
// compute them from the named source fields, and the pallet stays free of
// the balance type it would otherwise need a `Zero` bound for.

/// ADR-047 §4's lease facts: the provider the reward goes to, the
/// consumer whose escrow payment qualifies it, and whether the lease is
/// in a terminal state (the runtime bridge maps pallet-lease's
/// `LeaseState` onto the bool -- Completed/Expired are the terminal arms
/// of its transition table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseView<AccountId> {
    pub provider: AccountId,
    pub consumer: AccountId,
    pub terminal: bool,
}

/// Read-only seam onto pallet-lease's `Leases`.
pub trait LeaseInspector<AccountId> {
    fn lease(lease_id: u64) -> Option<LeaseView<AccountId>>;
}

/// Read-only seam onto pallet-scheduling: §4's resource-units input (the
/// committed `cpu` millicores / `ram` MB / `storage` GB of the on-chain
/// scheduling record -- absent for a custodial-path lease, which is §4's
/// scope rule) and the two duration endpoints (the deploy-confirmation
/// block and the terminal block, both recorded per lease).
pub trait SchedulingInspector<BlockNumber> {
    /// The scheduled record's committed amounts, `None` when the lease
    /// was never scheduled on-chain (the custodial bridge path carries
    /// no on-chain resource record -- §4's scope).
    fn scheduled_resources(lease_id: u64) -> Option<(u32, u64, u64)>;
    /// The deploy-confirmation block (`DeployConfirmations`, ADR-044);
    /// `None` when the lease was never confirmed (the map's 0 default is
    /// the unconfirmed signal the bridge turns into `None`).
    fn deploy_confirmation(lease_id: u64) -> Option<BlockNumber>;
    /// The block the lease became terminal (`TerminalLeaseBlocks`,
    /// recorded by issue #252's hook on every terminal transition);
    /// `None` when no terminal block was ever recorded.
    fn terminal_block(lease_id: u64) -> Option<BlockNumber>;
}

/// A mirror of `pallet_escrow::EscrowState`, declared here so this pallet
/// keeps no compile dependency on pallet-escrow (the runtime bridge maps
/// the real enum onto it variant for variant). Only the settlement
/// conditions read it: `Completed`/`Degraded` are "settled in the
/// provider's favour" (Amendment 1); `Refunded` never is; `Funded` has
/// not settled; `Disputed` waits for `resolve_dispute`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowStateView {
    Funded,
    Completed,
    Refunded,
    Disputed,
    Degraded,
}

/// Amendment 1's payment-condition facts about one escrow. `streamed`
/// and `charged_nonzero` are the two derived signals Amendment 2 §4's
/// "streaming only" scope turns on: `streamed` is
/// `last_streamed_at.is_some()` (the streaming-vs-one-shot signal --
/// `complete_and_payout` never sets it), `charged_nonzero` is
/// `cumulative_charged != 0`. `last_period_end_block` is Amendment 2
/// §2's block-number clip anchor (written by `complete_and_payout` and
/// `stream_settle` only); `None` means no charge ever wrote it, which
/// Amendment 2 makes ineligible for a streaming escrow until the next
/// charge does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowView<AccountId, BlockNumber> {
    pub payer: AccountId,
    pub provider: AccountId,
    pub state: EscrowStateView,
    pub settled_at: Option<BlockNumber>,
    pub charged_nonzero: bool,
    pub streamed: bool,
    pub last_period_end_block: Option<BlockNumber>,
}

/// Read-only seam onto pallet-escrow's `Escrows`.
pub trait EscrowInspector<AccountId, BlockNumber> {
    fn escrow(lease_id: u64) -> Option<EscrowView<AccountId, BlockNumber>>;
}

/// Read-only seam onto pallet-reputation: §4's reputation input (the
/// stored scalar score at settlement time; `None` when the provider has
/// no stored score -- the settlement then applies no reputation
/// multiplier, the neutral 1.0x) and the availability input (the
/// availability dimension score from validator rounds, in basis points --
/// the settlement converts bps to percent).
pub trait ReputationInspector<AccountId> {
    fn stored_score(provider: &AccountId) -> Option<u32>;
    fn availability_bps(provider: &AccountId) -> u16;
}

#[frame_support::pallet]
pub mod pallet {
    use super::{
        EscrowInspector, EscrowStateView, LeaseInspector, ReputationInspector, SchedulingInspector,
        WeightInfo,
    };
    use frame_support::{
        ensure,
        pallet_prelude::*,
        traits::{EnsureOrigin, Get},
    };
    use frame_system::pallet_prelude::*;
    use sp_runtime::traits::{SaturatedConversion, Saturating};

    pub type LeaseId = u64;
    pub type RewardPoints = u64;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type RewardOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        #[pallet::constant]
        type MaxResourceUnits: Get<u64>;
        #[pallet::constant]
        type MaxDuration: Get<u64>;
        #[pallet::constant]
        type MaxReputation: Get<u32>;
        /// ADR-047 Amendment 1: the escrow dispute window -- the runtime
        /// wires the SAME constant pallet-escrow uses (ADR-029 §4.4), so
        /// a settlement can never wait on a different window than the one
        /// `dispute_escrow` measures against.
        #[pallet::constant]
        type DisputeWindow: Get<BlockNumberFor<Self>>;
        /// ADR-047 §4's read-only seams (the traits are declared at the
        /// crate root above); the runtime bridges each to the pallet that
        /// owns the fact.
        type LeaseInspector: LeaseInspector<Self::AccountId>;
        type SchedulingInspector: SchedulingInspector<BlockNumberFor<Self>>;
        type EscrowInspector: EscrowInspector<Self::AccountId, BlockNumberFor<Self>>;
        type ReputationInspector: ReputationInspector<Self::AccountId>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn reward_balance)]
    pub type RewardBalances<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, RewardPoints, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn processed_reward)]
    pub type ProcessedLeases<T: Config> =
        StorageMap<_, Blake2_128Concat, LeaseId, RewardPoints, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        RewardCalculated {
            lease_id: LeaseId,
            provider: T::AccountId,
            points: RewardPoints,
        },
        RewardClaimed {
            provider: T::AccountId,
            points: RewardPoints,
        },
        /// ADR-047 §4 (issue #231 slice 3): one lease's provider Reward
        /// Points settled by the permissionless `settle_provider_reward`
        /// call -- every input read from finalized state. A dedicated
        /// event (not a reuse of [`Event::RewardCalculated`]) so an
        /// indexer can tell the two crediting paths apart while the
        /// root-gated `calculate_reward` coexists for one release (§7
        /// step 4). The points go to the LEASE'S provider, never to the
        /// caller (Amendment 2 §1).
        RewardSettled {
            lease_id: LeaseId,
            provider: T::AccountId,
            points: RewardPoints,
        },
        /// Points credited to a Network Validator whose submission
        /// survived a round's outlier trimming (ADR-011 §5).
        ValidatorRewardAccrued {
            validator: T::AccountId,
            points: RewardPoints,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        LeaseAlreadyRewarded,
        InvalidResourceUnits,
        InvalidDuration,
        ReputationOutOfBounds,
        AvailabilityOutOfBounds,
        ArithmeticOverflow,
        ZeroReward,
        InsufficientPoints,
        /// ADR-047 §4: no lease exists for the `lease_id`.
        LeaseNotFound,
        /// ADR-047 §4: the lease exists but is not in a terminal state
        /// (Completed/Expired). A `Disputed` lease is not terminal --
        /// its only exit is root-gated.
        LeaseNotTerminal,
        /// ADR-047 §4: no deploy confirmation exists for the lease
        /// (`DeployConfirmations`, ADR-044). The confirmation alone is
        /// never sufficient -- Amendment 1's payment conditions ride
        /// alongside it.
        NotDeployConfirmed,
        /// ADR-047 §4: no terminal block was recorded for the lease
        /// (`TerminalLeaseBlocks`, recorded by issue #252's hook). Every
        /// terminal transition records it, so a missing entry means the
        /// lease terminalized before that hook existed -- the duration
        /// has no endpoint and the settlement fails closed.
        NoTerminalBlock,
        /// ADR-047 §4's scope: the lease carries no on-chain scheduling
        /// record (`ScheduledLeases`), so it was never scheduled through
        /// `schedule_workload` and carries no on-chain resource
        /// commitment -- the custodial bridge path's shape. "A custodial
        /// lease without an on-chain resource record is refused with a
        /// specific error" (§4's required tests); this is that error.
        /// The lease's consumer IS the caller that signed
        /// `schedule_workload` for a scheduled lease, so this record's
        /// presence is also Amendment 1's "the lease's consumer signed
        /// it, not a custodial account" signal the chain can actually
        /// read (Amendment 2 §1's scope; see the PR body's named
        /// residual on self-dealing).
        NotScheduledOnChain,
        /// Amendment 1: no escrow exists for the lease -- the tenant
        /// never paid, so there is nothing to follow.
        EscrowNotFound,
        /// Amendment 1: the escrow's `payer` is not the lease's
        /// `consumer` -- whoever funded it was not the party the lease
        /// names.
        PayerNotConsumer,
        /// Amendment 1's "settled in the provider's favour", read
        /// strictly: the escrow's `provider` is not the lease's
        /// `provider`, so the payment reached an account other than the
        /// one the reward would credit. Judgment call, named in the PR.
        EscrowProviderMismatch,
        /// Amendment 1: the escrow has not settled in the provider's
        /// favour -- `Refunded` (never eligible), `Funded` (not settled
        /// yet), or `Disputed` (settlement waits until `resolve_dispute`
        /// resolves it; a `PayProvider` resolution moves it to
        /// `Completed`, a `RefundPayer` one to `Refunded`). Also covers
        /// the fail-closed case of a state claiming settlement with no
        /// `settled_at` recorded.
        EscrowNotSettledInProvidersFavour,
        /// Amendment 1: the dispute window has not closed yet
        /// (`now > settled_at + DisputeWindow`). Settlement retries once
        /// it has.
        DisputeWindowOpen,
        /// Amendment 2 §4 ("Streaming only"): a STREAMING escrow with
        /// nothing ever charged (`cumulative_charged == 0`) is refused --
        /// a lease paid for only part of its life (here: no part at all)
        /// earns no points. A one-shot escrow is exempt: its
        /// `cumulative_charged` is not the eligibility signal (Amendment
        /// 2 §4's "streaming only" scope).
        NoChargedPeriods,
        /// Amendment 2 §2: a streaming escrow whose clip anchor
        /// (`last_period_end_block`) was never written -- the migration
        /// left it unset for an escrow that settled disputed or unsettled
        /// -- is not eligible until its next charge writes it. A
        /// terminal escrow can never be charged again, so this is
        /// permanently ineligible for it, by the amendment's own rule.
        NoChargedPeriodBlock,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::calculate_reward())]
        pub fn calculate_reward(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            provider: T::AccountId,
            resource_units: u64,
            duration: u64,
            reputation: u32,
            availability_percent: u32,
        ) -> DispatchResult {
            T::RewardOrigin::ensure_origin(origin)?;
            ensure!(
                !ProcessedLeases::<T>::contains_key(lease_id),
                Error::<T>::LeaseAlreadyRewarded
            );
            ensure!(
                resource_units > 0 && resource_units <= T::MaxResourceUnits::get(),
                Error::<T>::InvalidResourceUnits
            );
            ensure!(
                duration > 0 && duration <= T::MaxDuration::get(),
                Error::<T>::InvalidDuration
            );
            ensure!(
                reputation <= T::MaxReputation::get(),
                Error::<T>::ReputationOutOfBounds
            );
            ensure!(
                availability_percent <= 100,
                Error::<T>::AvailabilityOutOfBounds
            );

            let base = resource_units
                .checked_mul(duration)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let reputation_multiplier = 1_000_u64
                .checked_add(reputation.into())
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let scaled = base
                .checked_mul(reputation_multiplier)
                .and_then(|value| value.checked_mul(availability_percent.into()))
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let points = scaled / 100_000;
            ensure!(points > 0, Error::<T>::ZeroReward);

            let balance = RewardBalances::<T>::get(&provider);
            let new_balance = balance
                .checked_add(points)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            RewardBalances::<T>::insert(&provider, new_balance);
            ProcessedLeases::<T>::insert(lease_id, points);
            Self::deposit_event(Event::RewardCalculated {
                lease_id,
                provider,
                points,
            });
            Ok(())
        }

        /// Claim the caller's accrued Reward Points. Providers and Network
        /// Validators share this path -- both accrue into
        /// [`RewardBalances`] keyed by their own account.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::claim_reward())]
        pub fn claim_reward(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let points = RewardBalances::<T>::get(&who);
            ensure!(points > 0, Error::<T>::InsufficientPoints);
            RewardBalances::<T>::remove(&who);
            Self::deposit_event(Event::RewardClaimed {
                provider: who,
                points,
            });
            Ok(())
        }

        /// ADR-047 §4 + Amendment 1 + Amendment 2 (issue #231 slice 3):
        /// settle one lease's provider Reward Points from FINALIZED
        /// state, claimed permissionlessly. Every input is read from
        /// storage instead of passed in (§4's input table); the reward
        /// always goes to the LEASE'S provider, never to the caller
        /// (Amendment 2 §1: « Permissionless, no Agent » -- the Provider
        /// Agent does not call this; ADR-044 Amendment 1's write-set limit
        /// is unchanged).
        ///
        /// Fees (Amendment 2 §3, « Normal fee »): this is an ordinary
        /// ADR-046 paid call -- `Pays::Yes`, the fee burned, and NOT a
        /// refunded duty. ADR-046 §2 refunds obligations the protocol
        /// needs fulfilled (heartbeats, proofs); settling is a CLAIM that
        /// benefits the caller's provider, and a paid call keeps a
        /// once-per-lease-but-permissionless extrinsic from being a free
        /// spam surface. The plain `DispatchResult` return is exactly
        /// that: no `PostDispatchInfo` duty refund exists on this path.
        ///
        /// Eligibility, in order (§4's row + Amendment 1's conditions +
        /// Amendment 2's scope):
        /// 1. once per lease (`ProcessedLeases`, the same guard
        ///    `calculate_reward` uses -- §4's "once per lease");
        /// 2. the lease exists and is terminal;
        /// 3. a deploy confirmation exists (`DeployConfirmations`,
        ///    ADR-044) and a terminal block was recorded
        ///    (`TerminalLeaseBlocks`);
        /// 4. the lease carries an on-chain scheduling record (§4's scope:
        ///    only tenant-signed `schedule_workload` leases do; the
        ///    custodial bridge path is refused with
        ///    [`Error::NotScheduledOnChain`]);
        /// 5. an escrow exists for the lease, its `payer` is the lease's
        ///    `consumer`, and its `provider` is the lease's `provider`
        ///    (Amendment 1: the tenant paid -- for THIS provider);
        /// 6. the escrow settled in the provider's favour
        ///    (`Completed`, or `Degraded` for a streaming escrow; never
        ///    `Refunded`), and the dispute window has closed
        ///    (`now > settled_at + DisputeWindow` -- the same constant
        ///    pallet-escrow measures against). A disputed escrow waits
        ///    here until `resolve_dispute` resolves it;
        /// 7. Amendment 2 §4 ("Streaming only"): a STREAMING escrow must
        ///    have charged something (`cumulative_charged` non-zero) and
        ///    must have its clip anchor (`last_period_end_block`); a
        ///    one-shot escrow is exempt from both -- its full
        ///    confirmed-to-terminal span is the duration.
        ///
        /// Duration (§4, clipped per Amendment 1/2): the deploy-
        /// confirmation block to the terminal block, and for a streaming
        /// escrow the end point is clipped to the escrow's
        /// `last_period_end_block` (Amendment 2 §2's block field -- the
        /// seconds field `last_period_end` keeps its unit and its
        /// overlap-check role, unchanged). The known bound (Amendment 2):
        /// the acceptance block comes at or after the period's real end
        /// by the metering submission delay, so the clip credits at most
        /// that delay beyond the charged periods -- never a period that
        /// was not charged.
        ///
        /// The arithmetic is `calculate_reward`'s, kept exactly (§4:
        /// "The existing arithmetic in `calculate_reward` ... is kept.
        /// Only where its inputs come from changes."): checked
        /// multiplication, integer division, the `ZeroReward` guard.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::settle_provider_reward())]
        pub fn settle_provider_reward(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            // Amendment 2 §1: permissionless -- ANY signed account may
            // settle; the points go to the lease's provider regardless of
            // who submits, so a third party's claim can only ever benefit
            // the provider it settled.
            let _caller = ensure_signed(origin)?;
            ensure!(
                !ProcessedLeases::<T>::contains_key(lease_id),
                Error::<T>::LeaseAlreadyRewarded
            );

            // §4's eligibility: terminal lease, deploy confirmation,
            // terminal block, on-chain scheduling record.
            let lease = T::LeaseInspector::lease(lease_id).ok_or(Error::<T>::LeaseNotFound)?;
            ensure!(lease.terminal, Error::<T>::LeaseNotTerminal);
            let confirmed_at = T::SchedulingInspector::deploy_confirmation(lease_id)
                .ok_or(Error::<T>::NotDeployConfirmed)?;
            let terminal_at = T::SchedulingInspector::terminal_block(lease_id)
                .ok_or(Error::<T>::NoTerminalBlock)?;
            let scheduled = T::SchedulingInspector::scheduled_resources(lease_id)
                .ok_or(Error::<T>::NotScheduledOnChain)?;

            // Amendment 1's payment conditions: the tenant paid, for this
            // provider, and did not successfully contest it.
            let escrow = T::EscrowInspector::escrow(lease_id).ok_or(Error::<T>::EscrowNotFound)?;
            ensure!(escrow.payer == lease.consumer, Error::<T>::PayerNotConsumer);
            ensure!(
                escrow.provider == lease.provider,
                Error::<T>::EscrowProviderMismatch
            );
            ensure!(
                matches!(
                    escrow.state,
                    EscrowStateView::Completed | EscrowStateView::Degraded
                ),
                Error::<T>::EscrowNotSettledInProvidersFavour
            );
            // Every path that writes Completed/Degraded also writes
            // settled_at; a state without one fails closed rather than
            // guessing an anchor.
            let settled_at = escrow
                .settled_at
                .ok_or(Error::<T>::EscrowNotSettledInProvidersFavour)?;
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(
                now > settled_at.saturating_add(T::DisputeWindow::get()),
                Error::<T>::DisputeWindowOpen
            );

            // Amendment 2 §4 ("Streaming only"): the non-zero rule and
            // the end-point clip apply to streaming escrows only. A
            // one-shot `Completed` escrow is already full payment for the
            // lease and takes §4's full confirmed-to-terminal span.
            let duration = if escrow.streamed {
                ensure!(escrow.charged_nonzero, Error::<T>::NoChargedPeriods);
                let anchor = escrow
                    .last_period_end_block
                    .ok_or(Error::<T>::NoChargedPeriodBlock)?;
                // Clip the end point to the last charged period's
                // acceptance block (Amendment 2 §2). An anchor at or
                // before the confirmation leaves no rewardable span --
                // the duration bound below refuses it.
                core::cmp::min(terminal_at, anchor).saturating_sub(confirmed_at)
            } else {
                terminal_at.saturating_sub(confirmed_at)
            };
            let duration: u64 = duration.saturated_into();

            // §4's resource units: the scheduling record's committed
            // amounts combined by a fixed integer formula defined at
            // implementation -- the plain sum of the three committed
            // dimensions in their native units (cpu millicores, ram MB,
            // storage GB). No new tunable constant: the existing
            // MaxResourceUnits bound is the range guard, exactly as
            // `calculate_reward`'s argument bound already is.
            let resource_units = u64::from(scheduled.0)
                .checked_add(scheduled.1)
                .and_then(|value| value.checked_add(scheduled.2))
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            ensure!(
                resource_units > 0 && resource_units <= T::MaxResourceUnits::get(),
                Error::<T>::InvalidResourceUnits
            );
            ensure!(
                duration > 0 && duration <= T::MaxDuration::get(),
                Error::<T>::InvalidDuration
            );

            // §4's reputation and availability inputs, from storage. No
            // stored score = no reputation multiplier (the neutral 1.0x);
            // the availability dimension reader returns the runtime's
            // default vector for a never-scored provider, so availability
            // is never silently zero for an unscored provider.
            let reputation = T::ReputationInspector::stored_score(&lease.provider).unwrap_or(0);
            ensure!(
                reputation <= T::MaxReputation::get(),
                Error::<T>::ReputationOutOfBounds
            );
            let availability_percent =
                u32::from(T::ReputationInspector::availability_bps(&lease.provider)) / 100;
            ensure!(
                availability_percent <= 100,
                Error::<T>::AvailabilityOutOfBounds
            );

            // calculate_reward's arithmetic, kept exactly (§4).
            let base = resource_units
                .checked_mul(duration)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let reputation_multiplier = 1_000_u64
                .checked_add(u64::from(reputation))
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let scaled = base
                .checked_mul(reputation_multiplier)
                .and_then(|value| value.checked_mul(u64::from(availability_percent)))
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            let points = scaled / 100_000;
            ensure!(points > 0, Error::<T>::ZeroReward);

            // The reward goes to the lease's provider -- always, whoever
            // submitted (Amendment 2 §1).
            let provider = lease.provider;
            let balance = RewardBalances::<T>::get(&provider);
            let new_balance = balance
                .checked_add(points)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            RewardBalances::<T>::insert(&provider, new_balance);
            ProcessedLeases::<T>::insert(lease_id, points);
            Self::deposit_event(Event::RewardSettled {
                lease_id,
                provider,
                points,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// Credit Reward Points without an extrinsic.
        ///
        /// Used by the validator scoring pallet to reward submissions that
        /// survived a round's outlier trimming, so this pallet stays the
        /// only writer of [`RewardBalances`] and keeps its own overflow
        /// checking regardless of the caller (ADR-011 §5).
        ///
        /// Crediting is one-way: an upheld dispute does **not** currently
        /// claw back points already accrued for that round. Clawback is
        /// tied to slashing economics, which ADR-011 leaves out of scope.
        pub fn accrue_points(account: &T::AccountId, points: RewardPoints) -> DispatchResult {
            if points == 0 {
                return Ok(());
            }
            let balance = RewardBalances::<T>::get(account);
            let new_balance = balance
                .checked_add(points)
                .ok_or(Error::<T>::ArithmeticOverflow)?;
            RewardBalances::<T>::insert(account, new_balance);
            Self::deposit_event(Event::ValidatorRewardAccrued {
                validator: account.clone(),
                points,
            });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
