#![cfg_attr(not(feature = "std"), no_std)]

//! Validator-quorum governance (ADR-049 §1, rollout stage A, issue #333).
//!
//! A proposal is a runtime call put forward by an admitted, active, bonded
//! Network Validator and approved by **two thirds of that proposal's
//! electorate** (`approvals * 3 >= 2 * electorate`, integer arithmetic only).
//! Approval starts a timelock ([`Config::ExecutionDelay`]); once it has run
//! out anyone may [`Pallet::execute`] the call, which is dispatched with the
//! pallet's own [`Origin::Governance`] -- never with `Root`. The membership is
//! the existing `ActiveValidatorSet` (reached through [`ValidatorSet`]), not a
//! separate council: ADR-049 §1 rejects `pallet-collective` for four grounded
//! reasons, the first being that the bonded set already exists.
//!
//! # Admission (ADR-049 Amendment 4)
//!
//! Bonding makes a validator; it does not make a voter. A validator takes part
//! in governance once the sitting ones admit it, through a proposal carrying
//! [`Pallet::admit_validator`], and only on proposals created after that. A
//! proposal's electorate is therefore the active validators admitted before it
//! was created. The first ones are named at genesis. Exiting ends the
//! admission.
//!
//! A suspended member has no vote and cannot propose. While fewer than
//! [`Config::MinActiveValidators`] admitted validators are active, the
//! suspended ones still count in the electorate, so a suspension never lowers
//! the approvals needed. When the active ones are fewer than that number,
//! governance halts ([`Error::Halted`]).
//!
//! # Stage A: the pallet is inert
//!
//! ADR-049 §8 stage A ships the machinery with **no runtime origin changed**:
//! nothing in the runtime accepts [`Origin::Governance`] yet (stage B wires
//! it to the adjudication origins through [`EnsureGovernance`]), so a
//! proposal that reaches execution dispatches its call with an origin every
//! existing `EnsureRoot` gate refuses -- the call fails with `BadOrigin`, is
//! reported in [`Event::Executed`], and changes nothing. The sudo key keeps
//! every power it has today.
//!
//! # Lifecycle
//!
//! `propose` -> `vote` (until `VotingPeriod` blocks after the proposal) ->
//! on the vote that reaches the threshold the proposal is **approved** and
//! the timelock starts -> `execute` (after `ExecutionDelay` blocks, within
//! `ExecutionWindow` blocks) or `expire` (permissionless cleanup once a
//! window has closed). Every transition emits a public event; events carry
//! the call hash and account ids, never anything else (ADR-049 §9).
//! What ended stays readable in [`EndedProposals`] (ADR-049 Amendment 7).
//!
//! # Bounds
//!
//! - Only an admitted, active validator may propose or vote.
//! - At most [`Config::MaxActiveProposalsPerValidator`] proposals per
//!   proposer are active (voting or approved-but-unexecuted) at once; no
//!   deposit (the owner's 2026-12-08 decision).
//! - The proposed call is stored SCALE-encoded, bounded by
//!   [`Config::MaxCallSize`], so voters can read exactly what they approve.
//! - Votes live inside the proposal, bounded by [`Config::MaxVotes`]. The
//!   tally counts a vote only while its voter is **still** in the proposal's
//!   electorate, and the denominator is that electorate as it is **now**: a
//!   validator removed mid-vote stops counting, and the threshold is
//!   re-checked when the proposal is executed.
//! - Below [`Config::MinActiveValidators`] counted in the electorate
//!   governance is inert (ADR-049 §1's bootstrap floor): the bounded emergency root path,
//!   not a 1-of-1 "quorum", operates there.

extern crate alloc;

pub use pallet::*;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{
    pallet_prelude::*,
    traits::{Contains, EnsureOrigin},
    weights::Weight,
};
use scale_info::TypeInfo;
use sp_runtime::traits::Saturating;

/// Narrow view of the bonded validator set that backs governance
/// membership. The runtime bridges it onto `pallet-network-validator`
/// (`NetworkValidatorInspector::is_active` and `ActiveValidatorSet`), the
/// same inspector-trait pattern every cross-pallet read in this workspace
/// uses -- this crate has no dependency on that pallet.
pub trait ValidatorSet<AccountId> {
    /// Whether `who` is currently an active, bonded validator.
    fn is_active(who: &AccountId) -> bool;

    /// The validators currently active, bounded by the runtime's
    /// `MaxValidators`.
    fn active() -> alloc::vec::Vec<AccountId>;

    /// Whether `who` is a bonded validator that is currently suspended.
    fn is_suspended(who: &AccountId) -> bool;
}

/// Inert implementation: nobody is a validator, so nobody can propose or
/// vote.
impl<AccountId> ValidatorSet<AccountId> for () {
    fn is_active(_: &AccountId) -> bool {
        false
    }
    fn active() -> alloc::vec::Vec<AccountId> {
        alloc::vec::Vec::new()
    }
    fn is_suspended(_: &AccountId) -> bool {
        false
    }
}

/// Weight of each extrinsic. `execute` additionally pays for the dispatched
/// call (its caller-supplied weight bound), see [`Pallet::execute`].
pub trait WeightInfo {
    fn propose() -> Weight;
    fn vote() -> Weight;
    fn execute() -> Weight;
    fn expire() -> Weight;
    fn admit_validator() -> Weight;
    fn remove_member() -> Weight;
}

impl WeightInfo for () {
    fn propose() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn vote() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn execute() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn expire() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn admit_validator() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove_member() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

/// The origin an executed governance proposal is dispatched with. Distinct
/// from `Root`: nothing that is satisfied by the sudo key is satisfied by
/// this, and (stage A) nothing in the runtime is satisfied by this at all.
#[derive(
    PartialEq,
    Eq,
    Clone,
    Copy,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    Debug,
)]
pub enum GovernanceOrigin {
    /// A proposal approved by two thirds of the active validator set whose
    /// timelock has run out.
    Governance,
}

/// `EnsureOrigin` satisfied only by [`GovernanceOrigin::Governance`] -- the
/// type later stages (ADR-049 §8 B-D) plug into the migrated origins. Unused
/// by the runtime in stage A.
pub struct EnsureGovernance;

impl<O> EnsureOrigin<O> for EnsureGovernance
where
    O: Into<Result<GovernanceOrigin, O>> + From<GovernanceOrigin>,
{
    type Success = ();

    fn try_origin(o: O) -> Result<Self::Success, O> {
        o.into().map(|_| ())
    }

    #[cfg(feature = "runtime-benchmarks")]
    fn try_successful_origin() -> Result<O, ()> {
        Ok(O::from(GovernanceOrigin::Governance))
    }
}

/// Where a proposal is in its lifecycle.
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
pub enum ProposalStatus<BlockNumber> {
    /// Collecting votes until the voting deadline.
    Voting,
    /// Two-thirds threshold reached; executable from `executable_at` until
    /// `expires_at` (exclusive).
    Approved {
        executable_at: BlockNumber,
        expires_at: BlockNumber,
    },
}

/// A governance proposal.
#[derive(
    Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
)]
#[scale_info(skip_type_params(MaxCall, MaxVotes))]
pub struct Proposal<AccountId, BlockNumber, Hash, MaxCall: Get<u32>, MaxVotes: Get<u32>> {
    /// The validator that put the proposal forward (its active-proposal slot
    /// is released when the proposal is executed or expires).
    pub proposer: AccountId,
    /// The SCALE-encoded call, exactly what [`Pallet::execute`] dispatches.
    pub call: BoundedVec<u8, MaxCall>,
    /// Hash of `call`, the identifier events carry.
    pub call_hash: Hash,
    /// Block in which the proposal was created; the voting deadline is
    /// `created_at + VotingPeriod`.
    pub created_at: BlockNumber,
    pub status: ProposalStatus<BlockNumber>,
    /// `(voter, approve)`, one entry per voter.
    pub votes: BoundedVec<(AccountId, bool), MaxVotes>,
}

/// How a proposal ended.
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
pub enum ProposalOutcome {
    /// Its call ran and succeeded. `as_root`: it is one of
    /// [`Config::RootCalls`].
    Executed { as_root: bool },
    /// Its call ran and returned `error`, so it changed nothing.
    Failed { as_root: bool, error: DispatchError },
    /// Its window closed: too few approvals, or approved and never executed.
    Expired,
    /// The runtime was upgraded before it could be executed.
    Outdated,
}

/// What stays on chain of a proposal that ended (ADR-049 Amendment 7).
#[derive(
    Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
)]
pub struct EndedProposal<BlockNumber, Hash> {
    pub proposal_id: u32,
    /// Pallet index and call index of the proposed call, in the runtime of
    /// `created_at`.
    pub call_index: [u8; 2],
    /// Hash of the SCALE-encoded call, as in the events. The `propose`
    /// extrinsic in block `created_at` holds the call itself.
    pub call_hash: Hash,
    pub outcome: ProposalOutcome,
    /// Votes cast for and against, including those of voters that have left
    /// the electorate since.
    pub approvals: u32,
    pub rejections: u32,
    pub created_at: BlockNumber,
    pub ended_at: BlockNumber,
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use alloc::boxed::Box;
    use frame_support::{
        dispatch::{DispatchResultWithPostInfo, GetDispatchInfo, PostDispatchInfo},
        traits::UnfilteredDispatchable,
        traits::{Get, StorageVersion},
    };
    use frame_system::pallet_prelude::*;
    use sp_runtime::traits::{Dispatchable, Hash};

    /// 1: [`Members`] added, seeded from the active set by the runtime's
    /// migration.
    const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// The pallet's origin, [`GovernanceOrigin`].
    #[pallet::origin]
    pub type Origin = GovernanceOrigin;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// The runtime call a proposal carries, dispatched with
        /// [`Config::CallOrigin`].
        type Proposal: Parameter
            + Dispatchable<RuntimeOrigin = Self::CallOrigin, PostInfo = PostDispatchInfo>
            + UnfilteredDispatchable<RuntimeOrigin = Self::CallOrigin>
            + GetDispatchInfo;

        /// ADR-049 §7 (stage D): the NAMED calls an executed proposal
        /// dispatches with `Root` instead of the governance origin -- the
        /// runtime-upgrade authorisation and the sudo key rotation, which
        /// only `Root` can perform and which the sudo key itself is refused
        /// outside this path. Exact matches only: a call that merely
        /// WRAPS a listed call is not listed, so it runs (and fails) with
        /// the governance origin. Stage A/B runtimes list nothing here.
        type RootCalls: Contains<Self::Proposal>;

        /// The runtime's origin type, convertible from [`GovernanceOrigin`]
        /// (the runtime's `RuntimeOrigin`). Named apart from
        /// `frame_system::Config::RuntimeOrigin` so paths stay unambiguous.
        type CallOrigin: From<GovernanceOrigin> + From<frame_system::RawOrigin<Self::AccountId>>;

        /// The bonded validator set the governance body is admitted from.
        type Validators: ValidatorSet<Self::AccountId>;

        /// Who may admit a validator. The runtime wires governance alone:
        /// neither the sudo key nor bonding stake admits anyone.
        type AdmissionOrigin: EnsureOrigin<<Self as frame_system::Config>::RuntimeOrigin>;

        /// Blocks after a proposal is created during which it can collect
        /// votes (ADR-049 §1: ~3 h, 3 600 blocks of 3 s in the runtime).
        #[pallet::constant]
        type VotingPeriod: Get<BlockNumberFor<Self>>;

        /// Blocks between approval and the first block the call is
        /// executable (ADR-049 §1: ~1 day, 28 800 blocks of 3 s in the runtime).
        #[pallet::constant]
        type ExecutionDelay: Get<BlockNumberFor<Self>>;

        /// Blocks, after the timelock, during which an approved proposal can
        /// still be executed. An approval is never a standing licence: past
        /// this window the proposal can only be expired. Not an owner-set
        /// value in ADR-049 -- an implementation bound, see the PR notes.
        #[pallet::constant]
        type ExecutionWindow: Get<BlockNumberFor<Self>>;

        /// Active (voting or approved-but-unexecuted) proposals one
        /// validator may have at once (ADR-049 §1: 4, no deposit).
        #[pallet::constant]
        type MaxActiveProposalsPerValidator: Get<u32>;

        /// Governance is inert while a proposal's electorate is smaller than
        /// this (ADR-049 §1 bootstrap floor: the runtime's `MinQuorum`, 3).
        #[pallet::constant]
        type MinActiveValidators: Get<u32>;

        /// Bound on a proposal's SCALE-encoded call, in bytes.
        #[pallet::constant]
        type MaxCallSize: Get<u32>;

        /// Bound on the votes one proposal stores (the runtime sets it to
        /// `MaxValidators`).
        #[pallet::constant]
        type MaxVotes: Get<u32>;

        /// Ended proposals kept in each half of [`EndedProposals`]. Changing
        /// it moves the slots: it needs a migration.
        #[pallet::constant]
        type MaxEndedProposals: Get<u32>;

        type WeightInfo: WeightInfo;
    }

    pub type ProposalOf<T> = Proposal<
        <T as frame_system::Config>::AccountId,
        BlockNumberFor<T>,
        <T as frame_system::Config>::Hash,
        <T as Config>::MaxCallSize,
        <T as Config>::MaxVotes,
    >;

    /// Id the next proposal will take.
    #[pallet::storage]
    pub type NextProposalId<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// Live proposals (voting, or approved and not yet executed/expired).
    /// Executed and expired proposals are removed; [`EndedProposals`] keeps
    /// their result.
    #[pallet::storage]
    pub type Proposals<T: Config> =
        StorageMap<_, Blake2_128Concat, u32, ProposalOf<T>, OptionQuery>;

    /// Admitted validators, each with the first proposal id it may vote on
    /// (ADR-049 Amendment 4), at most [`Config::MaxVotes`] of them. An entry
    /// gives a vote only while its account is an active validator.
    #[pallet::storage]
    pub type Members<T: Config> =
        CountedStorageMap<_, Blake2_128Concat, T::AccountId, u32, OptionQuery>;

    /// The validators admitted at genesis, who bootstrap governance.
    #[pallet::genesis_config]
    #[derive(frame_support::DefaultNoBound)]
    pub struct GenesisConfig<T: Config> {
        pub members: alloc::vec::Vec<T::AccountId>,
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            assert!(
                self.members.len() <= T::MaxVotes::get() as usize,
                "more genesis governance members than MaxVotes"
            );
            for member in &self.members {
                assert!(
                    !Members::<T>::contains_key(member),
                    "a genesis governance member is listed twice"
                );
                Members::<T>::insert(member, 0);
            }
        }
    }

    /// Number of live proposals per proposer
    /// ([`Config::MaxActiveProposalsPerValidator`]). Entries at zero are
    /// removed.
    #[pallet::storage]
    pub type ActiveProposals<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// The last [`Config::MaxEndedProposals`] approved proposals that ended
    /// (`true`), and as many that were never approved (`false`), each by
    /// `n % MaxEndedProposals` for the n-th that ended, from 0; the oldest is
    /// overwritten. Kept apart because one validator alone can let any number
    /// of its own proposals expire: that must not push out what was decided.
    #[pallet::storage]
    pub type EndedProposals<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        (bool, u32),
        EndedProposal<BlockNumberFor<T>, <T as frame_system::Config>::Hash>,
        OptionQuery,
    >;

    /// How many approved (`true`) and never approved (`false`) proposals have
    /// ended since [`EndedProposals`] exists.
    #[pallet::storage]
    pub type EndedProposalCount<T: Config> = StorageMap<_, Blake2_128Concat, bool, u32, ValueQuery>;

    /// Last block of the runtime version before the one now running, unset until
    /// the first upgrade that has this pallet. A proposal made up to it was
    /// written for another runtime.
    #[pallet::storage]
    pub type RuntimeSince<T: Config> = StorageValue<_, BlockNumberFor<T>, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        /// A validator put a call forward. `call_hash` is the hash of the
        /// SCALE-encoded call stored under `proposal_id`.
        Proposed {
            proposal_id: u32,
            proposer: T::AccountId,
            call_hash: T::Hash,
        },
        /// A validator voted.
        VoteCast {
            proposal_id: u32,
            voter: T::AccountId,
            approve: bool,
        },
        /// The two-thirds threshold was reached; the call is executable from
        /// `executable_at` until `expires_at` (exclusive).
        Approved {
            proposal_id: u32,
            executable_at: BlockNumberFor<T>,
            expires_at: BlockNumberFor<T>,
        },
        /// The call was dispatched with the governance origin. `result` is
        /// the dispatch outcome (in stage A it is `BadOrigin` for any call
        /// that needs `Root`: nothing accepts the governance origin yet).
        Executed {
            proposal_id: u32,
            call_hash: T::Hash,
            /// Whether the call was one of [`Config::RootCalls`] and ran
            /// as `Root` (audit trail, ADR-049 §7).
            as_root: bool,
            result: DispatchResult,
        },
        /// A proposal that missed its voting deadline or its execution
        /// window was removed.
        Expired { proposal_id: u32 },
        /// The sitting validators admitted `validator`: it may vote on
        /// proposals from `first_proposal_id` on.
        ValidatorAdmitted {
            validator: T::AccountId,
            first_proposal_id: u32,
        },
        /// The validator exited; its admission ended.
        MembershipEnded { validator: T::AccountId },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// The caller is not an active validator.
        NotActiveValidator,
        /// Fewer validators than `MinActiveValidators` are active:
        /// governance is inert (ADR-049 §1 bootstrap floor).
        BelowBootstrapFloor,
        /// The proposer already has `MaxActiveProposalsPerValidator`
        /// proposals live.
        TooManyActiveProposals,
        /// The encoded call exceeds `MaxCallSize`.
        CallTooLarge,
        /// No such live proposal.
        UnknownProposal,
        /// The proposal is not collecting votes (already approved).
        NotVoting,
        /// The voting deadline has passed; the proposal can only expire.
        VotingClosed,
        /// This validator already voted on the proposal.
        AlreadyVoted,
        /// The proposal's vote list is full.
        TooManyVotes,
        /// The proposal has not reached the two-thirds threshold.
        NotApproved,
        /// The timelock has not run out yet.
        TimelockActive,
        /// The execution window has closed; the proposal can only expire.
        ExecutionWindowClosed,
        /// Approvals from validators still active no longer meet two thirds
        /// of the current set (validators were removed or added since).
        ThresholdNoLongerMet,
        /// The stored call no longer decodes (runtime upgraded under it).
        CallUndecodable,
        /// `call_weight_bound` is below the call's declared weight.
        WrongCallWeight,
        /// The proposal's deadline has not been reached.
        NotExpired,
        /// The proposal id counter overflowed.
        ProposalIdOverflow,
        /// The validator was not admitted before this proposal was created.
        NotAdmitted,
        /// The validator is already admitted.
        AlreadyAdmitted,
        /// The active admitted validators are fewer than the approvals the
        /// electorate requires: no proposal can pass.
        Halted,
        /// Governance already holds `MaxVotes` members.
        TooManyMembers,
        /// Only a member that is not an active validator can be removed.
        StillActive,
        /// The runtime was upgraded since the proposal was made: propose it
        /// again.
        RuntimeChanged,
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_runtime_upgrade() -> Weight {
            // Runs before the new block is initialized: the number read here is
            // still the block before it.
            RuntimeSince::<T>::put(frame_system::Pallet::<T>::block_number());
            T::DbWeight::get().reads_writes(1, 1)
        }

        fn integrity_test() {
            assert!(
                !T::VotingPeriod::get().is_zero(),
                "VotingPeriod must be non-zero"
            );
            assert!(
                !T::ExecutionWindow::get().is_zero(),
                "ExecutionWindow must be non-zero"
            );
            assert!(T::MaxActiveProposalsPerValidator::get() > 0);
            assert!(
                T::MinActiveValidators::get() > 0,
                "a 0 floor would admit a 0-of-0 quorum"
            );
            assert!(T::MaxVotes::get() > 0);
            assert!(T::MaxEndedProposals::get() > 0);
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Put `call` forward for a validator vote. Only an admitted, active
        /// validator may propose; a proposal consumes one of the proposer's
        /// `MaxActiveProposalsPerValidator` slots until it is executed or
        /// expires. Proposing is not voting: the proposer votes like anyone
        /// else.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::propose())]
        pub fn propose(origin: OriginFor<T>, call: Box<T::Proposal>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_operational_validator(&who, NextProposalId::<T>::get())?;

            let active = ActiveProposals::<T>::get(&who);
            ensure!(
                active < T::MaxActiveProposalsPerValidator::get(),
                Error::<T>::TooManyActiveProposals
            );

            let encoded: BoundedVec<u8, T::MaxCallSize> = call
                .encode()
                .try_into()
                .map_err(|_| Error::<T>::CallTooLarge)?;
            let call_hash = <T as frame_system::Config>::Hashing::hash(&encoded);

            let proposal_id = NextProposalId::<T>::get();
            let next = proposal_id
                .checked_add(1)
                .ok_or(Error::<T>::ProposalIdOverflow)?;

            NextProposalId::<T>::put(next);
            // `active < Max` (a u32), so +1 cannot overflow.
            ActiveProposals::<T>::insert(&who, active.saturating_add(1));
            Proposals::<T>::insert(
                proposal_id,
                Proposal {
                    proposer: who.clone(),
                    call: encoded,
                    call_hash,
                    created_at: frame_system::Pallet::<T>::block_number(),
                    status: ProposalStatus::Voting,
                    votes: BoundedVec::default(),
                },
            );

            Self::deposit_event(Event::Proposed {
                proposal_id,
                proposer: who,
                call_hash,
            });
            Ok(())
        }

        /// Vote on a proposal that is still collecting votes. One vote per
        /// validator, final. The vote that brings the approvals to two thirds
        /// of the proposal's electorate approves it and starts the timelock.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::vote())]
        pub fn vote(origin: OriginFor<T>, proposal_id: u32, approve: bool) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_operational_validator(&who, proposal_id)?;

            let mut proposal =
                Proposals::<T>::get(proposal_id).ok_or(Error::<T>::UnknownProposal)?;
            ensure!(
                proposal.status == ProposalStatus::Voting,
                Error::<T>::NotVoting
            );
            ensure!(!Self::is_stale(&proposal), Error::<T>::RuntimeChanged);

            let now = frame_system::Pallet::<T>::block_number();
            ensure!(
                now < proposal.created_at.saturating_add(T::VotingPeriod::get()),
                Error::<T>::VotingClosed
            );
            ensure!(
                !proposal.votes.iter().any(|(voter, _)| voter == &who),
                Error::<T>::AlreadyVoted
            );
            proposal
                .votes
                .try_push((who.clone(), approve))
                .map_err(|_| Error::<T>::TooManyVotes)?;

            Self::deposit_event(Event::VoteCast {
                proposal_id,
                voter: who,
                approve,
            });

            if approve && Self::meets_threshold(proposal_id, &proposal) {
                let executable_at = now.saturating_add(T::ExecutionDelay::get());
                let expires_at = executable_at.saturating_add(T::ExecutionWindow::get());
                proposal.status = ProposalStatus::Approved {
                    executable_at,
                    expires_at,
                };
                Self::deposit_event(Event::Approved {
                    proposal_id,
                    executable_at,
                    expires_at,
                });
            }
            Proposals::<T>::insert(proposal_id, proposal);
            Ok(())
        }

        /// Dispatch an approved proposal's call with the governance origin,
        /// once its timelock has run out and before its execution window
        /// closes. Permissionless (the approval is the authorisation; the
        /// same shape as `pallet-provider-slashing::execute_slash`). The
        /// two-thirds threshold is re-checked against the electorate as it
        /// is now.
        ///
        /// `call_weight_bound` must cover the call's declared weight; the
        /// extrinsic is charged for it, and refunded down to the call's
        /// actual weight. The proposal is consumed whatever the call's own
        /// result is -- the outcome is in [`Event::Executed`].
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::execute().saturating_add(*call_weight_bound))]
        pub fn execute(
            origin: OriginFor<T>,
            proposal_id: u32,
            call_weight_bound: Weight,
        ) -> DispatchResultWithPostInfo {
            let _ = ensure_signed(origin)?;

            let proposal = Proposals::<T>::get(proposal_id).ok_or(Error::<T>::UnknownProposal)?;
            let ProposalStatus::Approved {
                executable_at,
                expires_at,
            } = proposal.status
            else {
                return Err(Error::<T>::NotApproved.into());
            };
            ensure!(!Self::is_stale(&proposal), Error::<T>::RuntimeChanged);
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(now >= executable_at, Error::<T>::TimelockActive);
            ensure!(now < expires_at, Error::<T>::ExecutionWindowClosed);

            // Approvals are re-counted against the set as it is now: a
            // validator removed or suspended during the timelock no longer
            // counts, and the floor still applies.
            Self::ensure_can_pass(proposal_id)?;
            ensure!(
                Self::meets_threshold(proposal_id, &proposal),
                Error::<T>::ThresholdNoLongerMet
            );

            let call = <T::Proposal as Decode>::decode(&mut &proposal.call[..])
                .map_err(|_| Error::<T>::CallUndecodable)?;
            let info = call.get_dispatch_info();
            ensure!(
                info.call_weight.all_lte(call_weight_bound),
                Error::<T>::WrongCallWeight
            );

            // Consume the proposal and release the slot BEFORE dispatching:
            // the call cannot re-enter its own proposal.
            Self::remove_proposal(proposal_id, &proposal.proposer);

            // A named root call (ADR-049 §7) runs as Root, bypassing the
            // call filter exactly as `pallet-sudo` does -- the only way
            // governance, and nothing else, reaches `Root`. Everything else
            // runs with the governance origin through the normal filter.
            let as_root = T::RootCalls::contains(&call);
            let result = if as_root {
                call.dispatch_bypass_filter(frame_system::RawOrigin::Root.into())
            } else {
                call.dispatch(T::CallOrigin::from(GovernanceOrigin::Governance))
            };
            let outcome = match &result {
                Ok(_) => ProposalOutcome::Executed { as_root },
                Err(e) => ProposalOutcome::Failed {
                    as_root,
                    error: e.error,
                },
            };
            Self::archive(proposal_id, &proposal, outcome);
            Self::deposit_event(Event::Executed {
                proposal_id,
                call_hash: proposal.call_hash,
                as_root,
                result: result.map(|_| ()).map_err(|e| e.error),
            });

            // Pay for this pallet's own work plus what the call actually
            // used, not the caller's upper bound.
            let actual = match result {
                Ok(post) => post.actual_weight,
                Err(e) => e.post_info.actual_weight,
            }
            .unwrap_or(info.call_weight);
            Ok(Some(T::WeightInfo::execute().saturating_add(actual)).into())
        }

        /// Remove a proposal whose window has closed: a proposal still
        /// collecting votes at its voting deadline, or an approved one at
        /// the end of its execution window. A proposal made before the last
        /// runtime upgrade is removable at once. Permissionless; frees the
        /// proposer's slot.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::expire())]
        pub fn expire(origin: OriginFor<T>, proposal_id: u32) -> DispatchResult {
            let _ = ensure_signed(origin)?;

            let proposal = Proposals::<T>::get(proposal_id).ok_or(Error::<T>::UnknownProposal)?;
            let deadline = match proposal.status {
                ProposalStatus::Voting => {
                    proposal.created_at.saturating_add(T::VotingPeriod::get())
                }
                ProposalStatus::Approved { expires_at, .. } => expires_at,
            };
            let stale = Self::is_stale(&proposal);
            ensure!(
                stale || frame_system::Pallet::<T>::block_number() >= deadline,
                Error::<T>::NotExpired
            );

            Self::remove_proposal(proposal_id, &proposal.proposer);
            let outcome = if stale {
                ProposalOutcome::Outdated
            } else {
                ProposalOutcome::Expired
            };
            Self::archive(proposal_id, &proposal, outcome);
            Self::deposit_event(Event::Expired { proposal_id });
            Ok(())
        }

        /// Admit an active validator to governance. `AdmissionOrigin`-gated:
        /// it runs as an executed proposal of the sitting validators. The new
        /// member votes on proposals created from now on.
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::admit_validator())]
        pub fn admit_validator(origin: OriginFor<T>, validator: T::AccountId) -> DispatchResult {
            T::AdmissionOrigin::ensure_origin(origin)?;
            ensure!(
                T::Validators::is_active(&validator),
                Error::<T>::NotActiveValidator
            );
            ensure!(
                !Members::<T>::contains_key(&validator),
                Error::<T>::AlreadyAdmitted
            );
            ensure!(
                Members::<T>::count() < T::MaxVotes::get(),
                Error::<T>::TooManyMembers
            );
            let first_proposal_id = NextProposalId::<T>::get();
            Members::<T>::insert(&validator, first_proposal_id);
            Self::deposit_event(Event::ValidatorAdmitted {
                validator,
                first_proposal_id,
            });
            Ok(())
        }

        /// End the admission of a suspended member. `AdmissionOrigin`-gated.
        /// Refused while the member still counts toward the floor, so admit
        /// a replacement first.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::remove_member())]
        pub fn remove_member(origin: OriginFor<T>, validator: T::AccountId) -> DispatchResult {
            T::AdmissionOrigin::ensure_origin(origin)?;
            ensure!(
                Members::<T>::contains_key(&validator),
                Error::<T>::NotAdmitted
            );
            ensure!(
                !T::Validators::is_active(&validator),
                Error::<T>::StillActive
            );
            ensure!(
                Self::electorate(NextProposalId::<T>::get()).len()
                    >= T::MinActiveValidators::get() as usize,
                Error::<T>::BelowBootstrapFloor
            );
            Self::end_membership(&validator);
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// The caller must be an active validator admitted before
        /// `proposal_id`, on which a proposal can still pass.
        fn ensure_operational_validator(who: &T::AccountId, proposal_id: u32) -> DispatchResult {
            ensure!(
                T::Validators::is_active(who),
                Error::<T>::NotActiveValidator
            );
            ensure!(
                Self::admitted_for(who, proposal_id),
                Error::<T>::NotAdmitted
            );
            Self::ensure_can_pass(proposal_id)
        }

        /// The electorate is at or above the bootstrap floor and enough of it
        /// can vote to reach two thirds.
        fn ensure_can_pass(proposal_id: u32) -> DispatchResult {
            let voters = Self::electorate(proposal_id).len();
            let size = Self::electorate_size(proposal_id, voters);
            ensure!(
                size >= T::MinActiveValidators::get() as usize,
                Error::<T>::BelowBootstrapFloor
            );
            ensure!(
                voters.saturating_mul(3) >= size.saturating_mul(2),
                Error::<T>::Halted
            );
            Ok(())
        }

        /// Made before the runtime version now running.
        fn is_stale(proposal: &ProposalOf<T>) -> bool {
            RuntimeSince::<T>::get().is_some_and(|since| proposal.created_at <= since)
        }

        fn admitted_for(who: &T::AccountId, proposal_id: u32) -> bool {
            Members::<T>::get(who).is_some_and(|first| first <= proposal_id)
        }

        /// The active validators admitted before `proposal_id`: who may vote
        /// on it.
        pub fn electorate(proposal_id: u32) -> alloc::vec::Vec<T::AccountId> {
            T::Validators::active()
                .into_iter()
                .filter(|validator| Self::admitted_for(validator, proposal_id))
                .collect()
        }

        /// The denominator of the threshold on `proposal_id`, given how many
        /// may vote: those voters, plus the suspended members admitted before
        /// it while the voters are fewer than the floor.
        pub fn electorate_size(proposal_id: u32, voters: usize) -> usize {
            if voters >= T::MinActiveValidators::get() as usize {
                return voters;
            }
            let suspended = Members::<T>::iter()
                .filter(|(who, first)| *first <= proposal_id && T::Validators::is_suspended(who))
                .count();
            voters.saturating_add(suspended)
        }

        /// `approvals * 3 >= 2 * electorate size`, counting only approvals
        /// from validators that may vote. Integer-only; the products cannot
        /// overflow `u64`.
        pub fn meets_threshold(proposal_id: u32, proposal: &ProposalOf<T>) -> bool {
            let electorate = Self::electorate(proposal_id);
            let approvals = proposal
                .votes
                .iter()
                .filter(|(voter, approve)| *approve && electorate.contains(voter))
                .count() as u64;
            let size = Self::electorate_size(proposal_id, electorate.len()) as u64;
            approvals > 0 && approvals.saturating_mul(3) >= size.saturating_mul(2)
        }

        /// Whether `who` may exit of its own accord: not an active member if
        /// that would leave fewer than [`Config::MinActiveValidators`] active
        /// ones, and not a suspended member that counts toward that number.
        /// Suspension and slashing do not ask.
        pub fn may_leave(who: &T::AccountId) -> bool {
            let floor = T::MinActiveValidators::get() as usize;
            let voters = Self::electorate(NextProposalId::<T>::get());
            if voters.contains(who) {
                voters.len() > floor
            } else {
                voters.len() >= floor
                    || !(Members::<T>::contains_key(who) && T::Validators::is_suspended(who))
            }
        }

        /// The runtime calls this when a validator begins to exit: coming
        /// back means being admitted again.
        pub fn end_membership(who: &T::AccountId) {
            if Members::<T>::take(who).is_some() {
                Self::deposit_event(Event::MembershipEnded {
                    validator: who.clone(),
                });
            }
        }

        /// Keep the result of a proposal that just ended, over the oldest one
        /// of its half when that is full.
        fn archive(proposal_id: u32, proposal: &ProposalOf<T>, outcome: ProposalOutcome) {
            let approved = matches!(proposal.status, ProposalStatus::Approved { .. });
            let approvals = proposal.votes.iter().filter(|(_, yes)| *yes).count() as u32;
            // One end per proposal id, itself a `u32`: the count cannot saturate.
            let ended = EndedProposalCount::<T>::get(approved);
            EndedProposalCount::<T>::insert(approved, ended.saturating_add(1));
            let slot = ended
                .checked_rem(T::MaxEndedProposals::get())
                .unwrap_or_default();
            EndedProposals::<T>::insert(
                (approved, slot),
                EndedProposal {
                    proposal_id,
                    call_index: proposal.call.first_chunk().copied().unwrap_or_default(),
                    call_hash: proposal.call_hash,
                    outcome,
                    approvals,
                    rejections: (proposal.votes.len() as u32).saturating_sub(approvals),
                    created_at: proposal.created_at,
                    ended_at: frame_system::Pallet::<T>::block_number(),
                },
            );
        }

        fn remove_proposal(proposal_id: u32, proposer: &T::AccountId) {
            Proposals::<T>::remove(proposal_id);
            ActiveProposals::<T>::mutate_exists(proposer, |count| {
                let left = count.unwrap_or(0).saturating_sub(1);
                *count = if left == 0 { None } else { Some(left) };
            });
        }
    }
}

#[cfg(test)]
mod tests;
