use crate::{
    self as pallet_governance, EndedProposal, EndedProposalCount, EndedProposals, EnsureGovernance,
    Error, Event, GovernanceOrigin, ProposalOutcome, ProposalStatus, Proposals, ValidatorSet,
};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types,
    traits::{ConstU32, EnsureOrigin},
    weights::Weight,
};
use sp_runtime::{traits::BadOrigin, BuildStorage, DispatchError};
use std::{cell::RefCell, collections::BTreeSet};

type Block = frame_system::mocking::MockBlock<Test>;

/// A tiny pallet whose only call is gated on [`EnsureGovernance`], so the
/// tests can prove an executed proposal really carries the governance
/// origin (and that `Root` does not).
#[frame_support::pallet]
pub mod probe {
    use frame_support::pallet_prelude::*;
    use frame_system::pallet_prelude::*;

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::config]
    pub trait Config: frame_system::Config {}

    #[pallet::storage]
    pub type Touched<T> = StorageValue<_, u32, ValueQuery>;

    #[pallet::call]
    impl<T: Config> Pallet<T>
    where
        OriginFor<T>:
            From<super::GovernanceOrigin> + Into<Result<super::GovernanceOrigin, OriginFor<T>>>,
    {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(1_000, 0))]
        pub fn governed_ping(origin: OriginFor<T>, value: u32) -> DispatchResult {
            super::EnsureGovernance::ensure_origin(origin)?;
            Touched::<T>::put(value);
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(1_000, 0))]
        pub fn root_only(origin: OriginFor<T>, value: u32) -> DispatchResult {
            ensure_root(origin)?;
            Touched::<T>::put(value);
            Ok(())
        }
    }
}

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Governance: pallet_governance,
        Probe: probe,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
}

impl probe::Config for Test {}

thread_local! {
    static ACTIVE: RefCell<BTreeSet<u64>> = const { RefCell::new(BTreeSet::new()) };
    static SUSPENDED: RefCell<BTreeSet<u64>> = const { RefCell::new(BTreeSet::new()) };
}

/// Only `root_only` is a named root call in the mock (ADR-049 §7 shape).
pub struct RootCalls;
impl frame_support::traits::Contains<RuntimeCall> for RootCalls {
    fn contains(call: &RuntimeCall) -> bool {
        matches!(
            call,
            RuntimeCall::Probe(probe::Call::root_only { value: 77 })
        )
    }
}

pub struct MockValidators;
impl ValidatorSet<u64> for MockValidators {
    fn is_active(who: &u64) -> bool {
        ACTIVE.with(|set| set.borrow().contains(who))
    }
    fn active() -> Vec<u64> {
        ACTIVE.with(|set| set.borrow().iter().copied().collect())
    }
    fn is_suspended(who: &u64) -> bool {
        SUSPENDED.with(|set| set.borrow().contains(who))
    }
}

parameter_types! {
    pub const VotingPeriod: u64 = 1_800;
    pub const ExecutionDelay: u64 = 14_400;
    pub const ExecutionWindow: u64 = 14_400;
    pub const MaxActiveProposalsPerValidator: u32 = 4;
    pub const MinActiveValidators: u32 = 3;
}

impl pallet_governance::Config for Test {
    type Proposal = RuntimeCall;
    type CallOrigin = RuntimeOrigin;
    type RootCalls = RootCalls;
    type Validators = MockValidators;
    type AdmissionOrigin = EnsureGovernance;
    type VotingPeriod = VotingPeriod;
    type ExecutionDelay = ExecutionDelay;
    type ExecutionWindow = ExecutionWindow;
    type MaxActiveProposalsPerValidator = MaxActiveProposalsPerValidator;
    type MinActiveValidators = MinActiveValidators;
    type MaxCallSize = ConstU32<1_024>;
    type MaxVotes = ConstU32<16>;
    type MaxEndedProposals = ConstU32<4>;
    type WeightInfo = ();
}

fn suspend(id: u64) {
    remove_validator(id);
    SUSPENDED.with(|set| {
        set.borrow_mut().insert(id);
    });
}

fn set_validators(ids: &[u64]) {
    SUSPENDED.with(|set| set.borrow_mut().clear());
    ACTIVE.with(|set| *set.borrow_mut() = ids.iter().copied().collect());
}

fn remove_validator(id: u64) {
    ACTIVE.with(|set| {
        set.borrow_mut().remove(&id);
    });
}

/// Admit `id` for every proposal, as the sitting validators once did.
fn admit(id: u64) {
    pallet_governance::Members::<Test>::insert(id, 0);
}

fn add_validator(id: u64) {
    ACTIVE.with(|set| {
        set.borrow_mut().insert(id);
    });
}

fn new_test_ext(validators: &[u64]) -> sp_io::TestExternalities {
    set_validators(validators);
    let mut ext: sp_io::TestExternalities = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap()
        .into();
    ext.execute_with(|| {
        System::set_block_number(1);
        validators.iter().copied().for_each(admit);
    });
    ext
}

fn ping(value: u32) -> Box<RuntimeCall> {
    Box::new(RuntimeCall::Probe(probe::Call::governed_ping { value }))
}

fn root_only(value: u32) -> Box<RuntimeCall> {
    Box::new(RuntimeCall::Probe(probe::Call::root_only { value }))
}

fn propose(who: u64, call: Box<RuntimeCall>) -> u32 {
    let id = pallet_governance::NextProposalId::<Test>::get();
    assert_ok!(Governance::propose(RuntimeOrigin::signed(who), call));
    id
}

fn vote_all(id: u32, voters: &[u64]) {
    for voter in voters {
        assert_ok!(Governance::vote(RuntimeOrigin::signed(*voter), id, true));
    }
}

fn bound() -> Weight {
    Weight::from_parts(1_000, 0)
}

fn events() -> Vec<Event<Test>> {
    System::events()
        .into_iter()
        .filter_map(|record| match record.event {
            RuntimeEvent::Governance(event) => Some(event),
            _ => None,
        })
        .collect()
}

/// Walk to the block an approved proposal becomes executable.
fn executable_at(id: u32) -> u64 {
    match Proposals::<Test>::get(id).unwrap().status {
        ProposalStatus::Approved { executable_at, .. } => executable_at,
        ProposalStatus::Voting => panic!("proposal {id} is not approved"),
    }
}

#[test]
fn only_active_validators_propose_and_vote() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(99), ping(1)),
            Error::<Test>::NotActiveValidator
        );
        assert_noop!(
            Governance::propose(RuntimeOrigin::root(), ping(1)),
            BadOrigin
        );
        let id = propose(1, ping(1));
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(99), id, true),
            Error::<Test>::NotActiveValidator
        );
        assert_noop!(Governance::vote(RuntimeOrigin::root(), id, true), BadOrigin);
    });
}

#[test]
fn proposing_emits_a_public_event_with_the_call_hash_only() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(7));
        let stored = Proposals::<Test>::get(id).unwrap();
        assert_eq!(stored.proposer, 1);
        assert_eq!(stored.status, ProposalStatus::Voting);
        assert_eq!(
            events(),
            vec![Event::Proposed {
                proposal_id: id,
                proposer: 1,
                call_hash: stored.call_hash
            }]
        );
    });
}

#[test]
fn two_thirds_threshold_is_exact_with_six_validators() {
    // 6 active: 4 approvals is exactly 2/3 (12 >= 12); 3 is just below (9 < 12).
    new_test_ext(&[1, 2, 3, 4, 5, 6]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2, 3]);
        assert_eq!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Voting
        );
        assert!(!events().iter().any(|e| matches!(e, Event::Approved { .. })));

        assert_ok!(Governance::vote(RuntimeOrigin::signed(4), id, true));
        assert!(matches!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Approved { .. }
        ));
        assert!(events()
            .iter()
            .any(|e| matches!(e, Event::Approved { proposal_id, .. } if *proposal_id == id)));
    });
}

#[test]
fn two_thirds_threshold_is_exact_with_five_validators() {
    // 5 active: 3 approvals is just below (9 < 10); 4 passes (12 >= 10).
    new_test_ext(&[1, 2, 3, 4, 5]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2, 3]);
        assert_eq!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Voting
        );
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(1), id, bound()),
            Error::<Test>::NotApproved
        );
        assert_ok!(Governance::vote(RuntimeOrigin::signed(4), id, true));
        assert!(matches!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Approved { .. }
        ));
    });
}

#[test]
fn rejections_never_approve_and_do_not_count() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        assert_ok!(Governance::vote(RuntimeOrigin::signed(1), id, true));
        assert_ok!(Governance::vote(RuntimeOrigin::signed(2), id, false));
        assert_ok!(Governance::vote(RuntimeOrigin::signed(3), id, false));
        assert_eq!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Voting
        );
    });
}

#[test]
fn a_validator_votes_once() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        assert_ok!(Governance::vote(RuntimeOrigin::signed(1), id, false));
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(1), id, true),
            Error::<Test>::AlreadyVoted
        );
    });
}

#[test]
fn votes_after_approval_are_refused() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2]);
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(3), id, true),
            Error::<Test>::NotVoting
        );
    });
}

#[test]
fn timelock_is_respected_to_the_block() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2]);
        let at = executable_at(id);
        assert_eq!(at, 1 + 14_400);

        System::set_block_number(at - 1);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(9), id, bound()),
            Error::<Test>::TimelockActive
        );

        System::set_block_number(at);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(9), id, bound()));
        assert!(Proposals::<Test>::get(id).is_none());
    });
}

#[test]
fn executed_call_carries_the_governance_origin_not_root() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        // A call gated on the governance origin runs ...
        let good = propose(1, ping(42));
        vote_all(good, &[1, 2]);
        System::set_block_number(executable_at(good));
        assert_ok!(Governance::execute(RuntimeOrigin::signed(9), good, bound()));
        assert_eq!(probe::Touched::<Test>::get(), 42);

        // ... while a Root-gated call (every origin the runtime has today)
        // is refused: stage A is inert. The proposal is still consumed and
        // the failure is public.
        let bad = propose(1, root_only(7));
        vote_all(bad, &[1, 2]);
        System::set_block_number(executable_at(bad));
        assert_ok!(Governance::execute(RuntimeOrigin::signed(9), bad, bound()));
        assert_eq!(probe::Touched::<Test>::get(), 42);
        assert!(Proposals::<Test>::get(bad).is_none());
        assert!(events().iter().any(|e| matches!(
            e,
            Event::Executed { proposal_id, result: Err(DispatchError::BadOrigin), .. }
                if *proposal_id == bad
        )));
    });
}

#[test]
fn root_does_not_satisfy_the_governance_origin() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        assert!(EnsureGovernance::try_origin(RuntimeOrigin::root()).is_err());
        assert!(EnsureGovernance::try_origin(RuntimeOrigin::signed(1)).is_err());
        assert!(
            EnsureGovernance::try_origin(RuntimeOrigin::from(GovernanceOrigin::Governance)).is_ok()
        );
    });
}

#[test]
fn call_weight_bound_must_cover_the_call() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2]);
        System::set_block_number(executable_at(id));
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(9), id, Weight::from_parts(1, 0)),
            Error::<Test>::WrongCallWeight
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(9), id, bound()));
    });
}

#[test]
fn at_most_four_active_proposals_per_validator() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let ids: Vec<u32> = (0..4).map(|i| propose(1, ping(i))).collect();
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(1), ping(9)),
            Error::<Test>::TooManyActiveProposals
        );
        // The cap is per proposer.
        let _ = propose(2, ping(9));

        // Executing one frees a slot.
        vote_all(ids[0], &[1, 2]);
        System::set_block_number(executable_at(ids[0]));
        assert_ok!(Governance::execute(
            RuntimeOrigin::signed(9),
            ids[0],
            bound()
        ));
        assert_ok!(Governance::propose(RuntimeOrigin::signed(1), ping(10)));
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(1), ping(11)),
            Error::<Test>::TooManyActiveProposals
        );

        // So does expiry (the three still-unvoted proposals lapse).
        System::set_block_number(1 + 14_400 + 1_800 + 1);
        assert_ok!(Governance::expire(RuntimeOrigin::signed(9), ids[1]));
        assert_ok!(Governance::propose(RuntimeOrigin::signed(1), ping(12)));
    });
}

#[test]
fn proposal_that_misses_its_voting_deadline_cannot_pass_or_run() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        assert_ok!(Governance::vote(RuntimeOrigin::signed(1), id, true));

        // Not expirable while voting is still open.
        System::set_block_number(1 + 1_799);
        assert_noop!(
            Governance::expire(RuntimeOrigin::signed(9), id),
            Error::<Test>::NotExpired
        );

        // At the deadline the vote that would have approved it is refused,
        // and it cannot be executed.
        System::set_block_number(1 + 1_800);
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(2), id, true),
            Error::<Test>::VotingClosed
        );
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(9), id, bound()),
            Error::<Test>::NotApproved
        );

        assert_ok!(Governance::expire(RuntimeOrigin::signed(9), id));
        assert!(Proposals::<Test>::get(id).is_none());
        assert!(pallet_governance::ActiveProposals::<Test>::get(1) == 0);
        assert_eq!(events().last(), Some(&Event::Expired { proposal_id: id }));
        assert_noop!(
            Governance::expire(RuntimeOrigin::signed(9), id),
            Error::<Test>::UnknownProposal
        );
    });
}

#[test]
fn approved_proposal_expires_after_its_execution_window() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2]);
        let at = executable_at(id);
        let window_end = at + 14_400;

        System::set_block_number(window_end - 1);
        assert_noop!(
            Governance::expire(RuntimeOrigin::signed(9), id),
            Error::<Test>::NotExpired
        );

        System::set_block_number(window_end);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(9), id, bound()),
            Error::<Test>::ExecutionWindowClosed
        );
        assert_ok!(Governance::expire(RuntimeOrigin::signed(9), id));
        assert!(Proposals::<Test>::get(id).is_none());
        assert_eq!(probe::Touched::<Test>::get(), 0);
    });
}

#[test]
fn a_validator_removed_mid_vote_stops_counting() {
    // 6 active, threshold 4. Validators 1-3 approve, then validator 3 leaves:
    // 2 approvals of 5 active is below 2/3 (6 < 10), so validator 4's approval
    // makes 3 of 5 (9 < 10): still short. Counting the removed vote would have
    // approved it at 4 of 6.
    new_test_ext(&[1, 2, 3, 4, 5, 6]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2, 3]);
        remove_validator(3);
        assert_ok!(Governance::vote(RuntimeOrigin::signed(4), id, true));
        assert_eq!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Voting
        );

        // A removed validator can no longer vote or propose ...
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(3), id, true),
            Error::<Test>::NotActiveValidator
        );
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(3), ping(2)),
            Error::<Test>::NotActiveValidator
        );
        // ... and one more genuine approval (4 of 5 >= 2/3) passes it.
        assert_ok!(Governance::vote(RuntimeOrigin::signed(5), id, true));
        assert!(matches!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Approved { .. }
        ));
    });
}

#[test]
fn threshold_is_rechecked_at_execution() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2]);
        System::set_block_number(executable_at(id));

        // A member admitted before the proposal comes back during the
        // timelock: 2 approvals of 4 is below 2/3, so the stale approval no
        // longer carries.
        admit(4);
        add_validator(4);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(9), id, bound()),
            Error::<Test>::ThresholdNoLongerMet
        );

        // An approving validator leaves: the remaining approvals fall short.
        remove_validator(4);
        remove_validator(2);
        for id in [5, 6] {
            admit(id);
            add_validator(id);
        }
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(9), id, bound()),
            Error::<Test>::ThresholdNoLongerMet
        );
    });
}

#[test]
fn governance_is_inert_below_the_bootstrap_floor() {
    new_test_ext(&[1, 2]).execute_with(|| {
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(1), ping(1)),
            Error::<Test>::BelowBootstrapFloor
        );

        // A proposal created above the floor cannot be voted or run once the
        // set drops below it.
        set_validators(&[1, 2, 3]);
        admit(3);
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2]);
        System::set_block_number(executable_at(id));
        remove_validator(3);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(9), id, bound()),
            Error::<Test>::BelowBootstrapFloor
        );
    });
}

#[test]
fn oversized_calls_are_refused() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let huge = Box::new(RuntimeCall::System(frame_system::Call::remark {
            remark: vec![0u8; 2_048],
        }));
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(1), huge),
            Error::<Test>::CallTooLarge
        );
    });
}

#[test]
fn unknown_proposals_are_refused() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(1), 0, true),
            Error::<Test>::UnknownProposal
        );
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(1), 0, bound()),
            Error::<Test>::UnknownProposal
        );
        assert_noop!(
            Governance::expire(RuntimeOrigin::signed(1), 0),
            Error::<Test>::UnknownProposal
        );
    });
}

#[test]
fn every_transition_emits_a_public_event() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(5));
        vote_all(id, &[1, 2]);
        let at = executable_at(id);
        System::set_block_number(at);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(9), id, bound()));

        let log = events();
        assert!(matches!(log[0], Event::Proposed { .. }));
        assert!(matches!(
            log[1],
            Event::VoteCast {
                voter: 1,
                approve: true,
                ..
            }
        ));
        assert!(matches!(
            log[2],
            Event::VoteCast {
                voter: 2,
                approve: true,
                ..
            }
        ));
        assert!(matches!(log[3], Event::Approved { .. }));
        assert!(matches!(log[4], Event::Executed { result: Ok(()), .. }));
        assert_eq!(log.len(), 5);
    });
}

#[test]
fn a_named_root_call_runs_as_root_and_only_that_exact_call() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        // The listed call (`root_only(77)`) is dispatched with Root.
        let listed = propose(1, root_only(77));
        vote_all(listed, &[1, 2]);
        System::set_block_number(executable_at(listed));
        assert_ok!(Governance::execute(
            RuntimeOrigin::signed(9),
            listed,
            bound()
        ));
        assert_eq!(probe::Touched::<Test>::get(), 77);
        assert!(events().iter().any(|e| matches!(
            e,
            Event::Executed { proposal_id, as_root: true, result: Ok(()), .. }
                if *proposal_id == listed
        )));

        // The same call with another argument is NOT listed: it runs with the
        // governance origin and `Root`-only logic refuses it.
        let other = propose(1, root_only(78));
        vote_all(other, &[1, 2]);
        System::set_block_number(executable_at(other));
        assert_ok!(Governance::execute(
            RuntimeOrigin::signed(9),
            other,
            bound()
        ));
        assert_eq!(probe::Touched::<Test>::get(), 77, "78 never ran");
        assert!(events().iter().any(|e| matches!(
            e,
            Event::Executed {
                proposal_id,
                as_root: false,
                result: Err(DispatchError::BadOrigin),
                ..
            } if *proposal_id == other
        )));
    });
}

// ---------------------------------------------------------------------
// ADR-049 Amendment 4: admission.
// ---------------------------------------------------------------------

use crate::Members;

fn admit_call(validator: u64) -> Box<RuntimeCall> {
    Box::new(RuntimeCall::Governance(crate::Call::admit_validator {
        validator,
    }))
}

/// Propose `call` as validator 1, pass it with 1 and 2, and execute it.
fn pass(call: Box<RuntimeCall>) {
    let id = propose(1, call);
    vote_all(id, &[1, 2]);
    System::set_block_number(executable_at(id));
    assert_ok!(Governance::execute(
        RuntimeOrigin::signed(9),
        id,
        Weight::from_parts(1_000_000_000, 100_000)
    ));
}

#[test]
fn bonding_alone_gives_no_say_in_governance() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        for newcomer in 4..=9 {
            add_validator(newcomer);
        }
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(4), ping(1)),
            Error::<Test>::NotAdmitted
        );
        let id = propose(1, ping(1));
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(4), id, true),
            Error::<Test>::NotAdmitted
        );
        // Nor do they dilute the threshold: 2 of the 3 members pass it.
        vote_all(id, &[1, 2]);
        assert!(matches!(
            Proposals::<Test>::get(id).unwrap().status,
            ProposalStatus::Approved { .. }
        ));
    });
}

#[test]
fn an_admitted_validator_votes_only_on_later_proposals() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        add_validator(4);
        let older = propose(2, ping(7));
        pass(admit_call(4));
        assert!(Members::<Test>::contains_key(4));

        System::set_block_number(2);
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(4), older, true),
            Error::<Test>::NotAdmitted
        );
        assert_eq!(Governance::electorate(older), vec![1, 2, 3]);

        let later = propose(1, ping(8));
        assert_eq!(Governance::electorate(later), vec![1, 2, 3, 4]);
        assert_ok!(Governance::vote(RuntimeOrigin::signed(4), later, true));
    });
}

#[test]
fn only_governance_admits_an_active_validator_once() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        add_validator(4);
        assert_noop!(
            Governance::admit_validator(RuntimeOrigin::root(), 4),
            BadOrigin
        );
        assert_noop!(
            Governance::admit_validator(RuntimeOrigin::signed(1), 4),
            BadOrigin
        );
        let governance = || RuntimeOrigin::from(GovernanceOrigin::Governance);
        assert_noop!(
            Governance::admit_validator(governance(), 99),
            Error::<Test>::NotActiveValidator
        );
        assert_noop!(
            Governance::admit_validator(governance(), 1),
            Error::<Test>::AlreadyAdmitted
        );
        assert_ok!(Governance::admit_validator(governance(), 4));
        assert_eq!(
            events().last(),
            Some(&Event::ValidatorAdmitted {
                validator: 4,
                first_proposal_id: 0
            })
        );
    });
}

#[test]
fn an_ended_membership_needs_a_new_admission() {
    new_test_ext(&[1, 2, 3, 4]).execute_with(|| {
        Governance::end_membership(&4);
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(4), ping(1)),
            Error::<Test>::NotAdmitted
        );
        assert!(events().contains(&Event::MembershipEnded { validator: 4 }));
    });
}

#[test]
fn genesis_names_the_first_members() {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_governance::GenesisConfig::<Test> {
        members: vec![1, 2, 3],
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    sp_io::TestExternalities::from(storage).execute_with(|| {
        set_validators(&[1, 2, 3, 4]);
        assert_eq!(Governance::electorate(0), vec![1, 2, 3]);
    });
}

#[test]
fn the_third_admitted_validator_cannot_leave() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        add_validator(4);
        // 4 is active but not admitted: it does not count, and may leave.
        assert!(Governance::may_leave(&4));
        assert!(!Governance::may_leave(&1));
        admit(4);
        assert!(Governance::may_leave(&1));
    });
    // Before the third admitted validator is active, none may leave either.
    new_test_ext(&[1, 2]).execute_with(|| {
        assert!(!Governance::may_leave(&1));
        assert!(Governance::may_leave(&3));
    });
}

fn execute(id: u32) -> frame_support::dispatch::DispatchResultWithPostInfo {
    Governance::execute(
        RuntimeOrigin::signed(9),
        id,
        Weight::from_parts(1_000_000_000, 100_000),
    )
}

fn is_approved(id: u32) -> bool {
    matches!(
        Proposals::<Test>::get(id).unwrap().status,
        ProposalStatus::Approved { .. }
    )
}

#[test]
fn a_suspended_member_can_neither_propose_nor_vote() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        suspend(3);
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(3), ping(2)),
            Error::<Test>::NotActiveValidator
        );
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(3), id, true),
            Error::<Test>::NotActiveValidator
        );
    });
}

#[test]
fn earlier_votes_of_a_suspended_member_stop_counting() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        // An open proposal: the suspended member's vote no longer counts.
        let open = propose(1, ping(1));
        vote_all(open, &[3]);
        // An approved one, still in its timelock.
        let approved = propose(1, ping(2));
        vote_all(approved, &[1, 3]);
        assert!(is_approved(approved));

        suspend(3);
        vote_all(open, &[1]);
        assert!(!is_approved(open), "one active approval of three counted");
        vote_all(open, &[2]);
        assert!(is_approved(open));

        System::set_block_number(executable_at(approved));
        assert_noop!(execute(approved), Error::<Test>::ThresholdNoLongerMet);
    });
}

#[test]
fn the_other_two_admit_a_replacement_then_remove_the_suspended_one() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let governance = || RuntimeOrigin::from(GovernanceOrigin::Governance);
        suspend(3);
        add_validator(4);
        assert_eq!(Governance::electorate_size(0, 2), 3);
        // Not while it still counts, and it may not leave by itself.
        assert_noop!(
            Governance::remove_member(governance(), 3),
            Error::<Test>::BelowBootstrapFloor
        );
        assert!(!Governance::may_leave(&3));

        pass(admit_call(4));
        assert!(Members::<Test>::contains_key(4));
        assert!(Governance::may_leave(&3));
        let remove = Box::new(RuntimeCall::Governance(crate::Call::remove_member {
            validator: 3,
        }));
        pass(remove);
        assert!(!Members::<Test>::contains_key(3));
        assert_eq!(Members::<Test>::count(), 3);
    });
}

#[test]
fn only_governance_removes_an_inactive_member() {
    new_test_ext(&[1, 2, 3, 4]).execute_with(|| {
        let governance = || RuntimeOrigin::from(GovernanceOrigin::Governance);
        assert_noop!(
            Governance::remove_member(governance(), 4),
            Error::<Test>::StillActive
        );
        suspend(4);
        assert_noop!(
            Governance::remove_member(RuntimeOrigin::root(), 4),
            BadOrigin
        );
        assert_noop!(
            Governance::remove_member(governance(), 9),
            Error::<Test>::NotAdmitted
        );
        assert_ok!(Governance::remove_member(governance(), 4));
    });
}

#[test]
fn two_suspended_of_three_halt_governance() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let id = propose(1, ping(1));
        let approved = propose(1, ping(2));
        vote_all(approved, &[1, 2]);
        suspend(2);
        suspend(3);
        // The count stays three: one validator is not a quorum of one.
        assert_eq!(Governance::electorate_size(id, 1), 3);
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(1), ping(3)),
            Error::<Test>::Halted
        );
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(1), id, true),
            Error::<Test>::Halted
        );
        System::set_block_number(executable_at(approved));
        assert_noop!(execute(approved), Error::<Test>::Halted);
    });
}

#[test]
fn suspensions_do_not_lower_the_approvals_needed() {
    // Four members need three approvals; two suspended leave two, which halts.
    new_test_ext(&[1, 2, 3, 4]).execute_with(|| {
        suspend(3);
        suspend(4);
        assert_noop!(
            Governance::propose(RuntimeOrigin::signed(1), ping(1)),
            Error::<Test>::Halted
        );
    });
}

fn upgrade_runtime() {
    use frame_support::traits::Hooks;
    // The order of `frame-executive`: the hook runs before the block number moves.
    Governance::on_runtime_upgrade();
    System::set_block_number(System::block_number() + 1);
}

#[test]
fn a_proposal_does_not_outlive_the_runtime_it_was_made_for() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let approved = propose(1, ping(1));
        vote_all(approved, &[1, 2]);
        assert!(is_approved(approved));
        // In the last block of the old runtime.
        System::set_block_number(System::block_number() + 1);
        let open = propose(1, ping(2));
        assert_noop!(
            Governance::expire(RuntimeOrigin::signed(9), approved),
            Error::<Test>::NotExpired
        );

        upgrade_runtime();
        System::set_block_number(executable_at(approved));
        assert_eq!(
            execute(approved).unwrap_err().error,
            Error::<Test>::RuntimeChanged.into()
        );
        assert_noop!(
            Governance::vote(RuntimeOrigin::signed(1), open, true),
            Error::<Test>::RuntimeChanged
        );
        assert_eq!(crate::ActiveProposals::<Test>::get(1), 2);
        for id in [approved, open] {
            assert_ok!(Governance::expire(RuntimeOrigin::signed(9), id));
        }
        assert_eq!(crate::ActiveProposals::<Test>::get(1), 0);
    });
}

#[test]
fn a_proposal_made_in_the_first_block_of_a_runtime_passes() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        upgrade_runtime();
        let id = propose(1, ping(1));
        vote_all(id, &[1, 2]);
        System::set_block_number(executable_at(id));
        assert_ok!(execute(id));
    });
}

/// Slot `slot` of the approved (`true`) or never approved half.
fn ended(approved: bool, slot: u32) -> Option<EndedProposal<u64, sp_core::H256>> {
    EndedProposals::<Test>::get((approved, slot))
}

#[test]
fn a_result_stays_readable_after_the_proposal_is_gone() {
    new_test_ext(&[1, 2, 3, 4]).execute_with(|| {
        // Governed call that succeeds, with one vote against.
        let ran = propose(1, ping(7));
        let hash = Proposals::<Test>::get(ran).unwrap().call_hash;
        vote_all(ran, &[1, 2]);
        assert_ok!(Governance::vote(RuntimeOrigin::signed(4), ran, false));
        vote_all(ran, &[3]);
        // The same as Root, a call that fails, and two that never pass.
        let as_root = propose(1, root_only(77));
        let failed = propose(1, root_only(5));
        vote_all(as_root, &[1, 2, 3]);
        vote_all(failed, &[1, 2, 3]);
        let refused = propose(2, ping(8));
        assert_ok!(Governance::vote(RuntimeOrigin::signed(1), refused, false));

        let at = executable_at(ran);
        System::set_block_number(at);
        for id in [ran, as_root, failed] {
            assert_ok!(execute(id));
            assert!(Proposals::<Test>::get(id).is_none());
        }
        assert_ok!(Governance::expire(RuntimeOrigin::signed(99), refused));

        assert_eq!(
            ended(true, 0),
            Some(EndedProposal {
                proposal_id: ran,
                call_index: [2, 0],
                call_hash: hash,
                outcome: ProposalOutcome::Executed { as_root: false },
                approvals: 3,
                rejections: 1,
                created_at: 1,
                ended_at: at,
            })
        );
        let second = ended(true, 1).unwrap();
        assert_eq!(second.proposal_id, as_root);
        assert_eq!(second.outcome, ProposalOutcome::Executed { as_root: true });
        assert_eq!(second.call_index, [2, 1]);
        assert_eq!(
            ended(true, 2).unwrap().outcome,
            ProposalOutcome::Failed {
                as_root: false,
                error: DispatchError::BadOrigin
            }
        );
        let last = ended(false, 0).unwrap();
        assert_eq!(last.proposal_id, refused);
        assert_eq!(last.outcome, ProposalOutcome::Expired);
        assert_eq!((last.approvals, last.rejections), (0, 1));
        assert_eq!(EndedProposalCount::<Test>::get(true), 3);
        assert_eq!(EndedProposalCount::<Test>::get(false), 1);
    });
}

#[test]
fn an_approval_nobody_executed_is_kept_with_the_approved_ones() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let missed = propose(1, ping(1));
        vote_all(missed, &[1, 2]);
        System::set_block_number(executable_at(missed) + ExecutionWindow::get());
        assert_ok!(Governance::expire(RuntimeOrigin::signed(1), missed));
        assert_eq!(ended(true, 0).unwrap().outcome, ProposalOutcome::Expired);
        assert!(ended(false, 0).is_none());
    });
}

#[test]
fn an_upgrade_leaves_its_proposals_marked_outdated() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let approved = propose(1, ping(1));
        let open = propose(1, ping(2));
        vote_all(approved, &[1, 2]);
        upgrade_runtime();
        for id in [approved, open] {
            assert_ok!(Governance::expire(RuntimeOrigin::signed(1), id));
        }
        for (half, id) in [(true, approved), (false, open)] {
            let kept = ended(half, 0).unwrap();
            assert_eq!(kept.proposal_id, id);
            assert_eq!(kept.outcome, ProposalOutcome::Outdated);
        }
    });
}

#[test]
fn the_oldest_result_goes_first_and_expired_proposals_push_out_no_decision() {
    new_test_ext(&[1, 2, 3]).execute_with(|| {
        let decided = propose(1, ping(1));
        vote_all(decided, &[1, 2]);
        System::set_block_number(executable_at(decided));
        assert_ok!(execute(decided));

        // One validator lets six of its own expire: the half holds four.
        for _ in 0..6 {
            let id = propose(3, ping(9));
            let now = System::block_number();
            System::set_block_number(now + VotingPeriod::get());
            assert_ok!(Governance::expire(RuntimeOrigin::signed(3), id));
        }
        let ids = |half| -> Vec<u32> {
            (0..4)
                .filter_map(|slot| ended(half, slot))
                .map(|kept| kept.proposal_id)
                .collect()
        };
        assert_eq!(ids(false), vec![5, 6, 3, 4]);
        assert_eq!(EndedProposalCount::<Test>::get(false), 6);
        assert_eq!(EndedProposals::<Test>::iter().count(), 5);
        assert_eq!(ids(true), vec![decided]);
    });
}
