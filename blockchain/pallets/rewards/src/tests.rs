use crate::{self as pallet_openinfra_rewards, *};
use frame_support::{
    assert_noop, assert_ok, construct_runtime, derive_impl, parameter_types,
    traits::{ConstU32, ConstU64, Everything},
    weights::Weight,
};
use sp_runtime::{BuildStorage, DispatchError};
use std::{cell::RefCell, collections::HashMap};

type AccountId = u64;
type BlockNumber = u64;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Rewards: pallet_openinfra_rewards,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = frame_system::mocking::MockBlock<Test>;
    type AccountId = AccountId;
    type BaseCallFilter = Everything;
}

// ---------------------------------------------------------------------------
// ADR-047 §4's settle_provider_reward fixtures (issue #231 slice 3)
// ---------------------------------------------------------------------------
//
// The four read-only seams the settlement reads, backed by in-memory
// stores the tests arrange directly (the same thread-local fixture pattern
// pallet-escrow's tests use for its inspector traits). The runtime's real
// bridges (blockchain/runtime/src/lib.rs's `Rewards*Bridge`) are exercised
// end to end by the runtime's own wiring tests; these fixtures pin the
// pallet's OWN logic -- every eligibility condition, the clip, the
// formula, and the once-per-lease guard.

const PROVIDER: AccountId = 2;
const CONSUMER: AccountId = 1;
const THIRD_PARTY: AccountId = 3;
const LEASE_ID: u64 = 7;

thread_local! {
    static LEASES: RefCell<HashMap<u64, LeaseView<AccountId>>> = RefCell::new(HashMap::new());
    static SCHEDULED: RefCell<HashMap<u64, (u32, u64, u64)>> = RefCell::new(HashMap::new());
    static CONFIRMED: RefCell<HashMap<u64, BlockNumber>> = RefCell::new(HashMap::new());
    static TERMINAL: RefCell<HashMap<u64, BlockNumber>> = RefCell::new(HashMap::new());
    static ESCROWS: RefCell<HashMap<u64, EscrowView<AccountId, BlockNumber>>> =
        RefCell::new(HashMap::new());
    static SCORES: RefCell<HashMap<AccountId, u32>> = RefCell::new(HashMap::new());
    static AVAILABILITY_BPS: RefCell<HashMap<AccountId, u16>> = RefCell::new(HashMap::new());
    /// Owner fix 2026-12-10 (PR #323 review): every seam read the fixture
    /// inspectors perform, counted live -- the weight test pins the success
    /// path's seam enumeration against the hand-written bound's R term, so
    /// a seam read added without bumping the bound fails the suite.
    static SEAM_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn reset_fixtures() {
    LEASES.with(|m| m.borrow_mut().clear());
    SCHEDULED.with(|m| m.borrow_mut().clear());
    CONFIRMED.with(|m| m.borrow_mut().clear());
    TERMINAL.with(|m| m.borrow_mut().clear());
    ESCROWS.with(|m| m.borrow_mut().clear());
    SCORES.with(|m| m.borrow_mut().clear());
    AVAILABILITY_BPS.with(|m| m.borrow_mut().clear());
    SEAM_READS.with(|c| c.set(0));
}

/// The seam reads the fixture inspectors have performed since the last
/// reset (see [`SEAM_READS`]).
fn seam_read_count() -> u64 {
    SEAM_READS.with(|c| c.get())
}

pub struct FixtureLeaseInspector;
impl LeaseInspector<AccountId> for FixtureLeaseInspector {
    fn lease(lease_id: u64) -> Option<LeaseView<AccountId>> {
        SEAM_READS.with(|c| c.set(c.get() + 1));
        LEASES.with(|m| m.borrow().get(&lease_id).copied())
    }
}

pub struct FixtureSchedulingInspector;
impl SchedulingInspector<BlockNumber> for FixtureSchedulingInspector {
    fn scheduled_resources(lease_id: u64) -> Option<(u32, u64, u64)> {
        SEAM_READS.with(|c| c.set(c.get() + 1));
        SCHEDULED.with(|m| m.borrow().get(&lease_id).copied())
    }
    fn deploy_confirmation(lease_id: u64) -> Option<BlockNumber> {
        SEAM_READS.with(|c| c.set(c.get() + 1));
        CONFIRMED.with(|m| m.borrow().get(&lease_id).copied())
    }
    fn terminal_block(lease_id: u64) -> Option<BlockNumber> {
        SEAM_READS.with(|c| c.set(c.get() + 1));
        TERMINAL.with(|m| m.borrow().get(&lease_id).copied())
    }
}

pub struct FixtureEscrowInspector;
impl EscrowInspector<AccountId, BlockNumber> for FixtureEscrowInspector {
    fn escrow(lease_id: u64) -> Option<EscrowView<AccountId, BlockNumber>> {
        SEAM_READS.with(|c| c.set(c.get() + 1));
        ESCROWS.with(|m| m.borrow().get(&lease_id).copied())
    }
}

pub struct FixtureReputationInspector;
impl ReputationInspector<AccountId> for FixtureReputationInspector {
    fn stored_score(provider: &AccountId) -> Option<u32> {
        SEAM_READS.with(|c| c.set(c.get() + 1));
        SCORES.with(|m| m.borrow().get(provider).copied())
    }
    fn availability_bps(provider: &AccountId) -> u16 {
        SEAM_READS.with(|c| c.set(c.get() + 1));
        AVAILABILITY_BPS.with(|m| m.borrow().get(provider).copied().unwrap_or(0))
    }
}

pub struct TestWeightInfo;
impl WeightInfo for TestWeightInfo {
    fn claim_reward() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn settle_provider_reward() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

parameter_types! {
    /// Amendment 1's dispute window for the settlement -- the runtime
    /// wires pallet-escrow's SAME constant; the mock pins a small one so
    /// the window tests advance few blocks.
    pub const DisputeWindow: BlockNumber = 10;
}

impl Config for Test {
    // The mock lifts both input bounds to u64::MAX so the formula's own
    // checked multiplication is reachable (a resource sum of u64::MAX times
    // a duration overflows). The bound-refusal tests below use zero values,
    // so they do not depend on the bound's size.
    type MaxResourceUnits = ConstU64<{ u64::MAX }>;
    type MaxDuration = ConstU64<{ u64::MAX }>;
    type MaxReputation = ConstU32<1_000>;
    type DisputeWindow = DisputeWindow;
    type LeaseInspector = FixtureLeaseInspector;
    type SchedulingInspector = FixtureSchedulingInspector;
    type EscrowInspector = FixtureEscrowInspector;
    type ReputationInspector = FixtureReputationInspector;
    type WeightInfo = TestWeightInfo;
}

fn new_test_ext() -> sp_io::TestExternalities {
    reset_fixtures();
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap()
        .into()
}

/// The fully eligible one-shot scenario every happy-path test starts
/// from: provider 2, tenant 1, scheduled (1000 cpu millicores + 100 ram
/// MB + 10 storage GB = 1110 resource units), confirmed at block 10,
/// terminal at block 110 (span 100), a `Completed` escrow funded by the
/// consumer (settled at block 200, dispute window 10 -- closed at any
/// block > 210), the provider scored at 500 with 100% availability.
/// Points at those inputs: 1110 * 100 * (1000+500) * 100 / 100_000 =
/// 166_500.
fn eligible_oneshot() {
    LEASES.with(|m| {
        m.borrow_mut().insert(
            LEASE_ID,
            LeaseView {
                provider: PROVIDER,
                consumer: CONSUMER,
                terminal: true,
            },
        );
    });
    SCHEDULED.with(|m| {
        m.borrow_mut().insert(LEASE_ID, (1_000, 100, 10));
    });
    CONFIRMED.with(|m| {
        m.borrow_mut().insert(LEASE_ID, 10);
    });
    TERMINAL.with(|m| {
        m.borrow_mut().insert(LEASE_ID, 110);
    });
    ESCROWS.with(|m| {
        m.borrow_mut().insert(
            LEASE_ID,
            EscrowView {
                payer: CONSUMER,
                provider: PROVIDER,
                state: EscrowStateView::Completed,
                settled_at: Some(200),
                charged_nonzero: true,
                streamed: false,
                last_period_end_block: None,
            },
        );
    });
    SCORES.with(|m| {
        m.borrow_mut().insert(PROVIDER, 500);
    });
    AVAILABILITY_BPS.with(|m| {
        m.borrow_mut().insert(PROVIDER, 10_000);
    });
    System::set_block_number(250);
}

#[test]
fn claim_clears_points_and_empty_claim_fails() {
    new_test_ext().execute_with(|| {
        RewardBalances::<Test>::insert(2, 1_500);
        assert_ok!(Rewards::claim_reward(RuntimeOrigin::signed(2)));
        assert_eq!(Rewards::reward_balance(2), 0);
        assert_noop!(
            Rewards::claim_reward(RuntimeOrigin::signed(2)),
            Error::<Test>::InsufficientPoints
        );
    });
}

// ---------------------------------------------------------------------
// settle_provider_reward: the happy path and §4's input table
// ---------------------------------------------------------------------

#[test]
fn settle_pays_the_lease_provider_and_emits_reward_settled() {
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        // The provider itself settles (the normal case).
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        assert_eq!(Rewards::reward_balance(PROVIDER), 166_500);
        assert_eq!(Rewards::processed_reward(LEASE_ID), Some(166_500));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Rewards(crate::Event::RewardSettled {
                    lease_id: LEASE_ID,
                    provider: PROVIDER,
                    points: 166_500,
                })
            )
        });
        assert!(
            found,
            "RewardSettled was not emitted with the expected fields"
        );
    });
}

#[test]
fn settle_reads_every_input_from_storage_not_from_the_caller() {
    // §4's required test 6, second clause: the call takes ONLY the
    // lease_id -- every input (provider, resource units, duration,
    // reputation, availability) comes from the four seams. Changing a
    // seam's stored value changes the points, with the same call shape.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        // Drop the provider's stored score: no multiplier (the neutral
        // 1.0x) instead of 1500/1000.
        SCORES.with(|m| {
            m.borrow_mut().remove(&PROVIDER);
        });
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        // 1110 * 100 * 1000 * 100 / 100_000 = 111_000.
        assert_eq!(Rewards::reward_balance(PROVIDER), 111_000);
    });
}

#[test]
fn settle_pins_the_arithmetic_inherited_from_calculate_reward() {
    // §4's required test 6, first clause: the arithmetic is the one the
    // removed calculate_reward used, kept exactly. The fixture below is
    // the same input set the root path was pinned to (1_110 units x 100
    // duration x reputation 500 x availability 100%), so the expected
    // points are the same 166_500 the old equivalence test asserted.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        assert_eq!(Rewards::processed_reward(LEASE_ID), Some(166_500));
        assert_eq!(Rewards::reward_balance(PROVIDER), 166_500);
    });
}

#[test]
fn settle_refuses_a_non_terminal_lease() {
    // §4's required test 6: a non-terminal lease is refused.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        LEASES.with(|m| {
            m.borrow_mut().get_mut(&LEASE_ID).unwrap().terminal = false;
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::LeaseNotTerminal
        );
        assert_eq!(Rewards::processed_reward(LEASE_ID), None);
    });
}

#[test]
fn settle_refuses_a_lease_without_deploy_confirmation() {
    // §4's required test 6: an unconfirmed lease is refused.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        CONFIRMED.with(|m| {
            m.borrow_mut().remove(&LEASE_ID);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::NotDeployConfirmed
        );
    });
}

#[test]
fn settle_refuses_a_second_call() {
    // §4's required test 6: once per lease (ProcessedLeases, the same
    // guard the removed calculate_reward used).
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::LeaseAlreadyRewarded
        );
        // The guard holds for a different caller too -- the points went
        // to the lease's provider once, full stop.
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(THIRD_PARTY), LEASE_ID),
            Error::<Test>::LeaseAlreadyRewarded
        );
        assert_eq!(Rewards::reward_balance(PROVIDER), 166_500);
    });
}

#[test]
fn settle_refuses_an_unknown_lease() {
    new_test_ext().execute_with(|| {
        System::set_block_number(250);
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), 999),
            Error::<Test>::LeaseNotFound
        );
    });
}

#[test]
fn settle_refuses_a_lease_with_no_recorded_terminal_block() {
    // The duration's end point: a terminal lease whose terminal block
    // was never recorded (terminalized before #252's hook existed) fails
    // closed.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        TERMINAL.with(|m| {
            m.borrow_mut().remove(&LEASE_ID);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::NoTerminalBlock
        );
    });
}

#[test]
fn settle_refuses_an_unsigned_origin() {
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::none(), LEASE_ID),
            DispatchError::BadOrigin
        );
    });
}

// ---------------------------------------------------------------------
// settle_provider_reward: §4's scope + Amendment 1's conditions
// ---------------------------------------------------------------------

#[test]
fn settle_refuses_a_custodial_lease_without_an_on_chain_resource_record() {
    // §4's required test 7: a custodial lease (created through the
    // bridge path, never scheduled through schedule_workload) carries no
    // on-chain resource record and is refused with a SPECIFIC error.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        SCHEDULED.with(|m| {
            m.borrow_mut().remove(&LEASE_ID);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::NotScheduledOnChain
        );
    });
}

#[test]
fn settle_refuses_a_custodial_consumer_lease() {
    // Amendment 1's required test 6: a lease with a custodial consumer
    // is refused. In the strongest form: the custodial account is BOTH
    // the lease's consumer AND the escrow's payer (every payment
    // condition holds), yet the lease was never scheduled through
    // schedule_workload -- the consumer of a custodial-path lease is the
    // bridge account that created it, and such a lease carries no
    // on-chain scheduling record (§4's scope rule: only tenant-signed
    // schedule_workload leases do). The refusal is the same specific
    // error §4's test 7 names.
    new_test_ext().execute_with(|| {
        const CUSTODIAL: AccountId = 50;
        eligible_oneshot();
        LEASES.with(|m| {
            m.borrow_mut().get_mut(&LEASE_ID).unwrap().consumer = CUSTODIAL;
        });
        ESCROWS.with(|m| {
            m.borrow_mut().get_mut(&LEASE_ID).unwrap().payer = CUSTODIAL;
        });
        SCHEDULED.with(|m| {
            m.borrow_mut().remove(&LEASE_ID);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(CUSTODIAL), LEASE_ID),
            Error::<Test>::NotScheduledOnChain
        );
    });
}

#[test]
fn settle_refuses_a_confirmed_lease_with_no_escrow() {
    // Amendment 1's required test 1.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            m.borrow_mut().remove(&LEASE_ID);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::EscrowNotFound
        );
    });
}

#[test]
fn settle_refuses_a_refunded_escrow() {
    // Amendment 1's required test 2: `Refunded` is never settled in the
    // provider's favour.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            m.borrow_mut().get_mut(&LEASE_ID).unwrap().state = EscrowStateView::Refunded;
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::EscrowNotSettledInProvidersFavour
        );
    });
}

#[test]
fn settle_refuses_an_escrow_still_funded_or_disputed() {
    // Amendment 1's conditions read together: a `Funded` escrow has not
    // settled, and a `Disputed` one waits for `resolve_dispute` -- both
    // fail the same "settled in the provider's favour" condition.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        for state in [EscrowStateView::Funded, EscrowStateView::Disputed] {
            ESCROWS.with(|m| {
                m.borrow_mut().get_mut(&LEASE_ID).unwrap().state = state;
            });
            assert_noop!(
                Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
                Error::<Test>::EscrowNotSettledInProvidersFavour
            );
        }
    });
}

#[test]
fn settle_refuses_settlement_inside_the_dispute_window_and_succeeds_after() {
    // Amendment 1's required test 3: `now > settled_at + DisputeWindow`
    // -- at the deadline itself the window is still open (the same
    // boundary `dispute_escrow` measures against), one block past it the
    // settlement succeeds.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        // settled_at 200 + window 10 = 210: at 210 the window is open.
        System::set_block_number(210);
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::DisputeWindowOpen
        );
        System::set_block_number(211);
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
    });
}

#[test]
fn settle_refuses_a_disputed_escrow_until_resolved_then_settles_by_outcome() {
    // Amendment 1's required test 4: settlement waits until the dispute
    // is resolved, then follows the outcome -- `PayProvider` (the state
    // moves to Completed) settles; `RefundPayer` (Refunded) never does.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        // Disputed, unresolved: refused.
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.state = EscrowStateView::Disputed;
            escrow.settled_at = None;
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::EscrowNotSettledInProvidersFavour
        );
        // Resolved PayProvider: the state is Completed, settled_at is
        // the resolution block; the window runs from THERE.
        System::set_block_number(300);
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.state = EscrowStateView::Completed;
            escrow.settled_at = Some(300);
        });
        System::set_block_number(305);
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::DisputeWindowOpen
        );
        System::set_block_number(311);
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
    });
}

#[test]
fn settle_refuses_an_escrow_whose_payer_is_not_the_consumer() {
    // Amendment 1's required test 5.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            m.borrow_mut().get_mut(&LEASE_ID).unwrap().payer = THIRD_PARTY;
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::PayerNotConsumer
        );
    });
}

#[test]
fn settle_refuses_an_escrow_for_a_different_provider() {
    // "Settled in the provider's favour", read strictly: the escrow's
    // payment must have reached the lease's provider -- an escrow naming
    // another provider paid an account other than the one the reward
    // would credit. Judgment call, named in the PR.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            m.borrow_mut().get_mut(&LEASE_ID).unwrap().provider = THIRD_PARTY;
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::EscrowProviderMismatch
        );
    });
}

// ---------------------------------------------------------------------
// settle_provider_reward: Amendment 2's decisions (tests 8-10)
// ---------------------------------------------------------------------

#[test]
fn settle_by_a_third_party_pays_the_lease_provider_not_the_caller() {
    // Amendment 2's required test 8: a NON-Agent third party settles,
    // and the points go to the lease's provider, not to the caller. The
    // caller here is an account with no role in the lease at all -- not
    // the provider, not the consumer.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(THIRD_PARTY),
            LEASE_ID
        ));
        assert_eq!(Rewards::reward_balance(PROVIDER), 166_500);
        assert_eq!(
            Rewards::reward_balance(THIRD_PARTY),
            0,
            "the caller earns nothing from settling someone else's lease"
        );
        assert_eq!(Rewards::reward_balance(CONSUMER), 0);
        // The event names the provider, not the caller.
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Rewards(crate::Event::RewardSettled {
                    lease_id: LEASE_ID,
                    provider: PROVIDER,
                    points: 166_500,
                })
            )
        });
        assert!(found);
    });
}

#[test]
fn settle_one_shot_completed_with_zero_charged_is_eligible_for_the_full_span() {
    // Amendment 2's required test 10, first half: a one-shot `Completed`
    // escrow with cumulative_charged = 0 is eligible and rewarded for §4's
    // FULL confirmed-to-terminal span -- the non-zero rule does not apply
    // to it ("Streaming only").
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            m.borrow_mut().get_mut(&LEASE_ID).unwrap().charged_nonzero = false;
        });
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        // The full span (100), not a clipped one: 166_500.
        assert_eq!(Rewards::reward_balance(PROVIDER), 166_500);
    });
}

#[test]
fn settle_refuses_a_streaming_escrow_with_zero_charged() {
    // Amendment 2's required test 10, second half: a STREAMING escrow
    // with cumulative_charged = 0 is refused.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.streamed = true;
            escrow.charged_nonzero = false;
            escrow.last_period_end_block = Some(60);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::NoChargedPeriods
        );
    });
}

#[test]
fn settle_clips_a_streaming_duration_to_the_block_anchor() {
    // Amendment 1's required test 7 + Amendment 2 §2: the streaming
    // duration's end point is clipped to `last_period_end_block`. Anchor
    // 60 between confirmation (10) and terminal (110): duration 50, not
    // 100. Points: 1110 * 50 * 1500 * 100 / 100_000 = 83_250.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.streamed = true;
            escrow.last_period_end_block = Some(60);
        });
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        assert_eq!(Rewards::reward_balance(PROVIDER), 83_250);
    });
}

#[test]
fn settle_clips_a_streaming_anchor_past_terminal_to_the_terminal_block() {
    // The clip is a MIN: an anchor after the terminal block (a period
    // accepted after the lease ended -- the metering-delay bound
    // Amendment 2 §2 names) clips to the terminal block, never beyond
    // §4's span.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.streamed = true;
            escrow.last_period_end_block = Some(500);
        });
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        // Full span (110 - 10 = 100): 166_500.
        assert_eq!(Rewards::reward_balance(PROVIDER), 166_500);
    });
}

#[test]
fn settle_refuses_a_streaming_anchor_at_or_before_the_confirmation() {
    // A clip endpoint at or before the deploy confirmation leaves no
    // rewardable span -- the duration bound refuses it.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.streamed = true;
            escrow.last_period_end_block = Some(10);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::InvalidDuration
        );
    });
}

#[test]
fn settle_refuses_a_streaming_escrow_without_an_anchor() {
    // Amendment 2 §2: "An escrow without the field is not eligible until
    // its next charge writes it" -- for a streaming escrow the missing
    // anchor (the migration left it unset: settled disputed or
    // unsettled) is a refusal, never a guess.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.streamed = true;
            escrow.last_period_end_block = None;
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::NoChargedPeriodBlock
        );
    });
}

#[test]
fn settle_accepts_a_degraded_streaming_escrow() {
    // Amendment 1: `Degraded` (the streaming cap-cutoff) counts as
    // settled in the provider's favour -- it is terminal and the payer's
    // funds ran out on verified usage, not on a fault finding.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        ESCROWS.with(|m| {
            let mut guard = m.borrow_mut();
            let escrow = guard.get_mut(&LEASE_ID).unwrap();
            escrow.state = EscrowStateView::Degraded;
            escrow.streamed = true;
            escrow.last_period_end_block = Some(60);
        });
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        assert_eq!(Rewards::reward_balance(PROVIDER), 83_250);
    });
}

#[test]
fn settle_refuses_a_zero_resource_commitment() {
    // The formula's existing guard, kept (§4: "the `ZeroReward` guard"):
    // a scheduling record committing nothing earns nothing.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        SCHEDULED.with(|m| {
            m.borrow_mut().insert(LEASE_ID, (0, 0, 0));
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::InvalidResourceUnits
        );
    });
}

#[test]
fn settle_refuses_a_zero_availability_score() {
    // The formula's existing behavior, kept: 0 bps availability -> 0
    // percent -> ZeroReward. A provider validator rounds scored at zero
    // earns nothing until its score recovers.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        AVAILABILITY_BPS.with(|m| {
            m.borrow_mut().insert(PROVIDER, 0);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::ZeroReward
        );
    });
}

#[test]
fn settle_refuses_a_reputation_above_the_configured_maximum() {
    // ADR-047 §4: a stored score above MaxReputation is refused before any
    // arithmetic runs. The fixture's MaxReputation is 1_000.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        SCORES.with(|m| {
            m.borrow_mut().insert(PROVIDER, 1_001);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::ReputationOutOfBounds
        );
    });
}

#[test]
fn settle_refuses_an_availability_above_one_hundred_percent() {
    // 10_100 bps is 101 percent after the bps -> percent division, so the
    // availability guard refuses it and the lease stays unsettled.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        AVAILABILITY_BPS.with(|m| {
            m.borrow_mut().insert(PROVIDER, 10_100);
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::AvailabilityOutOfBounds
        );
    });
}

#[test]
fn settle_refuses_a_formula_overflow_without_marking_the_lease() {
    // The first checked multiplication in the formula: a resource sum of
    // u64::MAX times a duration of 100 overflows u64. The scheduled ram
    // figure is chosen so the three-dimension sum lands exactly on u64::MAX
    // (cpu u32::MAX + ram + storage 10 = u64::MAX).
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        SCHEDULED.with(|m| {
            m.borrow_mut().insert(
                LEASE_ID,
                (u32::MAX, u64::MAX - u64::from(u32::MAX) - 10, 10),
            );
        });
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::ArithmeticOverflow
        );
        assert_eq!(Rewards::processed_reward(LEASE_ID), None);
        assert_eq!(Rewards::reward_balance(PROVIDER), 0);
    });
}

#[test]
fn settle_refuses_a_credit_that_overflows_the_provider_balance() {
    // The final checked addition onto the provider's existing balance. The
    // points are valid (166_500), so only the credit overflows; the lease
    // must stay unmarked and the balance untouched.
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        RewardBalances::<Test>::insert(PROVIDER, u64::MAX);
        assert_noop!(
            Rewards::settle_provider_reward(RuntimeOrigin::signed(PROVIDER), LEASE_ID),
            Error::<Test>::ArithmeticOverflow
        );
        assert_eq!(Rewards::processed_reward(LEASE_ID), None);
        assert_eq!(Rewards::reward_balance(PROVIDER), u64::MAX);
    });
}

// ---------------------------------------------------------------------
// Owner fix 2026-12-10 (PR #323 review): the hand-written weight bounds
// ---------------------------------------------------------------------
//
// The blocking point: `settle_provider_reward` is permissionless and reads
// ~ten storage entries before it can fail -- a zero weight lets invalid,
// nearly-free calls fill blocks. The bound lives in `WeightInfo for ()`
// (the shape the runtime wires): `RocksDbWeight::reads_writes(R, W)` + the
// repo's 10 µs hand-written base. These tests pin the arithmetic AND count
// the success path's seam reads live, so a read added without bumping R
// fails the suite (the seam enumeration below is the countable part; the
// pallet's own three reads -- ProcessedLeases, RewardBalances, the
// frame_system block number -- are documented in the constant's
// enumeration comment and pinned by the totals).

/// The bound itself: non-zero (the blocking point), and exactly the
/// audited `reads_writes(R, W)` + base term -- the arithmetic is pinned,
/// so changing R or W without re-deriving the bound fails here, and the
/// constants' pinned values force a conscious re-audit of the enumeration
/// in `WeightInfo`'s doc comment.
#[test]
fn settle_provider_reward_weight_is_a_nonzero_bound_pinned_to_the_audit() {
    let bound = <() as WeightInfo>::settle_provider_reward();
    assert!(
        bound.ref_time() > 0,
        "the permissionless settle call must carry a non-zero bound (PR #323 owner fix)"
    );
    let expected = frame_support::weights::constants::RocksDbWeight::get()
        .reads_writes(
            SETTLE_PROVIDER_REWARD_SUCCESS_READS,
            SETTLE_PROVIDER_REWARD_SUCCESS_WRITES,
        )
        .saturating_add(Weight::from_parts(BASE_REF_TIME, 0));
    assert_eq!(
        bound, expected,
        "the bound's arithmetic drifted from the audit"
    );
    // The pinned audit totals: 10 reads (the enumeration in WeightInfo's
    // doc comment), 3 writes. A change to either constant is a change to
    // the bound -- it must come with a re-audit of the enumeration.
    assert_eq!(SETTLE_PROVIDER_REWARD_SUCCESS_READS, 10);
    assert_eq!(SETTLE_PROVIDER_REWARD_SUCCESS_WRITES, 3);
}

/// The live half of the audit: a fully successful settle performs exactly
/// the seven seam reads the enumeration lists (lease, deploy confirmation,
/// terminal block, scheduled record, escrow, stored score, availability),
/// and the bound's R term covers those plus the pallet's own three reads.
/// A seam read added to the success path without bumping R fails this test.
#[test]
fn settle_success_path_performs_the_audited_seam_reads() {
    new_test_ext().execute_with(|| {
        eligible_oneshot();
        assert_ok!(Rewards::settle_provider_reward(
            RuntimeOrigin::signed(PROVIDER),
            LEASE_ID
        ));
        // The success path walked every seam exactly once -- the pinned
        // enumeration (7 seam reads).
        assert_eq!(
            seam_read_count(),
            7,
            "the success path's seam reads drifted from the audited enumeration"
        );
        // The bound covers the live-counted seams plus the pallet's own
        // three reads (ProcessedLeases contains_key, RewardBalances get,
        // the frame_system block number -- enumerated in the constant's
        // doc comment).
        assert_eq!(
            SETTLE_PROVIDER_REWARD_SUCCESS_READS,
            seam_read_count() + 3,
            "the bound's R term must equal the audited enumeration"
        );
    });
}

/// The same treatment for `claim_reward` (owner's optional item: it IS
/// `ensure_signed`) -- bound non-zero and pinned to its own audit (1 read,
/// 2 writes).
#[test]
fn claim_reward_weight_is_a_nonzero_bound_pinned_to_the_audit() {
    let bound = <() as WeightInfo>::claim_reward();
    assert!(
        bound.ref_time() > 0,
        "claim_reward is ensure_signed -- it carries a bound too (PR #323 owner fix)"
    );
    let expected = frame_support::weights::constants::RocksDbWeight::get()
        .reads_writes(CLAIM_REWARD_SUCCESS_READS, CLAIM_REWARD_SUCCESS_WRITES)
        .saturating_add(Weight::from_parts(BASE_REF_TIME, 0));
    assert_eq!(bound, expected);
    assert_eq!(CLAIM_REWARD_SUCCESS_READS, 1);
    assert_eq!(CLAIM_REWARD_SUCCESS_WRITES, 2);
}
