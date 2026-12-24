use crate::{self as pallet_openinfra_lease, *};
use frame_support::{
    assert_noop, assert_ok, construct_runtime, derive_impl,
    traits::{ConstU64, Everything},
    weights::Weight,
};
use frame_system::EnsureSignedBy;
use sp_runtime::{BuildStorage, DispatchError, DispatchResult};

type AccountId = u64;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Lease: pallet_openinfra_lease,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = frame_system::mocking::MockBlock<Test>;
    type AccountId = AccountId;
    type BaseCallFilter = Everything;
}

pub struct EligibleProviders;
impl ProviderLookup<AccountId> for EligibleProviders {
    fn is_lease_eligible(provider: &AccountId) -> bool {
        *provider == 2
    }
}

// --- ADR-038 §4's terminal-transition hook seam (issue #252) --------------
//
// The fake implements OnLeaseTerminal over thread-local state, the same
// split pallet-scheduling's tests use for their seams: the lease-side
// logic under test is WHEN the hook fires (which transitions) and WHAT it
// passes (the record's provider and amounts); the real release/record
// semantics (saturating, first-write-wins) are mirrored here so the
// re-fire test exercises the real conventions, and are the real pallets'
// own job to verify in their own tests + the runtime's end-to-end test.

#[derive(Default)]
struct HookState {
    /// lease_id -> (provider, cpu, ram, storage): the scheduling records
    /// the seam reports through scheduled_reservation, seeded as if
    /// schedule_workload had run.
    reservations: std::collections::HashMap<u64, (u64, u32, u64, u64)>,
    /// provider -> committed, mirroring resource-market's saturating
    /// ledger: seeded as if reserve_capacity had charged it, drained by
    /// release_capacity.
    committed: std::collections::HashMap<u64, (u32, u64, u64)>,
    /// lease_id -> terminal block, first-write-wins (the real entry's
    /// convention).
    terminal_blocks: std::collections::HashMap<u64, u64>,
    /// Hook call counts, for fires / does-not-fire assertions.
    releases: usize,
    terminal_records: usize,
    /// ADR-045 §4 (issue #229 slice 2): the lease ids the seam's
    /// clear_delivery was called with -- the fake mirrors the real
    /// entry's unconditional-removal shape by simply recording the call
    /// (there is no DeliveryLocators map to mutate here; the real
    /// removal semantics are pallet-scheduling's own job to verify).
    delivery_clears: std::collections::HashSet<u64>,
    /// ADR-046 §3/§4 (issue #230): the lease ids the seam's
    /// release_scheduling was called with -- same record-the-call fake
    /// shape (the real deposit/pending semantics are
    /// pallet-scheduling's own job to verify).
    scheduling_releases: std::collections::HashSet<u64>,
    /// The lease ids `closed_unstarted` was called with, in order.
    closed_unstarted: Vec<u64>,
}

thread_local! {
    static HOOK_STATE: std::cell::RefCell<HookState> =
        std::cell::RefCell::new(HookState::default());
}

fn reset_hooks() {
    HOOK_STATE.with(|s| *s.borrow_mut() = HookState::default());
}

/// Seeds lease 7's scheduling record and the committed ledger as if
/// schedule_workload had reserved provider 2's capacity at 1_000/100/10.
fn seed_reservation() {
    HOOK_STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.reservations.insert(7, (2, 1_000, 100, 10));
        st.committed.insert(2, (1_000, 100, 10));
    });
}

pub struct FakeOnLeaseTerminal;
impl OnLeaseTerminal<AccountId, u64> for FakeOnLeaseTerminal {
    fn scheduled_reservation(lease_id: u64) -> Option<(AccountId, u32, u64, u64)> {
        HOOK_STATE.with(|s| s.borrow().reservations.get(&lease_id).copied())
    }
    fn release(provider: &AccountId, cpu: u32, ram: u64, storage: u64) {
        HOOK_STATE.with(|s| {
            let mut st = s.borrow_mut();
            st.releases += 1;
            // Saturating, mirroring resource-market's release_capacity.
            let entry = st.committed.entry(*provider).or_insert((0, 0, 0));
            entry.0 = entry.0.saturating_sub(cpu);
            entry.1 = entry.1.saturating_sub(ram);
            entry.2 = entry.2.saturating_sub(storage);
        });
    }
    fn record_terminal_block(lease_id: u64, at: u64) -> DispatchResult {
        HOOK_STATE.with(|s| {
            let mut st = s.borrow_mut();
            st.terminal_records += 1;
            // First-write-wins, mirroring record_terminal_lease_block.
            st.terminal_blocks.entry(lease_id).or_insert(at);
        });
        Ok(())
    }
    fn clear_delivery(lease_id: u64) {
        HOOK_STATE.with(|s| s.borrow_mut().delivery_clears.insert(lease_id));
    }
    fn release_scheduling(lease_id: u64) {
        HOOK_STATE.with(|s| s.borrow_mut().scheduling_releases.insert(lease_id));
    }
    fn closed_unstarted(lease_id: u64) {
        HOOK_STATE.with(|s| s.borrow_mut().closed_unstarted.push(lease_id));
    }
}

frame_support::ord_parameter_types! {
    pub const LeaseAuthority: AccountId = 99;
}

pub struct TestWeightInfo;
impl WeightInfo for TestWeightInfo {
    fn create_lease() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn activate_lease() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn expire_lease() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn dispute_lease() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn resolve_lease_dispute() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn request_completion() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn close_unstarted_lease() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

impl Config for Test {
    // Stands in for the runtime's governance origin: account 99 is the
    // "executed governance proposal"; root and every other signer are refused.
    type DisputeResolutionOrigin = EnsureSignedBy<LeaseAuthority, AccountId>;
    type ProviderLookup = EligibleProviders;
    type OnLeaseTerminal = FakeOnLeaseTerminal;
    type MaxDuration = ConstU64<100>;
    type UnstartedTimeout = ConstU64<8>;
    type WeightInfo = TestWeightInfo;
}

fn new_test_ext() -> sp_io::TestExternalities {
    let mut ext: sp_io::TestExternalities = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap()
        .into();
    ext.execute_with(|| System::set_block_number(10));
    ext
}

/// Drives a lease to `to` through the SIGNED calls of ADR-045 Amendment 2,
/// each from the account the ADR names (the provider activates, the
/// consumer stops or disputes, anyone expires, governance resolves). The
/// pre-amendment tests used one root-gated call for every transition; this
/// keeps their intent while every move now goes through its real
/// authorization.
fn set_state(lease_id: u64, to: LeaseState) -> DispatchResult {
    let lease = Lease::leases(lease_id).ok_or(Error::<Test>::LeaseNotFound)?;
    match (lease.state, to) {
        (_, LeaseState::Active) => {
            Lease::activate_lease(RuntimeOrigin::signed(lease.provider), lease_id)
        }
        (_, LeaseState::Expired) => Lease::expire_lease(RuntimeOrigin::signed(50), lease_id),
        (_, LeaseState::Disputed) => {
            Lease::dispute_lease(RuntimeOrigin::signed(lease.consumer), lease_id, [9; 32])
        }
        (LeaseState::Disputed, LeaseState::Completed) => {
            Lease::resolve_lease_dispute(RuntimeOrigin::signed(LeaseAuthority::get()), lease_id)
        }
        (_, LeaseState::Completed) => {
            Lease::request_completion(RuntimeOrigin::signed(lease.consumer), lease_id)
        }
        (_, LeaseState::Created) => Err(Error::<Test>::InvalidStateTransition.into()),
    }
}

fn create() {
    assert_ok!(Lease::create_lease(
        RuntimeOrigin::signed(1),
        7,
        2,
        [3; 32],
        20
    ));
}

#[test]
fn creates_a_bounded_unique_lease() {
    new_test_ext().execute_with(|| {
        create();
        let lease = Lease::leases(7).unwrap();
        assert_eq!(lease.start, 10);
        assert_eq!(lease.end, 30);
        assert_eq!(lease.state, LeaseState::Created);
        assert_noop!(
            Lease::create_lease(RuntimeOrigin::signed(1), 7, 2, [3; 32], 20),
            Error::<Test>::LeaseAlreadyExists
        );
    });
}

#[test]
fn ids_of_the_scheduler_range_are_refused() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Lease::create_lease(
                RuntimeOrigin::signed(1),
                crate::RESERVED_ID_BASE,
                2,
                [3; 32],
                20
            ),
            Error::<Test>::LeaseIdReserved
        );
        assert_ok!(Lease::create_lease(
            RuntimeOrigin::signed(1),
            crate::RESERVED_ID_BASE - 1,
            2,
            [3; 32],
            20
        ));
    });
}

#[test]
fn rejects_invalid_provider_and_duration() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Lease::create_lease(RuntimeOrigin::signed(1), 1, 3, [0; 32], 1),
            Error::<Test>::ProviderNotEligible
        );
        assert_noop!(
            Lease::create_lease(RuntimeOrigin::signed(1), 1, 2, [0; 32], 0),
            Error::<Test>::ZeroDuration
        );
        assert_noop!(
            Lease::create_lease(RuntimeOrigin::signed(1), 1, 2, [0; 32], 101),
            Error::<Test>::DurationTooLong
        );
    });
}

#[test]
fn state_changes_are_authorized_and_follow_the_state_machine() {
    new_test_ext().execute_with(|| {
        create();
        // Created -> Completed is not an edge.
        assert_noop!(
            Lease::request_completion(RuntimeOrigin::signed(1), 7),
            Error::<Test>::InvalidStateTransition
        );
        assert_ok!(Lease::activate_lease(RuntimeOrigin::signed(2), 7));
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Active);
        System::assert_last_event(RuntimeEvent::Lease(crate::Event::LeaseStateChanged {
            lease_id: 7,
            old_state: LeaseState::Created,
            new_state: LeaseState::Active,
        }));
        // Before `end` nobody can expire it.
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::signed(50), 7),
            Error::<Test>::LeaseNotYetExpired
        );
        System::set_block_number(30);
        assert_ok!(Lease::expire_lease(RuntimeOrigin::signed(50), 7));
        // Terminal: no way back to Active, and a replay is refused.
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(2), 7),
            Error::<Test>::InvalidStateTransition
        );
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::signed(50), 7),
            Error::<Test>::InvalidStateTransition
        );
    });
}

// ---------------------------------------------------------------------
// ADR-045 Amendment 2's required tests 1-5: the signed lifecycle
// ---------------------------------------------------------------------

#[test]
fn only_the_provider_activates_and_only_a_created_lease_before_its_end() {
    new_test_ext().execute_with(|| {
        create();
        // The consumer, a third party and root are all refused.
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(1), 7),
            Error::<Test>::NotTheProvider
        );
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(50), 7),
            Error::<Test>::NotTheProvider
        );
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::root(), 7),
            DispatchError::BadOrigin
        );
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(2), 404),
            Error::<Test>::LeaseNotFound
        );
        assert_ok!(Lease::activate_lease(RuntimeOrigin::signed(2), 7));
        // Not Created any more.
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(2), 7),
            Error::<Test>::InvalidStateTransition
        );

        // At or after `end` a Created lease can no longer start.
        assert_ok!(Lease::create_lease(
            RuntimeOrigin::signed(1),
            8,
            2,
            [3; 32],
            5
        ));
        System::set_block_number(15);
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(2), 8),
            Error::<Test>::LeaseEnded
        );
        System::set_block_number(16);
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(2), 8),
            Error::<Test>::LeaseEnded
        );
    });
}

#[test]
fn anyone_expires_an_active_lease_after_its_end_and_the_hook_fires_once() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        // A Created lease is not expirable even past its end.
        System::set_block_number(30);
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::signed(50), 7),
            Error::<Test>::InvalidStateTransition
        );
        System::set_block_number(11);
        assert_ok!(Lease::activate_lease(RuntimeOrigin::signed(2), 7));
        System::set_block_number(29);
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::signed(50), 7),
            Error::<Test>::LeaseNotYetExpired
        );
        // Signed only: root and unsigned are refused.
        System::set_block_number(30);
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::root(), 7),
            DispatchError::BadOrigin
        );
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::none(), 7),
            DispatchError::BadOrigin
        );
        // An unrelated account does it.
        assert_ok!(Lease::expire_lease(RuntimeOrigin::signed(50), 7));
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Expired);
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 1);
            assert_eq!(st.terminal_blocks.get(&7), Some(&30));
            assert_eq!(st.terminal_records, 1);
        });
        // A replay is refused (strict transition), the hook does not re-fire.
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::signed(50), 7),
            Error::<Test>::InvalidStateTransition
        );
        HOOK_STATE.with(|s| assert_eq!(s.borrow().releases, 1));
    });
}

#[test]
fn only_the_consumer_disputes_an_active_lease_and_the_reason_hash_is_emitted() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        // A Created lease cannot be disputed.
        assert_noop!(
            Lease::dispute_lease(RuntimeOrigin::signed(1), 7, [9; 32]),
            Error::<Test>::InvalidStateTransition
        );
        assert_ok!(Lease::activate_lease(RuntimeOrigin::signed(2), 7));
        // The provider, a third party and root are refused.
        assert_noop!(
            Lease::dispute_lease(RuntimeOrigin::signed(2), 7, [9; 32]),
            Error::<Test>::NotTheConsumer
        );
        assert_noop!(
            Lease::dispute_lease(RuntimeOrigin::signed(50), 7, [9; 32]),
            Error::<Test>::NotTheConsumer
        );
        assert_noop!(
            Lease::dispute_lease(RuntimeOrigin::root(), 7, [9; 32]),
            DispatchError::BadOrigin
        );
        assert_ok!(Lease::dispute_lease(RuntimeOrigin::signed(1), 7, [9; 32]));
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Disputed);
        System::assert_has_event(RuntimeEvent::Lease(crate::Event::LeaseDisputed {
            lease_id: 7,
            reason_hash: [9; 32],
        }));
        System::assert_has_event(RuntimeEvent::Lease(crate::Event::LeaseStateChanged {
            lease_id: 7,
            old_state: LeaseState::Active,
            new_state: LeaseState::Disputed,
        }));
        // Disputed is not terminal: the hook did not fire.
        HOOK_STATE.with(|s| assert_eq!(s.borrow().releases, 0));
        // A second dispute is refused.
        assert_noop!(
            Lease::dispute_lease(RuntimeOrigin::signed(1), 7, [9; 32]),
            Error::<Test>::InvalidStateTransition
        );
    });
}

/// A dispute flag nobody adjudicates ends with the lease's term.
#[test]
fn anyone_expires_a_disputed_lease_once_its_end_is_reached() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(set_state(7, LeaseState::Active));
        assert_ok!(set_state(7, LeaseState::Disputed));
        System::set_block_number(29);
        assert_noop!(
            Lease::expire_lease(RuntimeOrigin::signed(50), 7),
            Error::<Test>::LeaseNotYetExpired
        );
        System::set_block_number(30);
        assert_ok!(Lease::expire_lease(RuntimeOrigin::signed(50), 7));
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Expired);
        HOOK_STATE.with(|s| assert_eq!(s.borrow().releases, 1));
    });
}

/// The escrow's closing completes an Active lease once, and leaves every
/// other state as it is.
#[test]
fn a_closing_completes_only_an_active_lease() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        // No lease: nothing happens.
        Lease::complete_on_closing(7);
        create();
        seed_reservation();
        Lease::complete_on_closing(7);
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Created);
        assert_ok!(set_state(7, LeaseState::Active));
        assert_ok!(set_state(7, LeaseState::Disputed));
        Lease::complete_on_closing(7);
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Disputed);
        HOOK_STATE.with(|s| assert_eq!(s.borrow().releases, 0));
    });
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(set_state(7, LeaseState::Active));
        Lease::complete_on_closing(7);
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Completed);
        Lease::complete_on_closing(7);
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 1);
            assert_eq!(st.terminal_records, 1);
        });
    });
}

#[test]
fn only_the_dispute_resolution_origin_leaves_disputed() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(Lease::activate_lease(RuntimeOrigin::signed(2), 7));
        // Not Disputed yet: even the resolution origin is refused.
        assert_noop!(
            Lease::resolve_lease_dispute(RuntimeOrigin::signed(LeaseAuthority::get()), 7),
            Error::<Test>::InvalidStateTransition
        );
        assert_ok!(Lease::dispute_lease(RuntimeOrigin::signed(1), 7, [9; 32]));
        // Neither party, a third party nor root can resolve it.
        for who in [1u64, 2, 50] {
            assert_noop!(
                Lease::resolve_lease_dispute(RuntimeOrigin::signed(who), 7),
                DispatchError::BadOrigin
            );
        }
        assert_noop!(
            Lease::resolve_lease_dispute(RuntimeOrigin::root(), 7),
            DispatchError::BadOrigin
        );
        assert_ok!(Lease::resolve_lease_dispute(
            RuntimeOrigin::signed(LeaseAuthority::get()),
            7
        ));
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Completed);
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 1, "terminal effects exactly once");
            assert_eq!(st.terminal_records, 1);
        });
        assert_noop!(
            Lease::resolve_lease_dispute(RuntimeOrigin::signed(LeaseAuthority::get()), 7),
            Error::<Test>::InvalidStateTransition
        );
    });
}

#[test]
fn checked_end_rejects_overflow() {
    new_test_ext().execute_with(|| {
        System::set_block_number(u64::MAX - 5);
        assert_noop!(
            Lease::create_lease(RuntimeOrigin::signed(1), 1, 2, [0; 32], 10),
            Error::<Test>::EndBlockOverflow
        );
    });
}

// --- ADR-038 §4's terminal-transition hook (issue #252) -------------------

/// ADR-038 §4's hook fires on EVERY transition into a terminal state --
/// Active -> Completed, Active -> Expired, and Disputed -> Completed (the
/// third terminal path PR #264's review O-1 added; without it that arm
/// leaks capacity and records no terminal block) -- releasing exactly the
/// scheduling record's amounts against the record's provider, recording
/// the transition's block (ADR-047 §4), and removing the lease's ADR-045
/// §4 delivery locators (issue #229 slice 2).
#[test]
fn each_terminal_transition_releases_the_record_and_records_the_block() {
    // Act 1 -- Active -> Completed.
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(set_state(7, LeaseState::Active));
        System::set_block_number(30);
        assert_ok!(set_state(7, LeaseState::Completed));
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 1, "the hook released once");
            assert_eq!(
                st.committed.get(&2),
                Some(&(0, 0, 0)),
                "exactly the record's amounts (1_000/100/10) were released"
            );
            assert_eq!(st.terminal_records, 1);
            assert_eq!(
                st.terminal_blocks.get(&7),
                Some(&30),
                "the recorded block is the transition's block"
            );
            assert!(
                st.delivery_clears.contains(&7),
                "ADR-045 §4: the terminal transition removed the delivery locators"
            );
        });
    });

    // Act 2 -- Active -> Expired (the end-block precondition aside, the
    // same fire-and-release shape).
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(set_state(7, LeaseState::Active));
        System::set_block_number(30);
        assert_ok!(set_state(7, LeaseState::Expired));
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 1);
            assert_eq!(st.committed.get(&2), Some(&(0, 0, 0)));
            assert_eq!(st.terminal_blocks.get(&7), Some(&30));
            assert!(st.delivery_clears.contains(&7));
        });
    });

    // Act 3 -- Disputed -> Completed: the third terminal path. Active ->
    // Disputed is NOT terminal (it fires nothing), the exit to Completed
    // is.
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(set_state(7, LeaseState::Active));
        assert_ok!(set_state(7, LeaseState::Disputed));
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 0, "Active -> Disputed is not terminal");
            assert_eq!(st.terminal_records, 0);
            assert!(
                st.delivery_clears.is_empty(),
                "Active -> Disputed is not terminal: the locators stay"
            );
        });
        System::set_block_number(42);
        assert_ok!(set_state(7, LeaseState::Completed));
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 1, "Disputed -> Completed fires the hook");
            assert_eq!(st.committed.get(&2), Some(&(0, 0, 0)));
            assert_eq!(st.terminal_blocks.get(&7), Some(&42));
            assert!(st.delivery_clears.contains(&7));
        });
    });
}

/// The hook is keyed on the new state being terminal: the table's two
/// non-terminal transitions (Created -> Active, Active -> Disputed) fire
/// nothing and leave the committed ledger untouched.
#[test]
fn non_terminal_transitions_do_not_fire_the_hook() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(set_state(7, LeaseState::Active));
        assert_ok!(set_state(7, LeaseState::Disputed));
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 0);
            assert_eq!(st.terminal_records, 0);
            assert!(st.terminal_blocks.is_empty());
            assert!(st.delivery_clears.is_empty());
            assert_eq!(
                st.committed.get(&2),
                Some(&(1_000, 100, 10)),
                "the committed ledger is untouched"
            );
        });
    });
}

/// Completed/Expired reached from a state the table does not allow
/// (Created, or Disputed -> Expired before the lease's end) is rejected and
/// fires nothing -- the hook is an effect of a validated transition, never a
/// path of its own.
#[test]
fn transitions_into_terminal_states_from_other_states_are_rejected_without_firing() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        // Created -> Completed / Expired: not in the table.
        assert_noop!(
            set_state(7, LeaseState::Completed),
            Error::<Test>::InvalidStateTransition
        );
        assert_noop!(
            set_state(7, LeaseState::Expired),
            Error::<Test>::InvalidStateTransition
        );
        // Before its end, a Disputed lease does not expire.
        assert_ok!(set_state(7, LeaseState::Active));
        assert_ok!(set_state(7, LeaseState::Disputed));
        assert_noop!(
            set_state(7, LeaseState::Expired),
            Error::<Test>::LeaseNotYetExpired
        );
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 0);
            assert_eq!(st.terminal_records, 0);
            assert!(st.terminal_blocks.is_empty());
            assert!(st.delivery_clears.is_empty());
        });
        assert_eq!(
            Lease::leases(7).unwrap().state,
            LeaseState::Disputed,
            "the lease is still Disputed, not terminal"
        );
    });
}

/// The documented lease-sans-record decision (issue #252): a lease with
/// no scheduling record (never went through schedule_workload -- e.g. a
/// direct create_lease) had no on-chain capacity committed for it
/// (reserve_capacity only runs inside schedule_workload), so the hook's
/// release is a NO-OP -- and crucially no panic. The terminal block is
/// still recorded: it is a property of the lease, not of the scheduling
/// path (ADR-047 §4), the entry is first-write-wins and infallible, and
/// the write is inert-but-uniform for leases no settlement will ever
/// read. The ADR-045 §4 locator removal (issue #229 slice 2) is uniform
/// the same way: the entry runs for the record-less lease too (a
/// documented no-op -- there are no locators to remove), keeping the
/// hook branch-free.
#[test]
fn a_lease_without_a_scheduling_record_releases_nothing_but_still_records_the_terminal_block() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create(); // no reservation seeded
        assert_ok!(set_state(7, LeaseState::Active));
        System::set_block_number(30);
        assert_ok!(set_state(7, LeaseState::Completed));
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 0, "no record: nothing to release");
            assert!(st.committed.is_empty(), "no release touched the ledger");
            assert_eq!(st.terminal_records, 1);
            assert_eq!(
                st.terminal_blocks.get(&7),
                Some(&30),
                "the terminal block is recorded regardless"
            );
            assert!(
                st.delivery_clears.contains(&7),
                "the locator removal runs uniformly (a no-op without locators)"
            );
        });
    });
}

/// Double-fire safety: the transition table has no exit from a terminal
/// state, so the hook cannot re-fire through update_lease_state -- but
/// both effects are individually idempotent, so even a direct re-fire of
/// the entry (a replayed effect, a future caller) cannot corrupt the
/// ledger or move a recorded block: the saturating release keeps
/// Committed at zero, the terminal block keeps the FIRST record.
#[test]
fn a_refired_hook_is_safe_saturating_release_and_first_write_wins() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create();
        seed_reservation();
        assert_ok!(set_state(7, LeaseState::Active));
        System::set_block_number(30);
        assert_ok!(set_state(7, LeaseState::Completed));
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.committed.get(&2), Some(&(0, 0, 0)));
            assert_eq!(st.terminal_blocks.get(&7), Some(&30));
        });
        // Re-fire at a LATER block.
        System::set_block_number(77);
        Lease::apply_terminal_effects(7);
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 2, "the release entry ran again");
            assert_eq!(
                st.committed.get(&2),
                Some(&(0, 0, 0)),
                "saturating: no negative drift, no panic"
            );
            assert_eq!(
                st.terminal_blocks.get(&7),
                Some(&30),
                "first-write-wins: 30 kept, 77 ignored"
            );
        });
    });
}

// ---------------------------------------------------------------------
// ADR-045 §5 (issue #229 slice 1): request_completion -- the
// consumer-signed stop
// ---------------------------------------------------------------------

/// Creates lease 7 (consumer 1, provider 2) and moves it to Active
/// through the root-gated path -- the state a running tenant-signed
/// workload is in when its tenant stops it.
fn create_and_activate() {
    create();
    assert_ok!(set_state(7, LeaseState::Active));
}

#[test]
fn the_consumer_stops_its_own_active_lease_and_the_hook_fires() {
    reset_hooks();
    new_test_ext().execute_with(|| {
        create_and_activate();
        seed_reservation();

        // ADR-045 §5: the consumer (account 1 -- the signer of the
        // schedule_workload that created the lease) completes it.
        assert_ok!(Lease::request_completion(RuntimeOrigin::signed(1), 7));

        let lease = Lease::leases(7).unwrap();
        assert_eq!(lease.state, LeaseState::Completed);
        System::assert_last_event(RuntimeEvent::Lease(crate::Event::LeaseStateChanged {
            lease_id: 7,
            old_state: LeaseState::Active,
            new_state: LeaseState::Completed,
        }));

        // The SAME terminal arm every transition into Completed runs: issue #252's
        // hook fired once -- capacity released, terminal block recorded,
        // ADR-045 §4 delivery locators removed (issue #229 slice 2).
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.releases, 1, "the hook released exactly once");
            assert_eq!(st.committed.get(&2), Some(&(0, 0, 0)));
            assert_eq!(st.terminal_blocks.get(&7), Some(&10));
            assert_eq!(st.terminal_records, 1);
            assert!(st.delivery_clears.contains(&7));
        });
    });
}

#[test]
fn request_completion_by_anyone_else_is_rejected() {
    // ADR-045's stop authority, test 8: "request_completion by anyone
    // other than the consumer is rejected" -- the provider itself
    // (account 2), an unrelated account, and the root origin all fail.
    new_test_ext().execute_with(|| {
        create_and_activate();

        assert_noop!(
            Lease::request_completion(RuntimeOrigin::signed(2), 7),
            Error::<Test>::NotTheConsumer
        );
        assert_noop!(
            Lease::request_completion(RuntimeOrigin::signed(50), 7),
            Error::<Test>::NotTheConsumer
        );
        // The root origin is NOT a bypass: this call is consumer-signed
        // by design (a custodial lease's consumer is the bridge account) --
        // ensure_signed refuses it before the consumer check even runs.
        assert_noop!(
            Lease::request_completion(RuntimeOrigin::root(), 7),
            DispatchError::BadOrigin
        );
        assert_eq!(Lease::leases(7).unwrap().state, LeaseState::Active);
    });
}

#[test]
fn request_completion_takes_a_started_lease_once() {
    new_test_ext().execute_with(|| {
        // A Created lease has not started: ADR-045 §5 moves an ACTIVE
        // lease; the un-started path is ADR-038's abandon.
        create();
        assert_noop!(
            Lease::request_completion(RuntimeOrigin::signed(1), 7),
            Error::<Test>::InvalidStateTransition
        );

        // Active -> Completed, then a SECOND call: strict transition,
        // no replay-Ok (judgment call, named in the PR -- the terminal
        // effects already ran; a second "completion" would be a lie the
        // event history would carry).
        assert_ok!(set_state(7, LeaseState::Active));
        assert_ok!(Lease::request_completion(RuntimeOrigin::signed(1), 7));
        assert_noop!(
            Lease::request_completion(RuntimeOrigin::signed(1), 7),
            Error::<Test>::InvalidStateTransition
        );

        // A Disputed lease: a separate one (7 is terminal now),
        // Active -> Disputed. The consumer gives up its dispute and stops.
        assert_ok!(Lease::create_lease(
            RuntimeOrigin::signed(1),
            8,
            2,
            [3; 32],
            20
        ));
        assert_ok!(set_state(8, LeaseState::Active));
        assert_ok!(set_state(8, LeaseState::Disputed));
        assert_noop!(
            Lease::request_completion(RuntimeOrigin::signed(2), 8),
            Error::<Test>::NotTheConsumer
        );
        assert_ok!(Lease::request_completion(RuntimeOrigin::signed(1), 8));
        assert_eq!(Lease::leases(8).unwrap().state, LeaseState::Completed);

        // Unknown lease: LeaseNotFound (the consumer check needs the
        // record -- absence fails first).
        assert_noop!(
            Lease::request_completion(RuntimeOrigin::signed(1), 404),
            Error::<Test>::LeaseNotFound
        );
    });
}

#[test]
fn an_unstarted_lease_closes_for_its_consumer_at_once_and_for_anyone_later() {
    new_test_ext().execute_with(|| {
        reset_hooks();
        let close =
            |who, lease_id| Lease::close_unstarted_lease(RuntimeOrigin::signed(who), lease_id);
        let closed = || HOOK_STATE.with(|s| s.borrow().closed_unstarted.clone());
        create(); // Lease 7, blocks 10 to 30.
        assert_ok!(Lease::create_lease(
            RuntimeOrigin::signed(1),
            8,
            2,
            [3; 32],
            20
        ));

        // Before the timeout only the consumer may: not the provider, not
        // another account.
        System::set_block_number(17);
        for other in [2, 50] {
            assert_noop!(close(other, 7), Error::<Test>::UnstartedTimeoutNotElapsed);
        }
        assert_ok!(close(1, 7));
        System::assert_last_event(Event::LeaseClosedUnstarted { lease_id: 7 }.into());
        let lease = Lease::leases(7).unwrap();
        assert_eq!((lease.state, lease.end), (LeaseState::Created, 17));
        assert_noop!(
            Lease::activate_lease(RuntimeOrigin::signed(2), 7),
            Error::<Test>::LeaseEnded
        );
        assert_noop!(close(1, 7), Error::<Test>::LeaseEnded);

        // From the timeout on, anyone.
        System::set_block_number(18);
        assert_ok!(close(50, 8));
        assert_eq!(closed(), [7, 8]);
        HOOK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!((st.releases, st.terminal_records), (0, 0));
        });
    });
}

#[test]
fn only_an_unstarted_lease_of_create_lease_closes_that_way() {
    new_test_ext().execute_with(|| {
        reset_hooks();
        let close = |lease_id| Lease::close_unstarted_lease(RuntimeOrigin::signed(1), lease_id);
        assert_noop!(close(7), Error::<Test>::LeaseNotFound);
        assert_noop!(
            Lease::close_unstarted_lease(RuntimeOrigin::root(), 7),
            DispatchError::BadOrigin
        );
        let scheduled = crate::RESERVED_ID_BASE;
        assert_ok!(Lease::create_lease_internal(1, scheduled, 2, [3; 32], 20));
        assert_noop!(close(scheduled), Error::<Test>::LeaseIdReserved);

        create();
        assert_ok!(set_state(7, LeaseState::Active));
        assert_noop!(close(7), Error::<Test>::InvalidStateTransition);
        assert_ok!(set_state(7, LeaseState::Disputed));
        assert_noop!(close(7), Error::<Test>::InvalidStateTransition);
        assert_ok!(set_state(7, LeaseState::Completed));
        assert_noop!(close(7), Error::<Test>::InvalidStateTransition);

        // One whose term ran out by itself is closed already.
        assert_ok!(Lease::create_lease(
            RuntimeOrigin::signed(1),
            9,
            2,
            [3; 32],
            20
        ));
        System::set_block_number(30);
        assert_noop!(close(9), Error::<Test>::LeaseEnded);
        HOOK_STATE.with(|s| assert!(s.borrow().closed_unstarted.is_empty()));
    });
}

/// ADR-045 Amendment 10: every ending says why and when, once.
#[test]
fn an_ended_lease_says_why_and_when() {
    use crate::{EndReason, LeaseEnds};
    let end = |lease_id| LeaseEnds::<Test>::get(lease_id).map(|end| (end.reason, end.at));
    new_test_ext().execute_with(|| {
        for lease_id in 1..=7 {
            assert_ok!(Lease::create_lease(
                RuntimeOrigin::signed(1),
                lease_id,
                2,
                [3; 32],
                20
            ));
        }
        for lease_id in 1..=5 {
            assert_ok!(set_state(lease_id, LeaseState::Active));
        }
        for lease_id in [2, 5] {
            assert_ok!(set_state(lease_id, LeaseState::Disputed));
        }
        assert!((1..=7).all(|lease_id| end(lease_id).is_none()));

        System::set_block_number(12);
        assert_ok!(Lease::request_completion(RuntimeOrigin::signed(1), 1));
        assert_ok!(set_state(2, LeaseState::Completed));
        Lease::complete_on_closing(3);
        assert_ok!(Lease::close_unstarted_lease(RuntimeOrigin::signed(1), 6));
        assert_eq!(end(1), Some((EndReason::TenantStopped, 12)));
        assert_eq!(end(2), Some((EndReason::GovernanceRuling, 12)));
        assert_eq!(end(3), Some((EndReason::ProviderClosed, 12)));
        assert_eq!(end(6), Some((EndReason::CancelledBeforeStart, 12)));

        System::set_block_number(18);
        assert_ok!(Lease::close_unstarted_lease(RuntimeOrigin::signed(50), 7));
        assert_eq!(end(7), Some((EndReason::AbandonedBeforeStart, 18)));

        System::set_block_number(30);
        assert_ok!(Lease::expire_lease(RuntimeOrigin::signed(50), 4));
        assert_eq!(end(4), Some((EndReason::TermOver, 30)));
        // The tenant that gives up its dispute stops the lease itself.
        assert_ok!(Lease::request_completion(RuntimeOrigin::signed(1), 5));
        assert_eq!(end(5), Some((EndReason::TenantStopped, 30)));

        // A second ending changes nothing.
        Lease::complete_on_closing(1);
        Lease::close_unstarted(6, EndReason::AbandonedBeforeStart);
        assert_eq!(end(1), Some((EndReason::TenantStopped, 12)));
        assert_eq!(end(6), Some((EndReason::CancelledBeforeStart, 12)));
    });
}
