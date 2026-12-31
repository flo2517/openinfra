use crate::{mock::*, Error, Event, HoldReason, OwnerQueueCount, QueueDeposits, Queues};
use frame_support::{
    assert_noop, assert_ok,
    traits::fungible::{Inspect, InspectHold},
};

const Q1: [u8; 32] = [1; 32];
const Q2: [u8; 32] = [2; 32];
const Q3: [u8; 32] = [3; 32];
const C1: [u8; 32] = [0xaa; 32];
const C2: [u8; 32] = [0xbb; 32];

#[test]
fn r_q1_only_owner_updates_and_version_increments() {
    new_test_ext().execute_with(|| {
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_noop!(
            QueueRegistry::update_commitment(RuntimeOrigin::signed(2), Q1, C2),
            Error::<Test>::NotFound
        );
        assert_ok!(QueueRegistry::update_commitment(
            RuntimeOrigin::signed(1),
            Q1,
            C2
        ));
        let rec = Queues::<Test>::get(1, Q1).unwrap();
        assert_eq!(rec.commitment, C2);
        assert_eq!(rec.version, 2);
    });
}

#[test]
fn r_q1_register_rejects_duplicates() {
    new_test_ext().execute_with(|| {
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_noop!(
            QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C2),
            Error::<Test>::AlreadyRegistered
        );
    });
}

/// Amendment 2: an account that registers someone else's hash first takes
/// nothing from the owner, and neither can touch the other's record.
#[test]
fn another_account_cannot_take_a_queue_id() {
    new_test_ext().execute_with(|| {
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(2), Q1, C2));
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_ok!(QueueRegistry::retire(RuntimeOrigin::signed(2), Q1));
        let owned = Queues::<Test>::get(1, Q1).unwrap();
        assert_eq!((owned.commitment, owned.retired), (C1, false));
        assert!(Queues::<Test>::get(2, Q1).unwrap().retired);
    });
}

#[test]
fn r_q2_retire_blocks_updates_and_keeps_record_readable() {
    new_test_ext().execute_with(|| {
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_ok!(QueueRegistry::retire(RuntimeOrigin::signed(1), Q1));
        assert_noop!(
            QueueRegistry::update_commitment(RuntimeOrigin::signed(1), Q1, C2),
            Error::<Test>::Retired
        );
        let rec = Queues::<Test>::get(1, Q1).unwrap();
        assert!(rec.retired);
        assert_eq!(rec.commitment, C1);
    });
}

#[test]
fn r_q3_record_holds_only_commitment_version_and_flag() {
    new_test_ext().execute_with(|| {
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        let rec = Queues::<Test>::get(1, Q1).unwrap();
        // The record type has exactly these fields; no name, endpoint or payload.
        let crate::QueueRecord {
            commitment,
            version,
            retired,
        } = rec;
        assert_eq!(commitment, C1);
        assert_eq!(version, 1);
        assert!(!retired);
    });
}

#[test]
fn r_q4_owner_cap_refuses_registration_past_the_bound() {
    new_test_ext().execute_with(|| {
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q2, C1));
        assert_noop!(
            QueueRegistry::register(RuntimeOrigin::signed(1), Q3, C1),
            Error::<Test>::TooManyQueues
        );
        // A retired queue still counts against the cap.
        assert_ok!(QueueRegistry::retire(RuntimeOrigin::signed(1), Q1));
        assert_noop!(
            QueueRegistry::register(RuntimeOrigin::signed(1), Q3, C1),
            Error::<Test>::TooManyQueues
        );
        assert_eq!(OwnerQueueCount::<Test>::get(1), 2);
    });
}

#[test]
fn events_are_emitted() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        System::assert_last_event(
            Event::Registered {
                queue_id_hash: Q1,
                owner: 1,
            }
            .into(),
        );
    });
}

fn held(who: u64) -> u64 {
    Balances::balance_on_hold(&HoldReason::QueueRecord.into(), &who)
}

#[test]
fn a_record_holds_a_deposit_that_its_owner_gets_back() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_noop!(
            QueueRegistry::register(RuntimeOrigin::signed(3), Q1, C1),
            Error::<Test>::InsufficientFreeBalance
        );
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q2, C1));
        assert_ok!(QueueRegistry::update_commitment(
            RuntimeOrigin::signed(1),
            Q1,
            C2
        ));
        assert_noop!(
            QueueRegistry::remove(RuntimeOrigin::signed(1), Q1),
            Error::<Test>::NotRetired
        );
        assert_ok!(QueueRegistry::retire(RuntimeOrigin::signed(1), Q1));
        assert_eq!((held(1), Balances::balance(&1)), (20, 80));
        assert_noop!(
            QueueRegistry::remove(RuntimeOrigin::signed(2), Q1),
            Error::<Test>::NotFound
        );
        // A later amount changes nothing for what is held.
        QueueDeposit::set(50);
        assert_ok!(QueueRegistry::remove(RuntimeOrigin::signed(1), Q1));
        System::assert_last_event(
            Event::Removed {
                owner: 1,
                queue_id_hash: Q1,
                returned: 10,
            }
            .into(),
        );
        assert_eq!((held(1), Balances::balance(&1)), (10, 90));
        assert!(Queues::<Test>::get(1, Q1).is_none());
        assert!(QueueDeposits::<Test>::get(1, Q1).is_none());
        assert_noop!(
            QueueRegistry::remove(RuntimeOrigin::signed(1), Q1),
            Error::<Test>::NotFound
        );
        // The place is free, and the id comes back above the version it had.
        QueueDeposit::set(10);
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_eq!(Queues::<Test>::get(1, Q1).unwrap().version, 3);
        assert_eq!(OwnerQueueCount::<Test>::get(1), 2);
    });
}

/// A queue registered before there were deposits.
#[test]
fn a_record_without_a_deposit_is_removed_and_gives_nothing() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        Queues::<Test>::insert(
            1,
            Q1,
            crate::QueueRecord {
                commitment: C1,
                version: 1,
                retired: false,
            },
        );
        OwnerQueueCount::<Test>::insert(1, 1);
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q2, C1));
        assert_ok!(QueueRegistry::retire(RuntimeOrigin::signed(1), Q1));
        assert_ok!(QueueRegistry::remove(RuntimeOrigin::signed(1), Q1));
        System::assert_last_event(
            Event::Removed {
                owner: 1,
                queue_id_hash: Q1,
                returned: 0,
            }
            .into(),
        );
        assert_eq!(held(1), 10, "the other queue's");
        assert_ok!(QueueRegistry::retire(RuntimeOrigin::signed(1), Q2));
        assert_ok!(QueueRegistry::remove(RuntimeOrigin::signed(1), Q2));
        assert_eq!((held(1), Balances::balance(&1)), (0, 100));
        assert!(!OwnerQueueCount::<Test>::contains_key(1));
    });
}

#[test]
fn no_id_comes_back_under_a_version_it_had() {
    new_test_ext().execute_with(|| {
        let version = |owner, id| Queues::<Test>::get(owner, id).unwrap().version;
        let removed = |owner, id| {
            assert_ok!(QueueRegistry::retire(RuntimeOrigin::signed(owner), id));
            assert_ok!(QueueRegistry::remove(RuntimeOrigin::signed(owner), id));
        };
        for (owner, id) in [(1, Q1), (2, Q1), (2, Q2)] {
            assert_ok!(QueueRegistry::register(
                RuntimeOrigin::signed(owner),
                id,
                C1
            ));
            assert_eq!(version(owner, id), 1);
        }
        for _ in 0..4 {
            assert_ok!(QueueRegistry::update_commitment(
                RuntimeOrigin::signed(2),
                Q1,
                C2
            ));
        }
        // The higher one goes first: the lower one does not bring the number down.
        removed(2, Q1);
        removed(1, Q1);
        assert_eq!(version(2, Q2), 1, "a queue that stays keeps its version");
        assert_ok!(QueueRegistry::register(RuntimeOrigin::signed(1), Q1, C1));
        assert_eq!(version(1, Q1), 6);
    });
}
