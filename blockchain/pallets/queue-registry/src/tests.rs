use crate::{mock::*, Error, Event, OwnerQueueCount, Queues};
use frame_support::{assert_noop, assert_ok};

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
