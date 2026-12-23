use crate as pallet_epoch;
use crate::{EpochRecord, Epochs, Error, Event, HoldReason};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types,
    traits::{fungible::InspectHold, ConstU64},
};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        Epoch: pallet_epoch,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountData = pallet_balances::AccountData<u64>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type ExistentialDeposit = ConstU64<1>;
    type AccountStore = System;
}

parameter_types! {
    pub static Deposit: u64 = 10;
}

impl pallet_epoch::Config for Test {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type EpochDeposit = Deposit;
    type WeightInfo = ();
}

const RES: [u8; 32] = [1; 32];
const G1: [u8; 32] = [7; 32];
const G2: [u8; 32] = [8; 32];

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(10, 100), (99, 100), (11, 100), (5, 5)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    storage.into()
}

fn held(who: u64) -> u64 {
    Balances::balance_on_hold(&HoldReason::EpochDeposit.into(), &who)
}

#[test]
fn create_starts_at_epoch_one() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        assert_eq!(Epoch::current(&10, RES), Some((1, 11)));
        assert_eq!(
            Epochs::<Test>::get(10, RES),
            Some(EpochRecord {
                epoch: 1,
                writer: 11,
                group_hash: G1,
                deposit: 10,
            })
        );
        assert_eq!(held(10), 10);
        System::assert_last_event(RuntimeEvent::Epoch(Event::EpochCreated {
            owner: 10,
            resource: RES,
            writer: 11,
            group_hash: G1,
        }));
    });
}

#[test]
fn duplicate_create_is_refused() {
    new_test_ext().execute_with(|| {
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        assert_noop!(
            Epoch::create(RuntimeOrigin::signed(10), RES, 12, G2),
            Error::<Test>::ResourceExists
        );
    });
}

#[test]
fn advance_moves_to_next_epoch_with_new_writer() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        assert_ok!(Epoch::advance(RuntimeOrigin::signed(10), RES, 1, 12, G2));
        assert_eq!(Epoch::current(&10, RES), Some((2, 12)));
        System::assert_last_event(RuntimeEvent::Epoch(Event::EpochAdvanced {
            owner: 10,
            resource: RES,
            epoch: 2,
            writer: 12,
            group_hash: G2,
        }));
    });
}

#[test]
fn two_advances_for_the_same_epoch_cannot_both_finalize() {
    new_test_ext().execute_with(|| {
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        assert_ok!(Epoch::advance(RuntimeOrigin::signed(10), RES, 1, 12, G2));
        // A second advance that still names epoch 1 is stale.
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(10), RES, 1, 13, G2),
            Error::<Test>::StaleEpoch
        );
        assert_eq!(Epoch::current(&10, RES), Some((2, 12)));
    });
}

#[test]
fn stale_or_skipped_epoch_is_refused() {
    new_test_ext().execute_with(|| {
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(10), RES, 0, 12, G2),
            Error::<Test>::StaleEpoch
        );
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(10), RES, 5, 12, G2),
            Error::<Test>::StaleEpoch
        );
    });
}

#[test]
fn non_owner_cannot_advance() {
    new_test_ext().execute_with(|| {
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(99), RES, 1, 99, G2),
            Error::<Test>::UnknownResource
        );
        // The writer alone cannot fence itself in either.
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(11), RES, 1, 11, G2),
            Error::<Test>::UnknownResource
        );
    });
}

#[test]
fn unknown_resource_is_refused() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(10), RES, 1, 11, G1),
            Error::<Test>::UnknownResource
        );
        assert_eq!(Epoch::current(&10, RES), None);
    });
}

#[test]
fn epoch_overflow_is_refused_without_wrapping() {
    new_test_ext().execute_with(|| {
        Epochs::<Test>::insert(
            10,
            RES,
            EpochRecord {
                epoch: u32::MAX,
                writer: 11,
                group_hash: G1,
                deposit: 10,
            },
        );
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(10), RES, u32::MAX, 12, G2),
            Error::<Test>::EpochOverflow
        );
        assert_eq!(Epoch::current(&10, RES), Some((u32::MAX, 11)));
    });
}

#[test]
fn create_without_the_deposit_is_refused() {
    new_test_ext().execute_with(|| {
        assert!(Epoch::create(RuntimeOrigin::signed(5), RES, 11, G1).is_err());
        assert_eq!(Epoch::current(&5, RES), None);
        assert_eq!(held(5), 0);
    });
}

#[test]
fn remove_deletes_the_record_and_releases_what_was_held() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        // The release follows the record, not the current constant.
        Deposit::set(25);
        assert_ok!(Epoch::remove(RuntimeOrigin::signed(10), RES));
        assert_eq!(Epochs::<Test>::get(10, RES), None);
        assert_eq!(held(10), 0);
        assert_eq!(Balances::free_balance(10), 100);
        System::assert_last_event(RuntimeEvent::Epoch(Event::EpochRemoved {
            owner: 10,
            resource: RES,
        }));
        assert_noop!(
            Epoch::advance(RuntimeOrigin::signed(10), RES, 1, 12, G2),
            Error::<Test>::UnknownResource
        );
    });
}

#[test]
fn another_account_cannot_remove_or_claim_an_owners_record() {
    new_test_ext().execute_with(|| {
        assert_ok!(Epoch::create(RuntimeOrigin::signed(10), RES, 11, G1));
        assert_noop!(
            Epoch::remove(RuntimeOrigin::signed(99), RES),
            Error::<Test>::UnknownResource
        );
        // The same id under another account is a separate record.
        assert_ok!(Epoch::create(RuntimeOrigin::signed(99), RES, 99, G2));
        assert_eq!(Epoch::current(&10, RES), Some((1, 11)));
        assert_ok!(Epoch::remove(RuntimeOrigin::signed(99), RES));
        assert_eq!(Epoch::current(&10, RES), Some((1, 11)));
    });
}
