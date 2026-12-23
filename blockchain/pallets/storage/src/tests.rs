use crate::{self as pallet_storage, Buckets, Error, Event, HoldReason, HolderSource};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types,
    traits::{fungible::InspectHold, ConstU32, ConstU64},
    BoundedVec,
};
use sp_runtime::{traits::BadOrigin, BuildStorage};

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        BucketStorage: pallet_storage,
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

/// Accounts 100 to 199 are providers in good standing.
pub struct Providers;
impl HolderSource<u64> for Providers {
    fn may_hold(who: &u64) -> bool {
        (100..200).contains(who)
    }
}

impl pallet_storage::Config for Test {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type BucketDeposit = Deposit;
    type Holders = Providers;
    type WeightInfo = ();
}

const TENANT: u64 = 1;
const OTHER: u64 = 2;
const BUCKET: [u8; 32] = [7; 32];

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(TENANT, 100), (OTHER, 100), (3, 5)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext = sp_io::TestExternalities::new(storage);
    ext.execute_with(|| System::set_block_number(1));
    ext
}

fn holders(accounts: &[u64]) -> BoundedVec<u64, ConstU32<3>> {
    accounts.to_vec().try_into().expect("at most three")
}

fn publish(who: u64, sequence: u64, blob: u8) -> frame_support::dispatch::DispatchResult {
    BucketStorage::set_manifest(
        RuntimeOrigin::signed(who),
        BUCKET,
        sequence,
        [blob; 16],
        [blob; 32],
        holders(&[100, 101, 102]),
    )
}

fn held(who: u64) -> u64 {
    Balances::balance_on_hold(&HoldReason::BucketDeposit.into(), &who)
}

#[test]
fn a_publication_records_the_pointer_and_holds_the_deposit_once() {
    new_test_ext().execute_with(|| {
        assert_ok!(publish(TENANT, 1, 1));
        System::set_block_number(5);
        assert_ok!(publish(TENANT, 2, 2));

        let pointer = Buckets::<Test>::get(TENANT, BUCKET).expect("recorded");
        assert_eq!(pointer.sequence, 2);
        assert_eq!(pointer.manifest_id, [2; 16]);
        assert_eq!(pointer.blob_id, [2; 32]);
        assert_eq!(pointer.holders.to_vec(), vec![100, 101, 102]);
        assert_eq!(pointer.updated_at, 5);
        assert_eq!(held(TENANT), 10);
        System::assert_last_event(
            Event::ManifestSet {
                tenant: TENANT,
                bucket_id: BUCKET,
                sequence: 2,
            }
            .into(),
        );
    });
}

#[test]
fn replayed_manifest_pointer_rejected() {
    new_test_ext().execute_with(|| {
        assert_noop!(publish(TENANT, 0, 1), Error::<Test>::StaleSequence);
        assert_noop!(publish(TENANT, 2, 1), Error::<Test>::StaleSequence);
        assert_ok!(publish(TENANT, 1, 1));
        assert_ok!(publish(TENANT, 2, 2));
        // The older pointer, a second writer on the same base, and a jump.
        assert_noop!(publish(TENANT, 1, 1), Error::<Test>::StaleSequence);
        assert_noop!(publish(TENANT, 2, 3), Error::<Test>::StaleSequence);
        assert_noop!(publish(TENANT, 4, 3), Error::<Test>::StaleSequence);
    });
}

#[test]
fn an_account_only_writes_its_own_buckets() {
    new_test_ext().execute_with(|| {
        assert_ok!(publish(TENANT, 1, 1));
        // The same bucket id under another account is another bucket.
        assert_ok!(publish(OTHER, 1, 9));
        assert_eq!(
            Buckets::<Test>::get(TENANT, BUCKET).unwrap().blob_id,
            [1; 32]
        );
        assert_noop!(
            BucketStorage::remove_bucket(RuntimeOrigin::signed(3), BUCKET),
            Error::<Test>::NoSuchBucket
        );
        assert_noop!(
            BucketStorage::remove_bucket(RuntimeOrigin::root(), BUCKET),
            BadOrigin
        );
        assert_noop!(
            BucketStorage::set_manifest(
                RuntimeOrigin::none(),
                BUCKET,
                2,
                [0; 16],
                [0; 32],
                holders(&[100, 101]),
            ),
            BadOrigin
        );
    });
}

#[test]
fn invalid_holders_are_refused() {
    new_test_ext().execute_with(|| {
        let set = |accounts: &[u64]| {
            BucketStorage::set_manifest(
                RuntimeOrigin::signed(TENANT),
                BUCKET,
                1,
                [0; 16],
                [0; 32],
                holders(accounts),
            )
        };
        assert_noop!(set(&[]), Error::<Test>::TooFewHolders);
        assert_noop!(set(&[100]), Error::<Test>::TooFewHolders);
        assert_noop!(set(&[100, 100]), Error::<Test>::DuplicateHolder);
        assert_noop!(set(&[100, 101, 100]), Error::<Test>::DuplicateHolder);
        assert_noop!(set(&[100, 5]), Error::<Test>::InvalidHolder);
        assert_ok!(set(&[100, 101]));
    });
}

#[test]
fn removal_releases_exactly_what_was_held() {
    new_test_ext().execute_with(|| {
        assert_ok!(publish(TENANT, 1, 1));
        // A later runtime raises the deposit: the old record keeps its own.
        Deposit::set(30);
        assert_ok!(BucketStorage::set_manifest(
            RuntimeOrigin::signed(TENANT),
            [8; 32],
            1,
            [0; 16],
            [0; 32],
            holders(&[100, 101]),
        ));
        assert_eq!(held(TENANT), 40);
        assert_ok!(BucketStorage::remove_bucket(
            RuntimeOrigin::signed(TENANT),
            BUCKET
        ));
        assert_eq!(held(TENANT), 30);
        assert!(Buckets::<Test>::get(TENANT, BUCKET).is_none());
        // The sequence restarts for a removed bucket (ADR-074, threat model).
        assert_ok!(publish(TENANT, 1, 2));
    });
}

#[test]
fn an_account_that_cannot_pay_the_deposit_publishes_nothing() {
    new_test_ext().execute_with(|| {
        assert!(publish(3, 1, 1).is_err());
        assert!(Buckets::<Test>::get(3, BUCKET).is_none());
        assert_eq!(held(3), 0);
    });
}
