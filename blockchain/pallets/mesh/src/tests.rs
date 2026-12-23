use crate::{self as pallet_mesh, *};
use frame_support::{
    assert_noop, assert_ok, derive_impl,
    traits::{fungible::InspectHold, ConstU32, ConstU64},
};
use sp_runtime::{BuildStorage, DispatchError};
use std::cell::RefCell;
use std::collections::BTreeMap;

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        Mesh: pallet_mesh,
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
    type RuntimeHoldReason = RuntimeHoldReason;
}

const TENANT: u64 = 1;
const OTHER_TENANT: u64 = 2;
const POOR_TENANT: u64 = 3;
const PROVIDER: u64 = 10;
const DEPOSIT: u64 = 10;
const TAG: [u8; 32] = [7; 32];
const KEY: [u8; 32] = [9; 32];

thread_local! {
    // lease_id -> (consumer, provider, live, has_delivery_locator)
    static LEASES: RefCell<BTreeMap<u64, (u64, u64, bool, bool)>> =
        const { RefCell::new(BTreeMap::new()) };
}

pub struct FakeLeases;
impl LeaseSource<u64> for FakeLeases {
    fn mesh_lease(lease_id: u64) -> Option<MeshLease<u64>> {
        LEASES.with(|leases| {
            leases.borrow().get(&lease_id).map(
                |&(consumer, provider, live, has_delivery_locator)| MeshLease {
                    consumer,
                    provider,
                    live,
                    has_delivery_locator,
                },
            )
        })
    }
}

fn set_lease(lease_id: u64, consumer: u64, live: bool, has_locator: bool) {
    LEASES.with(|leases| {
        leases
            .borrow_mut()
            .insert(lease_id, (consumer, PROVIDER, live, has_locator));
    });
}

impl pallet_mesh::Config for Test {
    type LeaseSource = FakeLeases;
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type MembershipDeposit = ConstU64<DEPOSIT>;
    type MaxNetworkMembers = ConstU32<3>;
    type WeightInfo = ();
}

fn new_test_ext() -> sp_io::TestExternalities {
    LEASES.with(|leases| leases.borrow_mut().clear());
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(TENANT, 1_000), (OTHER_TENANT, 1_000), (POOR_TENANT, 5)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(|| System::set_block_number(1));
    for lease_id in 1..=5 {
        set_lease(lease_id, TENANT, true, true);
    }
    ext
}

fn held(who: u64) -> u64 {
    Balances::balance_on_hold(&RuntimeHoldReason::Mesh(HoldReason::MeshMembership), &who)
}

fn join(who: u64, lease_id: u64) -> frame_support::dispatch::DispatchResult {
    Mesh::join_network(RuntimeOrigin::signed(who), lease_id, TAG)
}

fn slot_of(lease_id: u64) -> u8 {
    Mesh::memberships(lease_id).expect("member").slot
}

#[test]
fn join_assigns_slots_and_holds_the_deposit() {
    new_test_ext().execute_with(|| {
        assert_ok!(join(TENANT, 1));
        assert_ok!(join(TENANT, 2));
        assert_eq!((slot_of(1), slot_of(2)), (0, 1));
        assert_eq!(Mesh::networks(TENANT, TAG).to_vec(), vec![Some(1), Some(2)]);
        assert_eq!(held(TENANT), 2 * DEPOSIT);
        assert_eq!(Mesh::memberships(1).unwrap().wg_public_key, None);
        System::assert_last_event(
            Event::NetworkJoined {
                lease_id: 2,
                consumer: TENANT,
                network_tag: TAG,
                slot: 1,
            }
            .into(),
        );
    });
}

#[test]
fn join_is_refused_without_an_authorizing_lease() {
    new_test_ext().execute_with(|| {
        assert_noop!(join(TENANT, 99), Error::<Test>::LeaseNotFound);
        // Another tenant cannot pull this lease into its own network.
        assert_noop!(join(OTHER_TENANT, 1), Error::<Test>::NotTheConsumer);
        // Nor can the lease's provider.
        assert_noop!(join(PROVIDER, 1), Error::<Test>::NotTheConsumer);
        set_lease(2, TENANT, false, true);
        assert_noop!(join(TENANT, 2), Error::<Test>::LeaseNotLive);
        set_lease(3, TENANT, true, false);
        assert_noop!(join(TENANT, 3), Error::<Test>::NoDeliveryLocator);
        assert_noop!(
            Mesh::join_network(RuntimeOrigin::none(), 1, TAG),
            DispatchError::BadOrigin
        );
        set_lease(4, POOR_TENANT, true, true);
        assert_noop!(
            join(POOR_TENANT, 4),
            Error::<Test>::InsufficientDepositFunds
        );
    });
}

#[test]
fn a_lease_is_in_one_network_only() {
    new_test_ext().execute_with(|| {
        assert_ok!(join(TENANT, 1));
        assert_noop!(join(TENANT, 1), Error::<Test>::AlreadyMember);
        assert_noop!(
            Mesh::join_network(RuntimeOrigin::signed(TENANT), 1, [8; 32]),
            Error::<Test>::AlreadyMember
        );
    });
}

#[test]
fn a_network_is_bounded() {
    new_test_ext().execute_with(|| {
        for lease_id in 1..=3 {
            assert_ok!(join(TENANT, lease_id));
        }
        assert_noop!(join(TENANT, 4), Error::<Test>::NetworkFull);
        assert_eq!(held(TENANT), 3 * DEPOSIT);
    });
}

#[test]
fn the_same_tag_is_a_different_network_for_each_tenant() {
    new_test_ext().execute_with(|| {
        set_lease(2, OTHER_TENANT, true, true);
        assert_ok!(join(TENANT, 1));
        assert_ok!(join(OTHER_TENANT, 2));
        assert_eq!(Mesh::networks(TENANT, TAG).to_vec(), vec![Some(1)]);
        assert_eq!(Mesh::networks(OTHER_TENANT, TAG).to_vec(), vec![Some(2)]);
    });
}

#[test]
fn leaving_frees_the_slot_and_releases_the_deposit() {
    new_test_ext().execute_with(|| {
        assert_ok!(join(TENANT, 1));
        assert_ok!(join(TENANT, 2));
        assert_noop!(
            Mesh::leave_network(RuntimeOrigin::signed(OTHER_TENANT), 1),
            Error::<Test>::NotTheConsumer
        );
        assert_noop!(
            Mesh::leave_network(RuntimeOrigin::signed(PROVIDER), 1),
            Error::<Test>::NotTheConsumer
        );
        assert_ok!(Mesh::leave_network(RuntimeOrigin::signed(TENANT), 1));
        assert_eq!(Mesh::memberships(1), None);
        assert_eq!(held(TENANT), DEPOSIT);
        // Lease 2 keeps its slot, hence its address; lease 3 takes the free one.
        assert_eq!(slot_of(2), 1);
        assert_ok!(join(TENANT, 3));
        assert_eq!(slot_of(3), 0);
        assert_noop!(
            Mesh::leave_network(RuntimeOrigin::signed(TENANT), 1),
            Error::<Test>::NotAMember
        );
    });
}

#[test]
fn remove_lease_is_idempotent_and_clears_an_empty_network() {
    new_test_ext().execute_with(|| {
        assert_ok!(join(TENANT, 1));
        // A terminal lease: the runtime calls this, whatever the lease state.
        set_lease(1, TENANT, false, false);
        Mesh::remove_lease(1);
        Mesh::remove_lease(1);
        Mesh::remove_lease(99);
        assert_eq!(held(TENANT), 0);
        assert!(!crate::Networks::<Test>::contains_key(TENANT, TAG));
    });
}

#[test]
fn only_the_provider_of_a_live_member_publishes_a_key() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Mesh::publish_mesh_key(RuntimeOrigin::signed(PROVIDER), 1, KEY),
            Error::<Test>::NotAMember
        );
        assert_ok!(join(TENANT, 1));
        assert_noop!(
            Mesh::publish_mesh_key(RuntimeOrigin::signed(TENANT), 1, KEY),
            Error::<Test>::NotTheProvider
        );
        assert_noop!(
            Mesh::publish_mesh_key(RuntimeOrigin::signed(PROVIDER), 99, KEY),
            Error::<Test>::LeaseNotFound
        );
        assert_noop!(
            Mesh::publish_mesh_key(RuntimeOrigin::signed(PROVIDER), 1, [0; 32]),
            Error::<Test>::InvalidPublicKey
        );
        assert_ok!(Mesh::publish_mesh_key(
            RuntimeOrigin::signed(PROVIDER),
            1,
            KEY
        ));
        // Rotation replaces the key.
        assert_ok!(Mesh::publish_mesh_key(
            RuntimeOrigin::signed(PROVIDER),
            1,
            [11; 32]
        ));
        assert_eq!(Mesh::memberships(1).unwrap().wg_public_key, Some([11; 32]));
        set_lease(1, TENANT, false, true);
        assert_noop!(
            Mesh::publish_mesh_key(RuntimeOrigin::signed(PROVIDER), 1, KEY),
            Error::<Test>::LeaseNotLive
        );
    });
}

#[test]
fn a_key_names_one_member_of_a_network() {
    new_test_ext().execute_with(|| {
        let publish = |lease_id: u64, key: [u8; 32]| {
            Mesh::publish_mesh_key(RuntimeOrigin::signed(PROVIDER), lease_id, key)
        };
        for lease_id in 1..=3 {
            assert_ok!(join(TENANT, lease_id));
        }
        assert_ok!(publish(1, KEY));
        // Neither a first key nor a rotation can copy it.
        assert_noop!(publish(2, KEY), Error::<Test>::KeyAlreadyInNetwork);
        assert_ok!(publish(3, [11; 32]));
        assert_noop!(publish(3, KEY), Error::<Test>::KeyAlreadyInNetwork);
        assert_eq!(Mesh::memberships(3).unwrap().wg_public_key, Some([11; 32]));
        // Its own key again is not a copy.
        assert_ok!(publish(1, KEY));

        // Free again once its member rotated it away, or left.
        assert_ok!(publish(1, [12; 32]));
        assert_ok!(publish(2, KEY));
        assert_ok!(Mesh::leave_network(RuntimeOrigin::signed(TENANT), 2));
        assert_ok!(publish(3, KEY));

        // Another network is another interface.
        assert_ok!(Mesh::join_network(
            RuntimeOrigin::signed(TENANT),
            4,
            [8; 32]
        ));
        assert_ok!(publish(4, KEY));
    });
}
