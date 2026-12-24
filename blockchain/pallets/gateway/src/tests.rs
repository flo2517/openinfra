use crate as pallet_gateway;
use crate::{BondAmount, Endpoint, Error, Event, Gateways, HoldReason};
use frame_support::{
    assert_noop, assert_ok, derive_impl,
    traits::{fungible::InspectHold, ConstU32, ConstU64},
};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        Gateway: pallet_gateway,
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

impl pallet_gateway::Config for Test {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type UpdateOrigin = frame_system::EnsureRoot<u64>;
    type DefaultBond = ConstU64<100>;
    type MaxEndpointLen = ConstU32<64>;
    type WeightInfo = ();
}

const KEY: [u8; 32] = [4; 32];

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(1, 1_000), (2, 1_000), (3, 5)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    pallet_gateway::GenesisConfig::<Test>::default()
        .assimilate_storage(&mut storage)
        .unwrap();
    storage.into()
}

fn endpoint(bytes: &[u8]) -> Endpoint<Test> {
    bytes.to_vec().try_into().expect("within MaxEndpointLen")
}

fn held(who: u64) -> u64 {
    Balances::balance_on_hold(&HoldReason::GatewayBond.into(), &who)
}

fn set_bond(amount: u64) {
    assert_ok!(Gateway::set_bond_amount(RuntimeOrigin::root(), amount));
}

#[test]
fn register_holds_the_bond_and_records_the_endpoint() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        set_bond(10);
        assert_ok!(Gateway::register(
            RuntimeOrigin::signed(1),
            endpoint(b"gw.example:443"),
            KEY
        ));
        assert_eq!(held(1), 10);
        let record = Gateways::<Test>::get(1).expect("registered");
        assert_eq!(record.transport_key, KEY);
        assert_eq!(record.bond, 10);
        System::assert_last_event(
            Event::GatewayRegistered {
                gateway: 1,
                transport_key: KEY,
            }
            .into(),
        );
    });
}

#[test]
fn a_second_registration_is_refused_and_holds_nothing_more() {
    new_test_ext().execute_with(|| {
        set_bond(10);
        assert_ok!(Gateway::register(
            RuntimeOrigin::signed(1),
            endpoint(b"a:1"),
            KEY
        ));
        assert_noop!(
            Gateway::register(RuntimeOrigin::signed(1), endpoint(b"b:2"), KEY),
            Error::<Test>::AlreadyRegistered
        );
        assert_eq!(held(1), 10);
    });
}

#[test]
fn an_empty_endpoint_is_refused_before_any_bond_is_held() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Gateway::register(RuntimeOrigin::signed(1), endpoint(b""), KEY),
            Error::<Test>::EmptyEndpoint
        );
        assert_eq!(held(1), 0);
    });
}

#[test]
fn a_gateway_that_cannot_pay_the_bond_is_not_registered() {
    new_test_ext().execute_with(|| {
        set_bond(10);
        assert!(Gateway::register(RuntimeOrigin::signed(3), endpoint(b"c:3"), KEY).is_err());
        assert!(Gateways::<Test>::get(3).is_none());
    });
}

#[test]
fn deregister_releases_exactly_the_held_bond() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        set_bond(10);
        assert_ok!(Gateway::register(
            RuntimeOrigin::signed(1),
            endpoint(b"a:1"),
            KEY
        ));
        // The bond amount changes after registration; the release follows the record.
        set_bond(99);
        assert_ok!(Gateway::deregister(RuntimeOrigin::signed(1)));
        assert_eq!(held(1), 0);
        assert!(Gateways::<Test>::get(1).is_none());
        System::assert_last_event(Event::GatewayDeregistered { gateway: 1 }.into());
    });
}

#[test]
fn an_update_replaces_the_endpoint_and_key_and_leaves_the_bond() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        set_bond(10);
        assert_noop!(
            Gateway::update(RuntimeOrigin::signed(1), endpoint(b"b:2"), [8; 32]),
            Error::<Test>::NotRegistered
        );
        assert_ok!(Gateway::register(
            RuntimeOrigin::signed(1),
            endpoint(b"a:1"),
            KEY
        ));
        set_bond(50);
        assert_noop!(
            Gateway::update(RuntimeOrigin::signed(1), endpoint(b""), [8; 32]),
            Error::<Test>::EmptyEndpoint
        );
        assert_ok!(Gateway::update(
            RuntimeOrigin::signed(1),
            endpoint(b"b:2"),
            [8; 32]
        ));
        let record = Gateways::<Test>::get(1).expect("registered");
        assert_eq!(record.endpoint, endpoint(b"b:2"));
        assert_eq!(record.transport_key, [8; 32]);
        assert_eq!((record.bond, held(1)), (10, 10));
        System::assert_last_event(
            Event::GatewayUpdated {
                gateway: 1,
                transport_key: [8; 32],
            }
            .into(),
        );
        assert_ok!(Gateway::deregister(RuntimeOrigin::signed(1)));
        assert_eq!(held(1), 0);
    });
}

#[test]
fn deregister_without_a_registration_is_refused() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Gateway::deregister(RuntimeOrigin::signed(2)),
            Error::<Test>::NotRegistered
        );
    });
}

#[test]
fn registration_refuses_until_a_bond_amount_is_set() {
    new_test_ext().execute_with(|| {
        BondAmount::<Test>::kill();
        assert_noop!(
            Gateway::register(RuntimeOrigin::signed(1), endpoint(b"a:1"), KEY),
            Error::<Test>::BondNotSet
        );
        assert_eq!(held(1), 0);
    });
}

#[test]
fn only_the_update_origin_sets_the_bond_amount() {
    new_test_ext().execute_with(|| {
        BondAmount::<Test>::kill();
        assert!(Gateway::set_bond_amount(RuntimeOrigin::signed(1), 10).is_err());
        assert!(BondAmount::<Test>::get().is_none());
        set_bond(10);
        assert_eq!(BondAmount::<Test>::get(), Some(10));
    });
}

#[test]
fn a_bond_change_does_not_move_existing_registrations() {
    new_test_ext().execute_with(|| {
        set_bond(10);
        assert_ok!(Gateway::register(
            RuntimeOrigin::signed(1),
            endpoint(b"a:1"),
            KEY
        ));
        set_bond(50);
        assert_eq!(held(1), 10);
        assert_eq!(Gateways::<Test>::get(1).unwrap().bond, 10);
    });
}

#[test]
fn genesis_starts_at_the_default_bond() {
    new_test_ext().execute_with(|| {
        assert_eq!(BondAmount::<Test>::get(), Some(100));
        System::set_block_number(1);
        assert_ok!(Gateway::register(
            RuntimeOrigin::signed(1),
            endpoint(b"a:1"),
            KEY
        ));
        assert_eq!(held(1), 100);
    });
}

#[test]
fn the_upgrade_migration_sets_the_default_once_and_keeps_a_governed_value() {
    use crate::migrations::InitBondAmount;
    use frame_support::traits::OnRuntimeUpgrade;
    new_test_ext().execute_with(|| {
        BondAmount::<Test>::kill();
        InitBondAmount::<Test>::on_runtime_upgrade();
        assert_eq!(BondAmount::<Test>::get(), Some(100));
        set_bond(250);
        InitBondAmount::<Test>::on_runtime_upgrade();
        assert_eq!(
            BondAmount::<Test>::get(),
            Some(250),
            "a governed value must survive the migration"
        );
    });
}
