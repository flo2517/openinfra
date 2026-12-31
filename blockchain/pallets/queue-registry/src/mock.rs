use crate as pallet_queue_registry;
use frame_support::{construct_runtime, derive_impl, parameter_types};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        QueueRegistry: pallet_queue_registry,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountData = pallet_balances::AccountData<u64>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type AccountStore = System;
}

parameter_types! {
    pub const MaxQueuesPerOwner: u32 = 2;
    pub static QueueDeposit: u64 = 10;
}

impl pallet_queue_registry::Config for Test {
    type MaxQueuesPerOwner = MaxQueuesPerOwner;
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type QueueDeposit = QueueDeposit;
    type WeightInfo = ();
}

pub fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(1, 100), (2, 100), (3, 5)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    storage.into()
}
