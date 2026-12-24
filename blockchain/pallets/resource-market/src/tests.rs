use crate::{self as pallet_resource_market, Error};
use frame_support::{assert_noop, assert_ok, derive_impl, traits::ConstU64, BoundedVec};
use pallet_provider_registry::ProviderStatus;
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        ProviderRegistry: pallet_provider_registry,
        ResourceMarket: pallet_resource_market,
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

impl pallet_provider_registry::Config for Test {
    type VerificationOrigin = frame_system::EnsureRoot<u64>;
    type AdjudicationOrigin = frame_system::EnsureRoot<u64>;
    type SchedulableMirror = ();
    type Currency = Balances;
    // ADR-046 §3 (issue #230): the encryption-key deposit's tagged hold
    // + amount. This pallet's own tests never call set_encryption_key;
    // the mock carries the items because the Config trait requires them
    // (the value is inert here).
    type RuntimeHoldReason = RuntimeHoldReason;
    type KeyOwnership = ();
    type EncryptionKeyDeposit = ConstU64<10>;
    // This pallet's own tests are not about ADR-036 bonding: no bond is
    // required to reach Active here (MinStake = 0), and the reserve-
    // contamination/pending-slash guards are permissively disabled ((),
    // this pallet's own default impl), same as every other pallet's mock
    // that doesn't exercise those specific guards.
    type EscrowInspector = ();
    type ValidatorInspector = ();
    type SlashInspector = ();
    type MinStake = ConstU64<0>;
    type UnbondingPeriod = ConstU64<5>;
    type WeightInfo = ();
}

frame_support::parameter_types! { pub const MaxCapabilitiesLen: u32 = 4; }
frame_support::parameter_types! { pub const MaxZoneLen: u32 = 64; }
frame_support::parameter_types! { pub const MaxGpusPerOffer: u8 = 16; }
frame_support::parameter_types! { pub const MaxGpuClassLen: u32 = 32; }
frame_support::parameter_types! {
    pub const GpuClasses: &'static [&'static [u8]] = &[b"nvidia-t4", b"nvidia-a100-80g"];
}

impl crate::Config for Test {
    type ProviderRegistry = ProviderRegistry;
    type SchedulableMirror = ();
    type MaxCapabilitiesLen = MaxCapabilitiesLen;
    type MaxZoneLen = MaxZoneLen;
    type MaxGpusPerOffer = MaxGpusPerOffer;
    type MaxGpuClassLen = MaxGpuClassLen;
    type GpuClasses = GpuClasses;
    type WeightInfo = ();
}

fn new_test_ext() -> sp_io::TestExternalities {
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap()
        .into()
}

fn activate(provider: u64) {
    assert_ok!(ProviderRegistry::register_provider(
        RuntimeOrigin::signed(provider),
        [provider as u8; 32]
    ));
    assert_ok!(ProviderRegistry::set_status(
        RuntimeOrigin::root(),
        provider,
        ProviderStatus::Verified
    ));
    // ADR-049 Amendment 3: only the provider's own `activate()` makes it Active.
    assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(provider)));
}

#[test]
fn only_active_provider_can_announce_valid_offer() {
    new_test_ext().execute_with(|| {
        let capabilities = BoundedVec::try_from(vec![1, 2]).unwrap();
        assert_noop!(
            ResourceMarket::announce_offer(
                RuntimeOrigin::signed(1),
                2,
                1024,
                4096,
                capabilities.clone()
            ),
            Error::<Test>::ProviderNotActive
        );
        activate(1);
        assert_noop!(
            ResourceMarket::announce_offer(
                RuntimeOrigin::signed(1),
                0,
                1024,
                4096,
                capabilities.clone()
            ),
            Error::<Test>::InvalidResources
        );
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            2,
            1024,
            4096,
            capabilities
        ));
        assert_eq!(ResourceMarket::offers(1).unwrap().cpu, 2);
    });
}

#[test]
fn capabilities_are_bounded_and_owner_can_remove_offer() {
    new_test_ext().execute_with(|| {
        assert!(BoundedVec::<u8, MaxCapabilitiesLen>::try_from(vec![0; 5]).is_err());
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            1,
            1,
            1,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        assert_noop!(
            ResourceMarket::remove_offer(RuntimeOrigin::signed(2)),
            Error::<Test>::OfferNotFound
        );
        assert_ok!(ResourceMarket::remove_offer(RuntimeOrigin::signed(1)));
    });
}

// --- ADR-038 §4: zone/VM-capability attributes + capacity ledger ---

fn zone(name: &str) -> BoundedVec<u8, MaxZoneLen> {
    BoundedVec::try_from(name.as_bytes().to_vec()).unwrap()
}

#[test]
fn new_offers_start_with_fail_closed_attributes() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            2,
            1024,
            4096,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        let offer = ResourceMarket::offers(1).unwrap();
        // Empty zone = undeclared ("" convention), false VM capability =
        // ADR-033 §7's fail-closed proto3-default convention: "never
        // declared" can never satisfy a requires-VM workload.
        assert!(offer.zone.is_empty());
        assert!(!offer.virtualization_capable);
    });
}

#[test]
fn re_announcing_replaces_capacity_but_preserves_declared_attributes() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            2,
            1024,
            4096,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        assert_ok!(ResourceMarket::declare_offer_attributes(
            RuntimeOrigin::signed(1),
            zone("eu-west-1"),
            true
        ));
        // A capacity re-announcement (the bridge's heartbeat sync path)
        // must not wipe the attributes: they are declared separately and
        // re-sending capacity must not race them back to defaults.
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            4,
            2048,
            8192,
            BoundedVec::try_from(vec![2]).unwrap()
        ));
        let offer = ResourceMarket::offers(1).unwrap();
        assert_eq!(offer.cpu, 4);
        assert_eq!(offer.ram, 2048);
        assert_eq!(offer.zone, zone("eu-west-1"));
        assert!(offer.virtualization_capable);
    });
}

#[test]
fn declare_offer_attributes_requires_an_existing_offer() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_noop!(
            ResourceMarket::declare_offer_attributes(
                RuntimeOrigin::signed(1),
                zone("eu-west-1"),
                false
            ),
            Error::<Test>::OfferNotFound
        );
    });
}

#[test]
fn declare_offer_attributes_sets_zone_and_vm_capability_and_emits() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            2,
            1024,
            4096,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        System::set_block_number(1);
        assert_ok!(ResourceMarket::declare_offer_attributes(
            RuntimeOrigin::signed(1),
            zone("eu-west-1"),
            true
        ));
        let offer = ResourceMarket::offers(1).unwrap();
        assert_eq!(offer.zone, zone("eu-west-1"));
        assert!(offer.virtualization_capable);
        let events: Vec<_> = System::events()
            .into_iter()
            .filter(|e| {
                matches!(
                    &e.event,
                    RuntimeEvent::ResourceMarket(
                        pallet_resource_market::Event::ResourceAttributesDeclared { .. }
                    )
                )
            })
            .collect();
        assert_eq!(
            events.len(),
            1,
            "exactly one ResourceAttributesDeclared event"
        );
    });
}

#[test]
fn zone_length_is_bounded() {
    new_test_ext().execute_with(|| {
        assert!(BoundedVec::<u8, MaxZoneLen>::try_from(vec![0; 65]).is_err());
        assert!(BoundedVec::<u8, MaxZoneLen>::try_from(vec![0; 64]).is_ok());
    });
}

#[test]
fn reserve_capacity_fits_exactly_and_errors_past_the_offer_total() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            4,
            1024,
            512,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        let amounts = |cpu: u32, ram: u64, storage: u64| {
            pallet_resource_market::CapacityCommitment { cpu, ram, storage }
        };
        // Exactly the offer's total fits.
        assert_ok!(ResourceMarket::reserve_capacity(&1, &amounts(4, 1024, 512)));
        assert_eq!(ResourceMarket::committed(1), amounts(4, 1024, 512));
        // One millicore over CPU: CapacityExceeded, nothing committed.
        assert_noop!(
            ResourceMarket::reserve_capacity(&1, &amounts(1, 0, 0)),
            Error::<Test>::CapacityExceeded
        );
        // One MB over RAM, independently.
        assert_noop!(
            ResourceMarket::reserve_capacity(&1, &amounts(0, 1, 0)),
            Error::<Test>::CapacityExceeded
        );
        // Storage too.
        assert_noop!(
            ResourceMarket::reserve_capacity(&1, &amounts(0, 0, 1)),
            Error::<Test>::CapacityExceeded
        );
        // The failed reserves changed nothing.
        assert_eq!(ResourceMarket::committed(1), amounts(4, 1024, 512));
    });
}

#[test]
fn reserve_capacity_requires_an_offer_and_guards_u32_overflow() {
    new_test_ext().execute_with(|| {
        // No offer at all.
        assert_noop!(
            ResourceMarket::reserve_capacity(
                &1,
                &pallet_resource_market::CapacityCommitment {
                    cpu: 1,
                    ram: 1,
                    storage: 1
                }
            ),
            Error::<Test>::OfferNotFound
        );
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            u32::MAX,
            u64::MAX,
            u64::MAX,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        // Reserve the full u32 CPU span, then any further CPU reservation
        // overflows checked_add -> CapacityExceeded, never a wraparound.
        assert_ok!(ResourceMarket::reserve_capacity(
            &1,
            &pallet_resource_market::CapacityCommitment {
                cpu: u32::MAX,
                ram: 0,
                storage: 0
            }
        ));
        assert_noop!(
            ResourceMarket::reserve_capacity(
                &1,
                &pallet_resource_market::CapacityCommitment {
                    cpu: 1,
                    ram: 0,
                    storage: 0
                }
            ),
            Error::<Test>::CapacityExceeded
        );
    });
}

#[test]
fn release_capacity_saturates_and_is_a_noop_at_zero() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            4,
            1024,
            512,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        let amounts = |cpu: u32, ram: u64, storage: u64| {
            pallet_resource_market::CapacityCommitment { cpu, ram, storage }
        };
        assert_ok!(ResourceMarket::reserve_capacity(&1, &amounts(2, 512, 256)));
        System::set_block_number(1);

        // A zero release emits nothing and changes nothing.
        let events_before = System::events().len();
        ResourceMarket::release_capacity(&1, &amounts(0, 0, 0));
        assert_eq!(
            System::events().len(),
            events_before,
            "a zero release must not emit an event"
        );

        // Partial release.
        ResourceMarket::release_capacity(&1, &amounts(1, 12, 0));
        assert_eq!(ResourceMarket::committed(1), amounts(1, 500, 256));

        // Over-release saturates at zero instead of panicking or going
        // negative (ADR-038 §4: bookkeeping drift must not panic).
        ResourceMarket::release_capacity(&1, &amounts(99, 9999, 9999));
        assert_eq!(ResourceMarket::committed(1), amounts(0, 0, 0));

        // Releasing with nothing committed is a no-op, not an error.
        ResourceMarket::release_capacity(&1, &amounts(1, 1, 1));
        assert_eq!(ResourceMarket::committed(1), amounts(0, 0, 0));

        // And capacity is usable again after a full release.
        assert_ok!(ResourceMarket::reserve_capacity(&1, &amounts(4, 1024, 512)));
    });
}

/// The leases of a withdrawn offer still run: a new offer starts with what
/// they hold, and their end releases it.
#[test]
fn withdrawing_and_announcing_again_keeps_what_leases_hold() {
    new_test_ext().execute_with(|| {
        activate(1);
        let announce = || {
            assert_ok!(ResourceMarket::announce_offer(
                RuntimeOrigin::signed(1),
                4,
                1024,
                512,
                BoundedVec::default()
            ));
            assert_ok!(ResourceMarket::declare_offer_gpu(
                RuntimeOrigin::signed(1),
                2,
                BoundedVec::try_from(b"nvidia-t4".to_vec()).unwrap()
            ));
        };
        let held = pallet_resource_market::CapacityCommitment {
            cpu: 3,
            ram: 1000,
            storage: 500,
        };
        announce();
        assert_ok!(ResourceMarket::reserve_capacity(&1, &held));
        assert_ok!(ResourceMarket::reserve_gpus(&1, 2));

        assert_ok!(ResourceMarket::remove_offer(RuntimeOrigin::signed(1)));
        assert_eq!(ResourceMarket::committed(1), held);
        announce();
        assert_eq!(ResourceMarket::committed(1), held);

        for (cpu, ram, storage) in [(2, 0, 0), (0, 25, 0), (0, 0, 13)] {
            let over = pallet_resource_market::CapacityCommitment { cpu, ram, storage };
            assert_noop!(
                ResourceMarket::reserve_capacity(&1, &over),
                Error::<Test>::CapacityExceeded
            );
        }
        assert_noop!(
            ResourceMarket::reserve_gpus(&1, 1),
            Error::<Test>::CapacityExceeded
        );

        ResourceMarket::release_capacity(&1, &held);
        ResourceMarket::release_gpus(&1, 2);
        assert!(!pallet_resource_market::Committed::<Test>::contains_key(1));
        assert!(!pallet_resource_market::CommittedGpus::<Test>::contains_key(1));
    });
}

#[test]
fn re_announcing_preserves_committed_capacity() {
    // PR #218 review M3 (the other half): a replacement offer must NOT
    // silently re-baseline the ledger -- commitments still back live
    // leases. Shrinking below the commitment leaves available capacity
    // negative (the scheduling slice excludes such a provider until
    // releases bring it back), which is the honest consequence.
    new_test_ext().execute_with(|| {
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            4,
            1024,
            512,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        assert_ok!(ResourceMarket::reserve_capacity(
            &1,
            &pallet_resource_market::CapacityCommitment {
                cpu: 3,
                ram: 768,
                storage: 384
            }
        ));
        // Shrink the offer below what is committed.
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            1,
            256,
            128,
            BoundedVec::try_from(vec![2]).unwrap()
        ));
        assert_eq!(
            ResourceMarket::committed(1),
            pallet_resource_market::CapacityCommitment {
                cpu: 3,
                ram: 768,
                storage: 384
            },
            "re-announcing must preserve the commitment ledger"
        );
        // And a further reservation is still refused against the smaller
        // offer (checked-add past the declared total errors).
        assert_noop!(
            ResourceMarket::reserve_capacity(
                &1,
                &pallet_resource_market::CapacityCommitment {
                    cpu: 1,
                    ram: 1,
                    storage: 1
                }
            ),
            Error::<Test>::CapacityExceeded
        );
    });
}

#[test]
fn reserve_and_release_emit_audit_events() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            4,
            1024,
            512,
            BoundedVec::try_from(vec![1]).unwrap()
        ));
        System::set_block_number(1);
        let amounts = pallet_resource_market::CapacityCommitment {
            cpu: 1,
            ram: 2,
            storage: 3,
        };
        assert_ok!(ResourceMarket::reserve_capacity(&1, &amounts));
        ResourceMarket::release_capacity(&1, &amounts);
        let events: Vec<_> = System::events()
            .into_iter()
            .filter(|e| {
                matches!(
                    &e.event,
                    RuntimeEvent::ResourceMarket(
                        pallet_resource_market::Event::CapacityReserved { .. }
                            | pallet_resource_market::Event::CapacityReleased { .. }
                    )
                )
            })
            .collect();
        assert_eq!(
            events.len(),
            2,
            "one CapacityReserved + one CapacityReleased"
        );
    });
}

// --- ADR-049 §2 / issue #337: no root-gated delegation remains ---

#[test]
fn only_the_providers_own_signed_calls_exist() {
    use frame_support::traits::GetCallName;
    // announce_offer_for, remove_offer_for and declare_offer_attributes_for
    // (call_index 2, 3, 5) are retired with AnnounceOrigin: the pallet's call
    // surface is exactly the provider-signed calls (declare_offer_gpu added
    // by ADR-054 §3.4, provider-signed like the others).
    let mut names = pallet_resource_market::Call::<Test>::get_call_names().to_vec();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "announce_offer",
            "declare_offer_attributes",
            "declare_offer_gpu",
            "remove_offer"
        ]
    );
}

#[test]
fn offer_calls_require_a_signed_provider_that_is_active() {
    new_test_ext().execute_with(|| {
        let capabilities = BoundedVec::try_from(vec![1]).unwrap();
        // Root is not a provider: the origin must be signed.
        assert_noop!(
            ResourceMarket::announce_offer(
                RuntimeOrigin::root(),
                2,
                1024,
                4096,
                capabilities.clone()
            ),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_noop!(
            ResourceMarket::remove_offer(RuntimeOrigin::root()),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_noop!(
            ResourceMarket::declare_offer_attributes(
                RuntimeOrigin::root(),
                zone("eu-west-1"),
                true
            ),
            sp_runtime::DispatchError::BadOrigin
        );
        // Never registered, let alone active.
        assert_noop!(
            ResourceMarket::announce_offer(
                RuntimeOrigin::signed(1),
                2,
                1024,
                4096,
                capabilities.clone()
            ),
            Error::<Test>::ProviderNotActive
        );
        activate(1);
        assert_noop!(
            ResourceMarket::announce_offer(
                RuntimeOrigin::signed(1),
                0,
                1024,
                4096,
                capabilities.clone()
            ),
            Error::<Test>::InvalidResources
        );
        // Attributes decorate an existing offer; they never create one.
        assert_noop!(
            ResourceMarket::declare_offer_attributes(
                RuntimeOrigin::signed(1),
                zone("eu-west-1"),
                true
            ),
            Error::<Test>::OfferNotFound
        );
        assert_ok!(ResourceMarket::announce_offer(
            RuntimeOrigin::signed(1),
            2,
            1024,
            4096,
            capabilities
        ));
        assert_ok!(ResourceMarket::declare_offer_attributes(
            RuntimeOrigin::signed(1),
            zone("eu-west-1"),
            true
        ));
        assert_eq!(ResourceMarket::offers(1).unwrap().zone, zone("eu-west-1"));
    });
}

fn gpu_class(name: &str) -> BoundedVec<u8, MaxGpuClassLen> {
    BoundedVec::try_from(name.as_bytes().to_vec()).unwrap()
}

fn announce(provider: u64, cpu: u32) {
    assert_ok!(ResourceMarket::announce_offer(
        RuntimeOrigin::signed(provider),
        cpu,
        1024,
        4096,
        BoundedVec::try_from(vec![1]).unwrap()
    ));
}

#[test]
fn a_new_offer_declares_no_gpu_and_replacement_preserves_a_declared_one() {
    new_test_ext().execute_with(|| {
        activate(1);
        announce(1, 2);
        let offer = ResourceMarket::offers(1).unwrap();
        assert_eq!(offer.gpu_count, 0);
        assert!(offer.gpu_class.is_empty());

        assert_ok!(ResourceMarket::declare_offer_gpu(
            RuntimeOrigin::signed(1),
            2,
            gpu_class("nvidia-a100-80g")
        ));
        announce(1, 4);
        let offer = ResourceMarket::offers(1).unwrap();
        assert_eq!(offer.cpu, 4);
        assert_eq!(offer.gpu_count, 2);
        assert_eq!(offer.gpu_class, gpu_class("nvidia-a100-80g"));
    });
}

#[test]
fn declare_offer_gpu_bounds_count_and_requires_a_consistent_class() {
    new_test_ext().execute_with(|| {
        activate(1);
        assert_noop!(
            ResourceMarket::declare_offer_gpu(RuntimeOrigin::signed(1), 1, gpu_class("nvidia-t4")),
            Error::<Test>::OfferNotFound
        );
        announce(1, 2);
        assert_noop!(
            ResourceMarket::declare_offer_gpu(RuntimeOrigin::signed(1), 17, gpu_class("nvidia-t4")),
            Error::<Test>::TooManyGpus
        );
        assert_noop!(
            ResourceMarket::declare_offer_gpu(RuntimeOrigin::signed(1), 1, gpu_class("")),
            Error::<Test>::GpuClassMismatch
        );
        assert_noop!(
            ResourceMarket::declare_offer_gpu(RuntimeOrigin::signed(1), 0, gpu_class("nvidia-t4")),
            Error::<Test>::GpuClassMismatch
        );
        assert_noop!(
            ResourceMarket::declare_offer_gpu(RuntimeOrigin::signed(1), 1, gpu_class("t4")),
            Error::<Test>::UnknownGpuClass
        );
        assert_ok!(ResourceMarket::declare_offer_gpu(
            RuntimeOrigin::signed(1),
            16,
            gpu_class("nvidia-t4")
        ));
        // (0, empty) withdraws the declaration.
        assert_ok!(ResourceMarket::declare_offer_gpu(
            RuntimeOrigin::signed(1),
            0,
            gpu_class("")
        ));
        assert_eq!(ResourceMarket::offers(1).unwrap().gpu_count, 0);
    });
}
