use crate::{
    self as pallet_provider_registry, BondStatus, Error, ProviderInspector, ProviderStatus,
};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types, traits::ConstU64,
    traits::ReservableCurrency,
};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        ProviderRegistry: pallet_provider_registry,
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
    // ADR-046 §3 (issue #230): the encryption-key deposit's tagged holds.
    type RuntimeHoldReason = RuntimeHoldReason;
}

parameter_types! {
    pub const MinStake: u64 = 100;
    pub const UnbondingPeriod: u64 = 5;
    // ADR-046 §3 (issue #230): the mock mirrors the runtime's wiring.
    pub const EncryptionKeyDeposit: u64 = 10;
}

// Mocks for the reserve-contamination guard's forward direction
// (`bond_stake` rejects an account that already has an open escrow as
// payer, or is a registered Network Validator). Controlled per-test,
// independent of `pallet-escrow`/`pallet-network-validator` -- this pallet
// carries no dependency on either, same narrow-trait pattern those two
// pallets already use for each other.
thread_local! {
    static OPEN_ESCROW_PAYERS: std::cell::RefCell<std::collections::BTreeSet<u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
    static REGISTERED_VALIDATORS: std::cell::RefCell<std::collections::BTreeSet<u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
    static PENDING_SLASHES: std::cell::RefCell<std::collections::BTreeSet<u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
    static NEW_BONDS: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub struct TestEscrowInspector;
impl crate::EscrowPayerInspector<u64> for TestEscrowInspector {
    fn has_open_escrow(payer: &u64) -> bool {
        OPEN_ESCROW_PAYERS.with(|set| set.borrow().contains(payer))
    }
}

pub struct TestValidatorInspector;
impl crate::ValidatorRegistrationInspector<u64> for TestValidatorInspector {
    fn is_registered(account: &u64) -> bool {
        REGISTERED_VALIDATORS.with(|set| set.borrow().contains(account))
    }
}

pub struct TestSlashInspector;
impl crate::ProviderSlashInspector<u64> for TestSlashInspector {
    fn has_pending_slash(provider: &u64) -> bool {
        PENDING_SLASHES.with(|set| set.borrow().contains(provider))
    }
    fn newly_bonded(provider: &u64) {
        NEW_BONDS.with(|list| list.borrow_mut().push(*provider));
    }
}

fn set_has_open_escrow(account: u64, value: bool) {
    OPEN_ESCROW_PAYERS.with(|set| {
        if value {
            set.borrow_mut().insert(account);
        } else {
            set.borrow_mut().remove(&account);
        }
    });
}

fn set_is_registered_validator(account: u64, value: bool) {
    REGISTERED_VALIDATORS.with(|set| {
        if value {
            set.borrow_mut().insert(account);
        } else {
            set.borrow_mut().remove(&account);
        }
    });
}

fn set_has_pending_slash(account: u64, value: bool) {
    PENDING_SLASHES.with(|set| {
        if value {
            set.borrow_mut().insert(account);
        } else {
            set.borrow_mut().remove(&account);
        }
    });
}

frame_support::parameter_types! {
    pub static AdjudicatorAccounts: Vec<u64> = vec![ADJUDICATOR];
}
pub struct Adjudicators;
impl frame_support::traits::SortedMembers<u64> for Adjudicators {
    fn sorted_members() -> Vec<u64> {
        AdjudicatorAccounts::get()
    }
}

impl crate::Config for Test {
    // ADR-049 Amendment 3: verification is a governance act. Root (the
    // rollback arm) OR the adjudicator account standing in for the
    // governance origin.
    type VerificationOrigin = frame_support::traits::EitherOfDiverse<
        frame_system::EnsureRoot<u64>,
        frame_system::EnsureSignedBy<Adjudicators, u64>,
    >;
    // ADR-049 stage C: root (rollback arm) OR the adjudicator account standing
    // in for the governance origin, so the tests can tell the two apart.
    type AdjudicationOrigin = frame_support::traits::EitherOfDiverse<
        frame_system::EnsureRoot<u64>,
        frame_system::EnsureSignedBy<Adjudicators, u64>,
    >;
    type SchedulableMirror = ();
    type Currency = Balances;
    // ADR-046 §3 (issue #230): the deposit's tagged hold + amount.
    type RuntimeHoldReason = RuntimeHoldReason;
    type KeyOwnership = ();
    type EncryptionKeyDeposit = EncryptionKeyDeposit;
    type EscrowInspector = TestEscrowInspector;
    type ValidatorInspector = TestValidatorInspector;
    type SlashInspector = TestSlashInspector;
    type MinStake = MinStake;
    type UnbondingPeriod = UnbondingPeriod;
    type WeightInfo = ();
}

/// Stands in for ADR-049's governance origin in this mock: satisfies
/// `AdjudicationOrigin` only.
const ADJUDICATOR: u64 = 99;
const PROVIDER: u64 = 1;
const OTHER_PROVIDER: u64 = 2;

fn new_test_ext() -> sp_io::TestExternalities {
    OPEN_ESCROW_PAYERS.with(|set| set.borrow_mut().clear());
    REGISTERED_VALIDATORS.with(|set| set.borrow_mut().clear());
    PENDING_SLASHES.with(|set| set.borrow_mut().clear());
    NEW_BONDS.with(|list| list.borrow_mut().clear());

    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(PROVIDER, 1_000_000), (OTHER_PROVIDER, 1_000_000)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(|| System::set_block_number(1));
    ext
}

fn register(provider: u64, key_byte: u8) {
    assert_ok!(ProviderRegistry::register_provider(
        RuntimeOrigin::signed(provider),
        [key_byte; 32]
    ));
}

fn register_and_verify(provider: u64, key_byte: u8) {
    register(provider, key_byte);
    assert_ok!(ProviderRegistry::set_status(
        RuntimeOrigin::root(),
        provider,
        ProviderStatus::Verified
    ));
}

// ---------------------------------------------------------------------
// Pre-existing registration/status tests
// ---------------------------------------------------------------------

#[test]
fn registration_is_the_providers_own_signed_call_and_emits_event() {
    new_test_ext().execute_with(|| {
        // ADR-049 stage D (issue #337): no privileged registration exists any
        // more -- root and unsigned origins are refused, only the provider's
        // own signature registers it.
        assert_noop!(
            ProviderRegistry::register_provider(RuntimeOrigin::root(), [1; 32]),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_noop!(
            ProviderRegistry::register_provider(RuntimeOrigin::none(), [1; 32]),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_ok!(ProviderRegistry::register_provider(
            RuntimeOrigin::signed(1),
            [1; 32]
        ));

        let provider = ProviderRegistry::providers(1).expect("provider is stored");
        assert_eq!(provider.owner, 1);
        assert_eq!(provider.public_key, [1; 32]);
        assert_eq!(provider.status, ProviderStatus::Registered);
        System::assert_last_event(RuntimeEvent::ProviderRegistry(
            crate::Event::ProviderRegistered { provider: 1 },
        ));
    });
}

/// ADR-049 Amendment 3's required test 6: a provider whose verification was
/// not granted (rejected or expired proposal) stays `Registered` and can be
/// verified later; nothing in the pallet latches a refusal.
#[test]
fn a_registered_provider_not_yet_verified_stays_registered_and_can_be_verified_later() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_noop!(
            ProviderRegistry::set_status(
                RuntimeOrigin::signed(OTHER_PROVIDER),
                PROVIDER,
                ProviderStatus::Verified
            ),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_eq!(status_of(PROVIDER), ProviderStatus::Registered);
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::signed(ADJUDICATOR),
            PROVIDER,
            ProviderStatus::Verified
        ));
        assert_eq!(status_of(PROVIDER), ProviderStatus::Verified);
    });
}

#[test]
fn a_self_registered_provider_still_needs_the_attested_verification_edge() {
    new_test_ext().execute_with(|| {
        assert_ok!(ProviderRegistry::register_provider(
            RuntimeOrigin::signed(1),
            [1; 32]
        ));
        // Registration alone grants nothing: the provider cannot verify or
        // activate itself, and a stranger cannot move it either.
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(1)),
            Error::<Test>::InvalidStatusTransition
        );
        assert_noop!(
            ProviderRegistry::set_status(RuntimeOrigin::signed(1), 1, ProviderStatus::Verified),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::root(),
            1,
            ProviderStatus::Verified
        ));
    });
}

#[test]
fn registration_enforces_owner_and_key_uniqueness() {
    new_test_ext().execute_with(|| {
        assert_ok!(ProviderRegistry::register_provider(
            RuntimeOrigin::signed(1),
            [1; 32]
        ));
        assert_noop!(
            ProviderRegistry::register_provider(RuntimeOrigin::signed(1), [2; 32]),
            Error::<Test>::AlreadyRegistered
        );
        assert_noop!(
            ProviderRegistry::register_provider(RuntimeOrigin::signed(2), [1; 32]),
            Error::<Test>::PublicKeyAlreadyRegistered
        );
        assert_noop!(
            ProviderRegistry::register_provider(RuntimeOrigin::signed(2), [0; 32]),
            Error::<Test>::InvalidPublicKey
        );
    });
}

#[test]
fn status_changes_require_root_and_follow_transition_graph() {
    new_test_ext().execute_with(|| {
        assert_ok!(ProviderRegistry::register_provider(
            RuntimeOrigin::signed(1),
            [1; 32]
        ));
        assert_noop!(
            ProviderRegistry::set_status(RuntimeOrigin::signed(1), 1, ProviderStatus::Verified),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(1)),
            Error::<Test>::InvalidStatusTransition
        );
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::root(),
            1,
            ProviderStatus::Verified
        ));
        // ADR-036: Verified -> Active now additionally requires a bond of
        // at least MinStake.
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(1),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(1)));
        assert!(<ProviderRegistry as ProviderInspector<u64>>::is_active(&1));
    });
}

// ---------------------------------------------------------------------
// ADR-036: bonding
// ---------------------------------------------------------------------

#[test]
fn bond_stake_requires_registered_provider() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            ProviderRegistry::bond_stake(RuntimeOrigin::signed(PROVIDER), MinStake::get()),
            Error::<Test>::ProviderNotFound
        );
    });
}

#[test]
fn bond_stake_first_call_requires_min_stake() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_noop!(
            ProviderRegistry::bond_stake(RuntimeOrigin::signed(PROVIDER), MinStake::get() - 1),
            Error::<Test>::InsufficientStake
        );
        assert!(ProviderRegistry::provider_bonds(PROVIDER).is_none());
    });
}

#[test]
fn bond_stake_top_up_allows_any_amount_once_bonded() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        // A top-up below MinStake is fine once the floor is already met.
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            1
        ));
        let bond = ProviderRegistry::provider_bonds(PROVIDER).expect("bond exists");
        assert_eq!(bond.stake, MinStake::get() + 1);
        assert_eq!(bond.status, BondStatus::Active);
    });
}

/// ADR-036 Amendment 2: a new bond answers for the rounds that follow it, so the
/// slashing pallet hears of it. A top-up is not a new bond.
#[test]
fn only_a_new_bond_is_announced_as_one() {
    new_test_ext().execute_with(|| {
        let new_bonds = || NEW_BONDS.with(|list| list.borrow().clone());
        let signed = RuntimeOrigin::signed(1);
        assert_ok!(ProviderRegistry::register_provider(signed.clone(), [1; 32]));
        assert_noop!(
            ProviderRegistry::bond_stake(signed.clone(), MinStake::get() - 1),
            crate::Error::<Test>::InsufficientStake
        );
        assert!(new_bonds().is_empty());
        assert_ok!(ProviderRegistry::bond_stake(
            signed.clone(),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::bond_stake(signed.clone(), 1));
        assert_eq!(new_bonds(), vec![1]);

        assert_ok!(ProviderRegistry::request_unbond(signed.clone()));
        System::set_block_number(System::block_number() + UnbondingPeriod::get());
        assert_ok!(ProviderRegistry::withdraw_unbonded(signed.clone()));
        assert_ok!(ProviderRegistry::bond_stake(signed, MinStake::get()));
        assert_eq!(new_bonds(), vec![1, 1]);
    });
}

#[test]
fn bond_stake_reserves_from_free_balance_and_emits_event() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        let free_before = Balances::free_balance(PROVIDER);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_eq!(
            Balances::free_balance(PROVIDER),
            free_before - MinStake::get()
        );
        assert_eq!(Balances::reserved_balance(PROVIDER), MinStake::get());
        System::assert_last_event(RuntimeEvent::ProviderRegistry(
            crate::Event::BondIncreased {
                provider: PROVIDER,
                added: MinStake::get(),
                total: MinStake::get(),
            },
        ));
    });
}

#[test]
fn bond_stake_rejects_insufficient_free_balance() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_noop!(
            ProviderRegistry::bond_stake(RuntimeOrigin::signed(PROVIDER), 10_000_000),
            Error::<Test>::InsufficientFreeBalance
        );
    });
}

#[test]
fn bond_stake_rejects_open_escrow_payer() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        set_has_open_escrow(PROVIDER, true);
        assert_noop!(
            ProviderRegistry::bond_stake(RuntimeOrigin::signed(PROVIDER), MinStake::get()),
            Error::<Test>::PayerHasOpenEscrow
        );
        assert!(ProviderRegistry::provider_bonds(PROVIDER).is_none());
    });
}

#[test]
fn bond_stake_rejects_registered_validator() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        set_is_registered_validator(PROVIDER, true);
        assert_noop!(
            ProviderRegistry::bond_stake(RuntimeOrigin::signed(PROVIDER), MinStake::get()),
            Error::<Test>::CallerIsRegisteredValidator
        );
        assert!(ProviderRegistry::provider_bonds(PROVIDER).is_none());
    });
}

#[test]
fn verified_to_active_requires_min_bond() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InsufficientBondForActive
        );
    });
}

/// A bond that has fallen below `MinStake` (via a slash) also blocks
/// `Verified -> Active` -- the check reads the live bond, not merely
/// "has bonded at least once".
#[test]
fn verified_to_active_rejects_bond_reduced_below_min_by_a_slash() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        let (slashed, _) = ProviderRegistry::slash_bond(&PROVIDER, 1);
        assert_eq!(slashed, 1);
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InsufficientBondForActive
        );
    });
}

#[test]
fn active_transition_succeeds_once_bonded() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
    });
}

// ---------------------------------------------------------------------
// ADR-036: unbonding
// ---------------------------------------------------------------------

#[test]
fn request_unbond_requires_existing_bond() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_noop!(
            ProviderRegistry::request_unbond(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::NotBonded
        );
    });
}

#[test]
fn request_unbond_sets_exiting_status_and_emits_event() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::request_unbond(RuntimeOrigin::signed(
            PROVIDER
        )));
        let bond = ProviderRegistry::provider_bonds(PROVIDER).expect("bond still exists");
        assert_eq!(
            bond.status,
            BondStatus::Exiting {
                available_at: 1 + UnbondingPeriod::get()
            }
        );
        System::assert_last_event(RuntimeEvent::ProviderRegistry(
            crate::Event::UnbondRequested {
                provider: PROVIDER,
                available_at: 1 + UnbondingPeriod::get(),
            },
        ));
    });
}

#[test]
fn request_unbond_rejects_double_exit() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::request_unbond(RuntimeOrigin::signed(
            PROVIDER
        )));
        assert_noop!(
            ProviderRegistry::request_unbond(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::AlreadyExiting
        );
    });
}

#[test]
fn request_unbond_rejects_pending_slash() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        set_has_pending_slash(PROVIDER, true);
        assert_noop!(
            ProviderRegistry::request_unbond(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::SlashPending
        );
    });
}

#[test]
fn withdraw_unbonded_requires_exiting_status() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_noop!(
            ProviderRegistry::withdraw_unbonded(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::NotExiting
        );
    });
}

#[test]
fn withdraw_unbonded_before_period_fails() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::request_unbond(RuntimeOrigin::signed(
            PROVIDER
        )));
        System::set_block_number(1 + UnbondingPeriod::get() - 1);
        assert_noop!(
            ProviderRegistry::withdraw_unbonded(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::UnbondingNotComplete
        );
    });
}

#[test]
fn withdraw_unbonded_releases_funds_and_removes_record() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        let free_before = Balances::free_balance(PROVIDER);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::request_unbond(RuntimeOrigin::signed(
            PROVIDER
        )));
        System::set_block_number(1 + UnbondingPeriod::get());
        assert_ok!(ProviderRegistry::withdraw_unbonded(RuntimeOrigin::signed(
            PROVIDER
        )));
        assert!(ProviderRegistry::provider_bonds(PROVIDER).is_none());
        assert_eq!(Balances::free_balance(PROVIDER), free_before);
        assert_eq!(Balances::reserved_balance(PROVIDER), 0);
        System::assert_last_event(RuntimeEvent::ProviderRegistry(
            crate::Event::BondWithdrawn {
                provider: PROVIDER,
                amount: MinStake::get(),
            },
        ));
    });
}

/// ADR-036 §6: a breach can be detected *after* unbonding has already
/// begun -- the check must be repeated at `withdraw_unbonded`, not only at
/// `request_unbond`.
#[test]
fn withdraw_unbonded_rechecks_pending_slash_detected_after_request() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::request_unbond(RuntimeOrigin::signed(
            PROVIDER
        )));
        System::set_block_number(1 + UnbondingPeriod::get());
        // Detected only now, after the exit request was already accepted.
        set_has_pending_slash(PROVIDER, true);
        assert_noop!(
            ProviderRegistry::withdraw_unbonded(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::SlashPending
        );
        assert!(ProviderRegistry::provider_bonds(PROVIDER).is_some());
    });
}

// ---------------------------------------------------------------------
// ADR-036: slash_bond (internal entry point)
// ---------------------------------------------------------------------

#[test]
fn slash_bond_reduces_stake_and_burns_the_imbalance() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            1_000
        ));
        let total_issuance_before = Balances::total_issuance();
        let (slashed, force_suspended) = ProviderRegistry::slash_bond(&PROVIDER, 150);
        assert_eq!(slashed, 150);
        assert!(!force_suspended);
        let bond = ProviderRegistry::provider_bonds(PROVIDER).expect("bond remains");
        assert_eq!(bond.stake, 850);
        assert_eq!(Balances::reserved_balance(PROVIDER), 850);
        assert_eq!(Balances::total_issuance(), total_issuance_before - 150);
    });
}

#[test]
fn slash_bond_caps_at_reserved_balance() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            100
        ));
        let (slashed, _) = ProviderRegistry::slash_bond(&PROVIDER, 10_000);
        assert_eq!(slashed, 100);
        let bond = ProviderRegistry::provider_bonds(PROVIDER).expect("bond remains, zeroed");
        assert_eq!(bond.stake, 0);
    });
}

#[test]
fn a_slash_leaves_other_reserved_balance_alone() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            100
        ));
        assert_ok!(<Balances as ReservableCurrency<u64>>::reserve(
            &PROVIDER, 50
        ));
        let (slashed, _) = ProviderRegistry::slash_bond(&PROVIDER, 10_000);
        assert_eq!(slashed, 100);
        assert_eq!(Balances::reserved_balance(PROVIDER), 50);
    });
}

#[test]
fn unbonding_takes_an_active_provider_out_of_service() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        bond(PROVIDER);
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
        assert_ok!(ProviderRegistry::request_unbond(RuntimeOrigin::signed(
            PROVIDER
        )));
        assert_eq!(status_of(PROVIDER), ProviderStatus::Verified);
        // An exiting bond does not back an activation.
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InsufficientBondForActive
        );
        System::set_block_number(System::block_number() + UnbondingPeriod::get());
        assert_ok!(ProviderRegistry::withdraw_unbonded(RuntimeOrigin::signed(
            PROVIDER
        )));
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InsufficientBondForActive
        );
        // A new bond does.
        bond(PROVIDER);
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
    });
}

#[test]
fn slash_bond_force_suspends_active_provider_when_below_min_stake() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
        let (_, force_suspended) = ProviderRegistry::slash_bond(&PROVIDER, 1);
        assert!(force_suspended);
        let provider = ProviderRegistry::providers(PROVIDER).expect("provider exists");
        assert_eq!(provider.status, ProviderStatus::Suspended);
        System::assert_last_event(RuntimeEvent::ProviderRegistry(
            crate::Event::StatusChanged {
                provider: PROVIDER,
                status: ProviderStatus::Suspended,
            },
        ));
    });
}

#[test]
fn slash_bond_does_not_suspend_when_stake_stays_at_or_above_min() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get() + 50
        ));
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
        let (_, force_suspended) = ProviderRegistry::slash_bond(&PROVIDER, 40);
        assert!(!force_suspended);
        let provider = ProviderRegistry::providers(PROVIDER).expect("provider exists");
        assert_eq!(provider.status, ProviderStatus::Active);
    });
}

#[test]
fn slash_bond_does_not_suspend_a_provider_that_is_not_active() {
    new_test_ext().execute_with(|| {
        // Registered but never verified/activated: still bonded, still
        // slashable, but there is no `Active` status to force out of.
        register(PROVIDER, 1);
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        let (slashed, force_suspended) = ProviderRegistry::slash_bond(&PROVIDER, 1);
        assert_eq!(slashed, 1);
        assert!(!force_suspended);
        let provider = ProviderRegistry::providers(PROVIDER).expect("provider exists");
        assert_eq!(provider.status, ProviderStatus::Registered);
    });
}

#[test]
fn slash_bond_on_unbonded_provider_is_a_noop() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        let (slashed, force_suspended) = ProviderRegistry::slash_bond(&PROVIDER, 100);
        assert_eq!(slashed, 0);
        assert!(!force_suspended);
    });
}

// ---------------------------------------------------------------------
// ADR-045 §3 (issue #229 slice 1): set_encryption_key
// ---------------------------------------------------------------------

fn encryption_key(byte: u8) -> [u8; crate::ENCRYPTION_KEY_LEN] {
    [byte; crate::ENCRYPTION_KEY_LEN]
}

#[test]
fn a_registered_provider_publishes_its_encryption_key() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        // No key yet: the v2 eligibility fact is absent.
        assert!(ProviderRegistry::encryption_key(PROVIDER).is_none());

        assert_ok!(ProviderRegistry::set_encryption_key(
            RuntimeOrigin::signed(PROVIDER),
            Box::new(encryption_key(7))
        ));
        assert_eq!(
            ProviderRegistry::encryption_key(PROVIDER),
            Some(encryption_key(7)),
            "the published key is stored verbatim -- the runtime treats it \
             as opaque (ADR-045 §3)"
        );
        System::assert_last_event(RuntimeEvent::ProviderRegistry(
            crate::Event::EncryptionKeySet { provider: PROVIDER },
        ));
    });
}

#[test]
fn an_unregistered_account_cannot_publish_an_encryption_key() {
    new_test_ext().execute_with(|| {
        // Account 9 was never registered (neither self-service nor
        // delegated): the call's gate is registration, nothing else.
        assert_noop!(
            ProviderRegistry::set_encryption_key(
                RuntimeOrigin::signed(9),
                Box::new(encryption_key(7))
            ),
            Error::<Test>::ProviderNotFound
        );
        assert!(ProviderRegistry::encryption_key(9).is_none());
    });
}

#[test]
fn the_all_zero_encryption_key_is_refused() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        // The fixed-size array enforces the 1216-byte length; the zero
        // key is the one pattern that is never a valid X-Wing public
        // key (register_provider's all-zero identity-key guard, same
        // shape).
        assert_noop!(
            ProviderRegistry::set_encryption_key(
                RuntimeOrigin::signed(PROVIDER),
                Box::new([0u8; crate::ENCRYPTION_KEY_LEN])
            ),
            Error::<Test>::InvalidEncryptionKey
        );
        assert!(ProviderRegistry::encryption_key(PROVIDER).is_none());
    });
}

#[test]
fn rotating_the_key_overwrites_and_keeps_working_while_suspended() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        // Active requires a bond (ADR-036 §1's Verified -> Active gate).
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::root(),
            PROVIDER,
            ProviderStatus::Suspended
        ));

        // First publish, then rotation: the second call OVERWRITES (the
        // erasure mechanism -- ADR-045 §6 / ADR-012 §4: the provider
        // destroys the old private key after rotating, and every
        // envelope encrypted to it becomes unreadable). The lifecycle
        // status does not gate the call: erasure must work while
        // suspended, and a first key is typically published before
        // activation.
        assert_ok!(ProviderRegistry::set_encryption_key(
            RuntimeOrigin::signed(PROVIDER),
            Box::new(encryption_key(7))
        ));
        assert_ok!(ProviderRegistry::set_encryption_key(
            RuntimeOrigin::signed(PROVIDER),
            Box::new(encryption_key(8))
        ));
        assert_eq!(
            ProviderRegistry::encryption_key(PROVIDER),
            Some(encryption_key(8)),
            "rotation overwrites: the stored key is the newest one"
        );
        System::assert_last_event(RuntimeEvent::ProviderRegistry(
            crate::Event::EncryptionKeySet { provider: PROVIDER },
        ));
    });
}

#[test]
fn two_providers_may_publish_the_same_encryption_key() {
    new_test_ext().execute_with(|| {
        // Judgment call, named in the PR: NO uniqueness check across
        // providers. The key is public by design, the HPKE info binds
        // every envelope to its lease and chain (ADR-045 §3), and a
        // shared key is the operator's own choice -- enforcing
        // uniqueness would need a reverse index plus
        // deletion-on-rotation, which neither eligibility nor erasure
        // needs.
        register(PROVIDER, 1);
        register(OTHER_PROVIDER, 2);
        assert_ok!(ProviderRegistry::set_encryption_key(
            RuntimeOrigin::signed(PROVIDER),
            Box::new(encryption_key(7))
        ));
        assert_ok!(ProviderRegistry::set_encryption_key(
            RuntimeOrigin::signed(OTHER_PROVIDER),
            Box::new(encryption_key(7))
        ));
        assert_eq!(
            ProviderRegistry::encryption_key(PROVIDER),
            ProviderRegistry::encryption_key(OTHER_PROVIDER)
        );
    });
}

// --- ADR-046 §3 (issue #230): the encryption-key deposit -----------------

#[test]
fn the_encryption_key_deposit_is_held_once_and_idempotent_on_rotation() {
    new_test_ext().execute_with(|| {
        use frame_support::traits::fungible::InspectHold;

        register(PROVIDER, 1);
        let reason: RuntimeHoldReason = crate::HoldReason::EncryptionKeyDeposit.into();
        let free_before = Balances::free_balance(PROVIDER);

        // The first publish: the deposit is held under its dedicated
        // reason (never a plain reserve -- ADR-046 §3).
        assert_ok!(ProviderRegistry::set_encryption_key(
            RuntimeOrigin::signed(PROVIDER),
            Box::new(encryption_key(7))
        ));
        assert_eq!(
            Balances::balance_on_hold(&reason, &PROVIDER),
            EncryptionKeyDeposit::get(),
            "the first publish holds the deposit"
        );
        assert_eq!(
            Balances::free_balance(PROVIDER),
            free_before - EncryptionKeyDeposit::get(),
            "the hold moved free balance"
        );

        // Rotation: the hold is per-(reason, account) -- re-holding the
        // fixed amount would double it, so the idempotency check skips
        // it. The deposit prices the state's EXISTENCE, which rotation
        // does not end.
        assert_ok!(ProviderRegistry::set_encryption_key(
            RuntimeOrigin::signed(PROVIDER),
            Box::new(encryption_key(8))
        ));
        assert_eq!(
            Balances::balance_on_hold(&reason, &PROVIDER),
            EncryptionKeyDeposit::get(),
            "rotation does not double the hold"
        );
        assert_eq!(
            Balances::free_balance(PROVIDER),
            free_before - EncryptionKeyDeposit::get(),
            "rotation moves no additional funds"
        );
        assert_eq!(
            ProviderRegistry::encryption_key(PROVIDER),
            Some(encryption_key(8)),
            "the rotation committed"
        );
    });
}

#[test]
fn an_under_funded_provider_cannot_publish_its_key() {
    new_test_ext().execute_with(|| {
        // Account 8: registered (the call's gate) but never endowed --
        // the Exact hold refuses it (the deposit is the anti-spam price
        // of the EncryptionKeys state; fees alone, charged per call,
        // would not bound it).
        register(8, 8);
        assert_noop!(
            ProviderRegistry::set_encryption_key(
                RuntimeOrigin::signed(8),
                Box::new(encryption_key(7))
            ),
            Error::<Test>::InsufficientKeyDepositFunds
        );
        assert!(ProviderRegistry::encryption_key(8).is_none());
    });
}

// ---------------------------------------------------------------------
// ADR-049 §3 stage C (issue #335): the status split, activate(), #192
// ---------------------------------------------------------------------

fn bond(provider: u64) {
    assert_ok!(ProviderRegistry::bond_stake(
        RuntimeOrigin::signed(provider),
        MinStake::get()
    ));
}

fn status_of(provider: u64) -> ProviderStatus {
    crate::Providers::<Test>::get(provider).unwrap().status
}

#[test]
fn activate_is_self_service_and_bond_gated() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);

        // Not bonded: refused.
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InsufficientBondForActive
        );
        // Only the provider itself: another account, an adjudicator and
        // root do not make a provider Active through this call.
        bond(PROVIDER);
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(OTHER_PROVIDER)),
            Error::<Test>::ProviderNotFound
        );
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::root()),
            sp_runtime::DispatchError::BadOrigin
        );

        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
        assert_eq!(status_of(PROVIDER), ProviderStatus::Active);
        System::assert_last_event(
            crate::Event::StatusChanged {
                provider: PROVIDER,
                status: ProviderStatus::Active,
            }
            .into(),
        );

        // Not repeatable.
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InvalidStatusTransition
        );
    });
}

#[test]
fn activate_requires_the_verified_status() {
    new_test_ext().execute_with(|| {
        register(PROVIDER, 1);
        bond(PROVIDER);
        // Registered, not yet Verified by governance: refused.
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InvalidStatusTransition
        );
        // Suspended providers are reinstated by adjudication, never by themselves.
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::root(),
            PROVIDER,
            ProviderStatus::Verified
        ));
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::signed(ADJUDICATOR),
            PROVIDER,
            ProviderStatus::Suspended
        ));
        assert_noop!(
            ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)),
            Error::<Test>::InvalidStatusTransition
        );
    });
}

#[test]
fn status_edges_are_split_by_origin() {
    new_test_ext().execute_with(|| {
        let adjudicator = || RuntimeOrigin::signed(ADJUDICATOR);
        register(PROVIDER, 1);
        bond(PROVIDER);

        // ADR-049 Amendment 3: verification goes through VerificationOrigin
        // (governance, root for the rollback release). A plain signed account
        // -- the provider included -- is refused.
        for outsider in [PROVIDER, OTHER_PROVIDER] {
            assert_noop!(
                ProviderRegistry::set_status(
                    RuntimeOrigin::signed(outsider),
                    PROVIDER,
                    ProviderStatus::Verified
                ),
                sp_runtime::DispatchError::BadOrigin
            );
        }
        assert_ok!(ProviderRegistry::set_status(
            adjudicator(),
            PROVIDER,
            ProviderStatus::Verified
        ));
        // Verified -> Active is self-service only: root, governance and the
        // provider through `set_status` are all refused, `activate()` works.
        for origin in [
            RuntimeOrigin::root(),
            adjudicator(),
            RuntimeOrigin::signed(PROVIDER),
        ] {
            assert_noop!(
                ProviderRegistry::set_status(origin, PROVIDER, ProviderStatus::Active),
                Error::<Test>::ActivationIsSelfService
            );
        }
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));

        // Punitive edges: a plain signed account (even the provider) is refused,
        // the adjudication origin passes.
        for outsider in [PROVIDER, OTHER_PROVIDER] {
            assert_noop!(
                ProviderRegistry::set_status(
                    RuntimeOrigin::signed(outsider),
                    PROVIDER,
                    ProviderStatus::Suspended
                ),
                sp_runtime::DispatchError::BadOrigin
            );
        }
        assert_ok!(ProviderRegistry::set_status(
            adjudicator(),
            PROVIDER,
            ProviderStatus::Suspended
        ));
        assert_ok!(ProviderRegistry::set_status(
            adjudicator(),
            PROVIDER,
            ProviderStatus::Active
        ));
        assert_ok!(ProviderRegistry::set_status(
            adjudicator(),
            PROVIDER,
            ProviderStatus::Removed
        ));
        // Rollback release: root still satisfies every edge.
        register(OTHER_PROVIDER, 2);
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::root(),
            OTHER_PROVIDER,
            ProviderStatus::Removed
        ));
    });
}

/// Issue #192: reinstatement (`Suspended -> Active`) is bond-gated like the
/// first activation -- a provider slashed below `MinStake` cannot be put
/// back into scheduling.
#[test]
fn reinstatement_requires_the_bond_issue_192() {
    new_test_ext().execute_with(|| {
        register_and_verify(PROVIDER, 1);
        bond(PROVIDER);
        assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(PROVIDER)));
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::signed(ADJUDICATOR),
            PROVIDER,
            ProviderStatus::Suspended
        ));

        // The stake falls below the minimum while suspended.
        let (_slashed, _forced) = ProviderRegistry::slash_bond(&PROVIDER, MinStake::get());
        assert_noop!(
            ProviderRegistry::set_status(
                RuntimeOrigin::signed(ADJUDICATOR),
                PROVIDER,
                ProviderStatus::Active
            ),
            Error::<Test>::InsufficientBondForActive
        );
        // Root is the rollback arm of the adjudication origin.
        assert_noop!(
            ProviderRegistry::set_status(RuntimeOrigin::root(), PROVIDER, ProviderStatus::Active),
            Error::<Test>::InsufficientBondForActive
        );
        assert_eq!(status_of(PROVIDER), ProviderStatus::Suspended);

        // Re-bonded: reinstatement passes.
        assert_ok!(ProviderRegistry::bond_stake(
            RuntimeOrigin::signed(PROVIDER),
            MinStake::get()
        ));
        assert_ok!(ProviderRegistry::set_status(
            RuntimeOrigin::signed(ADJUDICATOR),
            PROVIDER,
            ProviderStatus::Active
        ));
    });
}
