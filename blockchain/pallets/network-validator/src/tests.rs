use crate as pallet_network_validator;
use crate::ScoreDimension;
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, traits::ConstU64};
use sp_runtime::{BuildStorage, DispatchError};

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        NetworkValidator: pallet_network_validator,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountData = pallet_balances::AccountData<u64>;
    // The SDK mock prelude's DbWeight default is `()` -- 0/0, which made
    // every DbWeight-computed weight zero (issue #217's runtime-side
    // finding, same fix): wire the SDK's own benchmarked RocksDB
    // constants so the RoundSeed hook's charged weight is real and the
    // weight test below can assert it is not zero. The runtime wires the
    // same constant (blockchain/runtime/src/lib.rs's frame_system impl).
    type DbWeight = frame_support::weights::constants::RocksDbWeight;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type ExistentialDeposit = ConstU64<1>;
    type AccountStore = System;
}

parameter_types! {
    pub const MinStake: u64 = 100;
    pub const UnbondingPeriod: u64 = 5;
}

// Records what the scoring rounds pushed into reputation, so tests can
// assert the aggregate actually reached the reputation layer instead of
// only checking this pallet's own storage.
thread_local! {
    static RECORDED: std::cell::RefCell<Vec<(u64, ScoreDimension, u16)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

// Current per-(provider, dimension) score, so the double acts like a
// real reputation store and dispute rollbacks can be asserted.
thread_local! {
    static CURRENT: std::cell::RefCell<std::collections::BTreeMap<(u64, u8), u16>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

fn dimension_key(dimension: ScoreDimension) -> u8 {
    match dimension {
        ScoreDimension::Compute => 0,
        ScoreDimension::Storage => 1,
        ScoreDimension::Network => 2,
        ScoreDimension::Availability => 3,
        ScoreDimension::Reliability => 4,
    }
}

pub struct RecordingUpdater;
impl crate::ReputationUpdater<u64> for RecordingUpdater {
    fn record_dimension_score(
        provider: &u64,
        dimension: ScoreDimension,
        score_bps: u16,
    ) -> sp_runtime::DispatchResult {
        RECORDED.with(|recorded| {
            recorded
                .borrow_mut()
                .push((*provider, dimension, score_bps))
        });
        CURRENT.with(|current| {
            current
                .borrow_mut()
                .insert((*provider, dimension_key(dimension)), score_bps)
        });
        Ok(())
    }

    fn dimension_score(provider: &u64, dimension: ScoreDimension) -> u16 {
        CURRENT.with(|current| {
            current
                .borrow()
                .get(&(*provider, dimension_key(dimension)))
                .copied()
                .unwrap_or(0)
        })
    }
}

// Reward Points credited per validator, so tests can assert that only
// non-outlier submitters were paid.
thread_local! {
    static POINTS: std::cell::RefCell<std::collections::BTreeMap<u64, u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

pub struct RecordingRewards;
impl crate::ValidatorRewards<u64> for RecordingRewards {
    fn accrue(validator: &u64, points: u64) -> sp_runtime::DispatchResult {
        POINTS.with(|store| {
            *store.borrow_mut().entry(*validator).or_default() += points;
        });
        Ok(())
    }
}

fn points_of(validator: u64) -> u64 {
    POINTS.with(|store| store.borrow().get(&validator).copied().unwrap_or(0))
}

// Mock for the reserve-contamination guard's reverse direction
// (`register_validator` rejects an account with funds locked in an open
// escrow as payer). Controlled per-test via `set_has_open_escrow`,
// independent of `pallet-escrow` -- this pallet carries no dependency on
// it, same narrow-trait pattern as `RecordingUpdater`/`RecordingRewards`.
thread_local! {
    static OPEN_ESCROW_PAYERS: std::cell::RefCell<std::collections::BTreeSet<u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

pub struct TestEscrowInspector;
impl crate::EscrowPayerInspector<u64> for TestEscrowInspector {
    fn has_open_escrow(payer: &u64) -> bool {
        OPEN_ESCROW_PAYERS.with(|set| set.borrow().contains(payer))
    }
}

fn set_has_open_escrow(account: u64, has_open_escrow: bool) {
    OPEN_ESCROW_PAYERS.with(|set| {
        if has_open_escrow {
            set.borrow_mut().insert(account);
        } else {
            set.borrow_mut().remove(&account);
        }
    });
}

// ADR-036 §5: mock for the reserve-contamination guard's third edge
// (`register_validator` rejects an account with an open provider bond).
// Controlled per-test via `set_has_open_bond`, same shape as
// `TestEscrowInspector` above.
thread_local! {
    static BONDED_PROVIDERS: std::cell::RefCell<std::collections::BTreeSet<u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

pub struct TestProviderBondInspector;
impl pallet_provider_registry::ProviderBondInspector<u64> for TestProviderBondInspector {
    fn has_open_bond(provider: &u64) -> bool {
        BONDED_PROVIDERS.with(|set| set.borrow().contains(provider))
    }
}

/// Every account is a registered provider except [`UNREGISTERED`].
const UNREGISTERED: u64 = 4_242;

pub struct TestProviderInspector;
impl crate::ProviderInspector<u64> for TestProviderInspector {
    fn is_registered(provider: &u64) -> bool {
        *provider != UNREGISTERED
    }
}

fn set_has_open_bond(account: u64, has_open_bond: bool) {
    BONDED_PROVIDERS.with(|set| {
        if has_open_bond {
            set.borrow_mut().insert(account);
        } else {
            set.borrow_mut().remove(&account);
        }
    });
}

fn current_score(provider: u64, dimension: ScoreDimension) -> u16 {
    <RecordingUpdater as crate::ReputationUpdater<u64>>::dimension_score(&provider, dimension)
}

fn recorded() -> Vec<(u64, ScoreDimension, u16)> {
    RECORDED.with(|recorded| recorded.borrow().clone())
}

fn clear_recorded() {
    RECORDED.with(|recorded| recorded.borrow_mut().clear());
    CURRENT.with(|current| current.borrow_mut().clear());
    POINTS.with(|store| store.borrow_mut().clear());
}

parameter_types! {
    pub const MaxSubmissionsPerRound: u32 = 8;
    pub const MinQuorum: u32 = 3;
    pub const TargetCommitteeSize: u32 = 5;
    pub const MaxValidators: u32 = 16;
    pub const DisputeWindow: u64 = 20;
    pub const PointsPerAcceptedSubmission: u64 = 7;
    // ADR-047 §1 (issue #240): mirrors the runtime's ValidatorRoundLength
    // -- 100 blocks per round, the value the Go daemon reads back from
    // metadata. Round r therefore covers blocks [r*100, (r+1)*100).
    pub const RoundLength: u64 = 100;
    // Deliberately less than MinStake (100): a single upheld dispute must
    // not be able to wipe a validator's whole bond in one call (ADR-018
    // §3), and tests below rely on being able to observe partial slashes
    // across more than one incident.
    pub const SlashAmount: u64 = 40;
    pub const DisputeBond: u64 = 30;
    // Longer than a round, as in the runtime.
    pub const DisputeResolutionPeriod: u64 = 250;
    pub const MaxOpenDisputesPerAccount: u32 = 3;
}

#[derive(Clone, Debug, PartialEq)]
enum Told {
    Closed(u64, u64, u16, u32),
    Disputed(u64, u64),
    Settled(u64, u64, bool, Option<u16>),
}

thread_local! {
    static STORAGE_ROUNDS: std::cell::RefCell<Vec<Told>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn tell(what: Told) {
    STORAGE_ROUNDS.with(|calls| calls.borrow_mut().push(what));
}

pub struct RecordingStorageRounds;
impl crate::StorageRounds<u64> for RecordingStorageRounds {
    fn closed(provider: &u64, round: u64, score_bps: u16, submissions: u32) {
        tell(Told::Closed(*provider, round, score_bps, submissions));
    }
    fn disputed(provider: &u64, round: u64) {
        tell(Told::Disputed(*provider, round));
    }
    fn settled(provider: &u64, round: u64, overturned: bool, corrected_score_bps: Option<u16>) {
        tell(Told::Settled(
            *provider,
            round,
            overturned,
            corrected_score_bps,
        ));
    }
}

impl crate::Config for Test {
    type Currency = Balances;
    type SuspensionOrigin = frame_system::EnsureRoot<u64>;
    type ReputationUpdater = RecordingUpdater;
    type ValidatorRewards = RecordingRewards;
    type EscrowInspector = TestEscrowInspector;
    type ProviderBondInspector = TestProviderBondInspector;
    type ProviderInspector = TestProviderInspector;
    type StorageRounds = RecordingStorageRounds;
    type MinStake = MinStake;
    type UnbondingPeriod = UnbondingPeriod;
    type MaxSubmissionsPerRound = MaxSubmissionsPerRound;
    type MinQuorum = MinQuorum;
    type TargetCommitteeSize = TargetCommitteeSize;
    type MaxValidators = MaxValidators;
    type RoundLength = RoundLength;
    type DisputeWindow = DisputeWindow;
    type PointsPerAcceptedSubmission = PointsPerAcceptedSubmission;
    type SlashAmount = SlashAmount;
    type Departure = ();
    type DisputeBond = DisputeBond;
    type DisputeResolutionPeriod = DisputeResolutionPeriod;
    type MaxOpenDisputesPerAccount = MaxOpenDisputesPerAccount;
    type WeightInfo = ();
}

fn new_test_ext() -> sp_io::TestExternalities {
    // thread_local fixtures can outlive one #[test] fn if the test harness
    // reuses the same OS thread for a later test -- reset every one of
    // them here (mirroring pallet-escrow's `reset_fixtures`) rather than
    // relying on each test to remember to call `clear_recorded`/clear
    // `OPEN_ESCROW_PAYERS` itself.
    clear_recorded();
    OPEN_ESCROW_PAYERS.with(|set| set.borrow_mut().clear());
    BONDED_PROVIDERS.with(|set| set.borrow_mut().clear());
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(1, 1_000), (2, 1_000), (3, 50)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    storage.into()
}

#[test]
fn register_reserves_stake_and_marks_active() {
    new_test_ext().execute_with(|| {
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
        assert!(NetworkValidator::is_active(&1));
        assert_eq!(Balances::reserved_balance(1), 100);
        assert_eq!(Balances::free_balance(1), 900);
    });
}

#[test]
fn register_rejects_below_min_stake() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(1), 99),
            crate::Error::<Test>::InsufficientStake
        );
    });
}

#[test]
fn register_rejects_insufficient_free_balance() {
    new_test_ext().execute_with(|| {
        // Account 3 only has 50 total; registering 100 must fail on the
        // currency reserve, not silently succeed with an unbacked stake.
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(3), 100),
            crate::Error::<Test>::InsufficientFreeBalance
        );
    });
}

#[test]
fn register_rejects_double_registration() {
    new_test_ext().execute_with(|| {
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(1), 100),
            crate::Error::<Test>::AlreadyRegistered
        );
    });
}

// ---------------------------------------------------------------------
// Reserve-balance contamination guard, reverse direction:
// register_validator rejects an account that currently has funds locked
// in an open pallet-escrow escrow as payer -- symmetric to pallet-escrow's
// own fund_escrow guard (see this pallet's module doc comment).
// ---------------------------------------------------------------------

#[test]
fn register_rejects_payer_with_open_escrow() {
    new_test_ext().execute_with(|| {
        set_has_open_escrow(1, true);
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(1), 100),
            crate::Error::<Test>::PayerHasOpenEscrow
        );
        // No partial state: nothing reserved, no record created.
        assert_eq!(Balances::reserved_balance(1), 0);
        assert!(!NetworkValidator::is_active(&1));
    });
}

#[test]
fn register_succeeds_once_open_escrow_is_cleared() {
    new_test_ext().execute_with(|| {
        set_has_open_escrow(1, true);
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(1), 100),
            crate::Error::<Test>::PayerHasOpenEscrow
        );
        set_has_open_escrow(1, false);
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
        assert!(NetworkValidator::is_active(&1));
    });
}

// ---------------------------------------------------------------------
// ADR-036 §5: reserve-balance contamination guard, third edge --
// register_validator rejects an account with an open bond in
// pallet-provider-registry.
// ---------------------------------------------------------------------

#[test]
fn register_rejects_bonded_provider() {
    new_test_ext().execute_with(|| {
        set_has_open_bond(1, true);
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(1), 100),
            crate::Error::<Test>::CallerIsBondedProvider
        );
        assert_eq!(Balances::reserved_balance(1), 0);
        assert!(!NetworkValidator::is_active(&1));
    });
}

#[test]
fn register_succeeds_once_bond_is_cleared() {
    new_test_ext().execute_with(|| {
        set_has_open_bond(1, true);
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(1), 100),
            crate::Error::<Test>::CallerIsBondedProvider
        );
        set_has_open_bond(1, false);
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
        assert!(NetworkValidator::is_active(&1));
    });
}

#[test]
fn register_does_not_reject_an_unrelated_account_with_open_escrow() {
    new_test_ext().execute_with(|| {
        // Only account 1's own open-escrow status matters, not some other
        // account's.
        set_has_open_escrow(2, true);
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
    });
}

#[test]
fn exit_and_withdraw_flow_respects_unbonding_period() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(1)));
        // No longer active once exiting, even though the record still exists.
        assert!(!NetworkValidator::is_active(&1));
        assert_noop!(
            NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(1)),
            crate::Error::<Test>::UnbondingNotComplete
        );
        System::set_block_number(1 + UnbondingPeriod::get());
        assert_ok!(NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(
            1
        )));
        assert_eq!(Balances::reserved_balance(1), 0);
        assert_eq!(Balances::free_balance(1), 1_000);
        assert_noop!(
            NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(1)),
            crate::Error::<Test>::NotRegistered
        );
    });
}

#[test]
fn request_exit_is_not_idempotent_while_already_exiting() {
    new_test_ext().execute_with(|| {
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(1)));
        assert_noop!(
            NetworkValidator::request_exit(RuntimeOrigin::signed(1)),
            crate::Error::<Test>::AlreadyExiting
        );
    });
}

#[test]
fn suspend_and_reinstate_require_the_suspension_origin() {
    new_test_ext().execute_with(|| {
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(1),
            100
        ));
        assert_noop!(
            NetworkValidator::suspend(RuntimeOrigin::signed(2), 1),
            DispatchError::BadOrigin
        );
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), 1));
        assert!(!NetworkValidator::is_active(&1));
        assert_noop!(
            NetworkValidator::suspend(RuntimeOrigin::root(), 1),
            crate::Error::<Test>::NotActive
        );
        assert_noop!(
            NetworkValidator::reinstate(RuntimeOrigin::signed(2), 1),
            DispatchError::BadOrigin
        );
        assert_ok!(NetworkValidator::reinstate(RuntimeOrigin::root(), 1));
        assert!(NetworkValidator::is_active(&1));
    });
}

/// ADR-018 Amendment 4: a validator whose bond was slashed away has nothing at
/// stake, so governance cannot put it back on duty. It registers a new bond.
#[test]
fn a_validator_without_a_bond_is_not_reinstated() {
    new_test_ext().execute_with(|| {
        let signed = RuntimeOrigin::signed(1);
        assert_ok!(NetworkValidator::register_validator(signed.clone(), 100));
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), 1));
        crate::Validators::<Test>::mutate_extant(1, |record| record.stake = 0);
        assert_noop!(
            NetworkValidator::reinstate(RuntimeOrigin::root(), 1),
            crate::Error::<Test>::InsufficientStake
        );
        assert!(!NetworkValidator::is_active(&1));

        crate::Validators::<Test>::mutate_extant(1, |record| record.stake = 1);
        assert_ok!(NetworkValidator::reinstate(RuntimeOrigin::root(), 1));
    });
}

fn status(who: u64) -> Option<crate::ValidatorStatus<u64>> {
    crate::Validators::<Test>::get(who).map(|record| record.status)
}

/// Waits out the unbonding period of `who`, which is exiting, and withdraws.
fn leave(who: u64) {
    System::set_block_number(System::block_number() + UnbondingPeriod::get());
    assert_ok!(NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(
        who
    )));
}

/// ADR-018 Amendment 1: a suspended validator leaves with its bond and, if it
/// comes back, is still suspended until governance reinstates it.
#[test]
fn a_suspension_follows_an_account_that_leaves_and_returns() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let signed = RuntimeOrigin::signed(1);
        assert_ok!(NetworkValidator::register_validator(signed.clone(), 100));
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), 1));

        // Twice: it survives any number of departures.
        for _ in 0..2 {
            assert_ok!(NetworkValidator::request_exit(signed.clone()));
            leave(1);
            assert_eq!(Balances::reserved_balance(1), 0);
            assert_eq!(status(1), None);

            assert_ok!(NetworkValidator::register_validator(signed.clone(), 100));
            assert_eq!(status(1), Some(crate::ValidatorStatus::Suspended));
            assert!(!NetworkValidator::is_active(&1));
            assert!(crate::ActiveValidatorSet::<Test>::get().is_empty());
            // The status says it from here on.
            assert_eq!(crate::CarriedSuspensions::<Test>::iter().count(), 0);
            System::assert_last_event(crate::Event::ValidatorSuspended { validator: 1 }.into());
        }

        assert_ok!(NetworkValidator::reinstate(RuntimeOrigin::root(), 1));
        assert!(NetworkValidator::is_active(&1));
        assert_ok!(NetworkValidator::request_exit(signed.clone()));
        leave(1);
        assert_ok!(NetworkValidator::register_validator(signed, 100));
        assert!(NetworkValidator::is_active(&1));
    });
}

/// A registration that is refused leaves the suspension in place.
#[test]
fn a_refused_registration_does_not_end_a_suspension() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let signed = RuntimeOrigin::signed(1);
        assert_ok!(NetworkValidator::register_validator(signed.clone(), 100));
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), 1));
        assert_ok!(NetworkValidator::request_exit(signed.clone()));
        leave(1);
        assert_noop!(
            NetworkValidator::register_validator(signed, 1_000_000),
            crate::Error::<Test>::InsufficientFreeBalance
        );
    });
}

/// Asking to leave first does not avoid a suspension, and changes nothing about
/// the exit under way.
#[test]
fn an_exiting_validator_can_be_suspended() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let signed = RuntimeOrigin::signed(1);
        assert_ok!(NetworkValidator::register_validator(signed.clone(), 100));
        assert_ok!(NetworkValidator::request_exit(signed.clone()));
        let exiting = status(1);
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), 1));
        assert_eq!(status(1), exiting);
        assert_noop!(
            NetworkValidator::suspend(RuntimeOrigin::root(), 1),
            crate::Error::<Test>::NotActive
        );
        leave(1);
        assert_ok!(NetworkValidator::register_validator(signed, 100));
        assert_eq!(status(1), Some(crate::ValidatorStatus::Suspended));
    });
}

/// Governance can end the suspension of an account that is exiting or gone.
#[test]
fn reinstating_reaches_an_account_that_left() {
    for gone in [false, true] {
        new_test_ext().execute_with(|| {
            System::set_block_number(1);
            let signed = RuntimeOrigin::signed(1);
            assert_ok!(NetworkValidator::register_validator(signed.clone(), 100));
            assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), 1));
            assert_ok!(NetworkValidator::request_exit(signed.clone()));
            if gone {
                leave(1);
            }
            let before = status(1);
            assert_noop!(
                NetworkValidator::reinstate(RuntimeOrigin::signed(2), 1),
                DispatchError::BadOrigin
            );
            assert_ok!(NetworkValidator::reinstate(RuntimeOrigin::root(), 1));
            assert_eq!(status(1), before);
            assert!(crate::ActiveValidatorSet::<Test>::get().is_empty());
            if !gone {
                leave(1);
            }
            assert_ok!(NetworkValidator::register_validator(signed, 100));
            assert!(NetworkValidator::is_active(&1));
        });
    }
}

#[test]
fn unregistered_account_is_never_active() {
    new_test_ext().execute_with(|| {
        assert!(!NetworkValidator::is_active(&42));
    });
}

// --- Scoring: committee assignment, evidence, aggregation (ADR-011 §1/§3/§5) ---

const PROVIDER: u64 = 1;
const ROUND: u64 = 7;

/// ADR-047 §1 (issue #240): at the mock's RoundLength = 100, ROUND covers
/// blocks [700, 800). `submit_evidence` admits a round only while the
/// chain is in that round or the one immediately after it (the one-round
/// grace), so this puts the chain at the first block of ROUND -- evidence
/// submitted from here lands in the current round. Returns the block.
fn enter_scoring_round() -> u64 {
    let block = ROUND * RoundLength::get();
    System::set_block_number(block);
    block
}

/// The first block of ROUND + 2: ROUND accepts no more evidence, so it closes
/// on `MinQuorum` submissions, and it is still inside the closing window.
/// Returns the block.
fn enter_closing_round() -> u64 {
    let block = (ROUND + 2) * RoundLength::get();
    System::set_block_number(block);
    block
}

/// Registers `count` validators (accounts 10..10+count), all funded and
/// active, so scoring tests start from a realistic validator set.
fn register_validators(count: u64) -> Vec<u64> {
    (10..10 + count)
        .inspect(|&account| {
            Balances::force_set_balance(RuntimeOrigin::root(), account, 1_000).expect("fund");
            NetworkValidator::register_validator(RuntimeOrigin::signed(account), 100)
                .expect("register");
        })
        .collect()
}

/// The validators actually assigned to score PROVIDER in ROUND. Tests
/// submit from these rather than from arbitrary accounts, because slots
/// are assigned rather than self-selected.
fn committee() -> Vec<u64> {
    NetworkValidator::committee(&PROVIDER, ROUND)
}

/// Each validator challenges with its own freshly random payload in
/// production (`internal/networkvalidator`), so its `payload_hash` is its
/// own. Deriving the test hash from the validator id keeps that property:
/// a shared constant here would make every multi-validator test submit
/// evidence that is, by the pallet's own definition, copied.
fn payload_hash_for(validator: u64) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&validator.to_le_bytes());
    hash
}

fn submit(validator: u64, dimension: ScoreDimension, score: u16) -> sp_runtime::DispatchResult {
    NetworkValidator::submit_evidence(
        RuntimeOrigin::signed(validator),
        PROVIDER,
        ROUND,
        dimension,
        score,
        10,
        payload_hash_for(validator),
    )
    .map(|_| ())
    .map_err(|error| error.error)
}

#[test]
fn committee_is_deterministic_bounded_and_excludes_the_provider() {
    new_test_ext().execute_with(|| {
        // Register the provider itself as a validator too, to prove it is
        // filtered out of its own committee.
        Balances::force_set_balance(RuntimeOrigin::root(), PROVIDER, 1_000).expect("fund");
        assert_ok!(NetworkValidator::register_validator(
            RuntimeOrigin::signed(PROVIDER),
            100
        ));
        register_validators(8);

        let first = committee();
        assert_eq!(
            first.len(),
            TargetCommitteeSize::get() as usize,
            "committee must be exactly the target size when enough validators exist"
        );
        assert!(
            !first.contains(&PROVIDER),
            "a provider must never be assigned to score itself"
        );
        let mut distinct = first.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), first.len(), "members must be distinct");
        // Pure function of committed state: same inputs, same committee.
        assert_eq!(first, committee());
        // A different round yields a different draw (not a fixed set).
        assert_ne!(first, NetworkValidator::committee(&PROVIDER, ROUND + 1));
    });
}

#[test]
fn committee_shrinks_gracefully_when_few_validators_exist() {
    new_test_ext().execute_with(|| {
        let validators = register_validators(2); // fewer than TargetCommitteeSize
        let assigned = committee();
        assert_eq!(assigned.len(), 2);
        for member in &assigned {
            assert!(validators.contains(member));
        }
    });
}

#[test]
fn suspended_and_exiting_validators_leave_the_committee_pool() {
    new_test_ext().execute_with(|| {
        let validators = register_validators(6);
        assert_eq!(crate::ActiveValidatorSet::<Test>::get().len(), 6);

        assert_ok!(NetworkValidator::suspend(
            RuntimeOrigin::root(),
            validators[0]
        ));
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(
            validators[1]
        )));
        let pool = crate::ActiveValidatorSet::<Test>::get();
        assert_eq!(pool.len(), 4);
        assert!(!pool.contains(&validators[0]));
        assert!(!pool.contains(&validators[1]));
        assert!(!committee().contains(&validators[0]));
        assert!(!committee().contains(&validators[1]));

        // Reinstatement puts a validator back in the pool.
        assert_ok!(NetworkValidator::reinstate(
            RuntimeOrigin::root(),
            validators[0]
        ));
        assert!(crate::ActiveValidatorSet::<Test>::get().contains(&validators[0]));
    });
}

#[test]
fn evidence_requires_an_active_validator() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        // Account 2 is funded but never registered as a validator.
        assert_noop!(
            submit(2, ScoreDimension::Compute, 5_000),
            crate::Error::<Test>::NotAnActiveValidator
        );
    });
}

#[test]
fn an_unassigned_validator_cannot_submit() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        let validators = register_validators(8);
        let assigned = committee();
        let outsider = validators
            .iter()
            .find(|candidate| !assigned.contains(candidate))
            .copied()
            .expect("with 8 validators and a committee of 5 some are unassigned");
        assert_noop!(
            submit(outsider, ScoreDimension::Compute, 5_000),
            crate::Error::<Test>::NotAssignedToRound
        );
    });
}

#[test]
fn a_suspended_validator_cannot_submit_evidence() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        let member = committee()[0];
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), member));
        assert_noop!(
            submit(member, ScoreDimension::Compute, 5_000),
            crate::Error::<Test>::NotAnActiveValidator
        );
    });
}

#[test]
fn a_validator_cannot_score_itself() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        let member = committee()[0];
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(member),
                member, // provider == validator
                ROUND,
                ScoreDimension::Compute,
                10_000,
                10,
                [1; 32]
            ),
            crate::Error::<Test>::SelfScoringForbidden
        );
    });
}

#[test]
fn evidence_rejects_duplicate_replayed_and_out_of_range_submissions() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        let member = committee()[0];
        assert_noop!(
            submit(member, ScoreDimension::Compute, 10_001), // > 100.00%
            crate::Error::<Test>::ScoreOutOfBounds
        );
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(member),
                PROVIDER,
                ROUND,
                ScoreDimension::Compute,
                5_000,
                0, // no samples backing the claim
                [1; 32]
            ),
            crate::Error::<Test>::InvalidSampleCount
        );
        assert_ok!(submit(member, ScoreDimension::Compute, 5_000));
        // Same validator, same (provider, round, dimension) -> replay.
        assert_noop!(
            submit(member, ScoreDimension::Compute, 9_000),
            crate::Error::<Test>::DuplicateSubmission
        );
        // A different dimension in the same round is a separate slot.
        assert_ok!(submit(member, ScoreDimension::Storage, 9_000));
    });
}

#[test]
fn equal_payload_hashes_are_accepted() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        let (first, second) = (assigned[0], assigned[1]);

        assert_ok!(submit(first, ScoreDimension::Compute, 5_000));
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(second),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute,
            5_000,
            10,
            payload_hash_for(first),
        ));
    });
}

#[test]
fn a_round_cannot_close_below_quorum() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        // Only two of the five assigned validators report; MinQuorum is 3.
        for member in assigned.iter().take(2) {
            assert_ok!(submit(*member, ScoreDimension::Compute, 5_000));
        }
        enter_closing_round();
        assert_noop!(
            NetworkValidator::close_round(
                RuntimeOrigin::signed(assigned[0]),
                PROVIDER,
                ROUND,
                ScoreDimension::Compute
            ),
            crate::Error::<Test>::QuorumNotReached
        );
        // Nothing may reach reputation from a sub-quorum round.
        assert!(recorded().is_empty());
    });
}

#[test]
fn closing_a_round_records_the_median() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        // One low outlier (0), one high outlier (10_000), three observations
        // at 6_000. A plain mean would be 5_600; the median is 6_000.
        for (member, score) in assigned.iter().zip([0u16, 6_000, 6_000, 6_000, 10_000]) {
            assert_ok!(submit(*member, ScoreDimension::Compute, score));
        }
        let closing_block = enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));

        let result = crate::Rounds::<Test>::get((PROVIDER, ROUND, ScoreDimension::Compute))
            .expect("round result is stored");
        assert_eq!(result.score_bps, 6_000, "the score is the median");
        assert_eq!(result.submissions, 5);
        assert_eq!(result.committee_target, TargetCommitteeSize::get());
        assert_eq!(result.closed_at, closing_block);
        // The aggregate reached the reputation layer exactly once.
        assert_eq!(recorded(), vec![(PROVIDER, ScoreDimension::Compute, 6_000)]);
        // Raw submissions are cleared once aggregated.
        assert!(
            crate::Evidence::<Test>::get((PROVIDER, ROUND, ScoreDimension::Compute)).is_empty()
        );
    });
}

#[test]
fn a_closed_round_rejects_new_evidence_and_cannot_close_twice() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        for member in assigned.iter().take(3) {
            assert_ok!(submit(*member, ScoreDimension::Availability, 7_000));
        }
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Availability
        ));
        assert_noop!(
            NetworkValidator::close_round(
                RuntimeOrigin::signed(assigned[0]),
                PROVIDER,
                ROUND,
                ScoreDimension::Availability
            ),
            crate::Error::<Test>::RoundAlreadyClosed
        );
        // A late but legitimately assigned validator cannot reopen or
        // influence a final round, even while the round still takes evidence.
        System::set_block_number((ROUND + 1) * RoundLength::get());
        assert_noop!(
            submit(assigned[4], ScoreDimension::Availability, 0),
            crate::Error::<Test>::RoundAlreadyClosed
        );
        // Exactly one reputation update, despite the repeated attempts.
        assert_eq!(recorded().len(), 1);
    });
}

// ADR-046 §2: a validator duty that succeeds is refunded when the scored
// account holds a provider bond; a refused or repeated call keeps its fee.
fn duty_evidence(validator: u64) -> frame_support::dispatch::DispatchResultWithPostInfo {
    NetworkValidator::submit_evidence(
        RuntimeOrigin::signed(validator),
        PROVIDER,
        ROUND,
        ScoreDimension::Compute,
        7_000,
        10,
        payload_hash_for(validator),
    )
}

fn duty_close(validator: u64) -> frame_support::dispatch::DispatchResultWithPostInfo {
    NetworkValidator::close_round(
        RuntimeOrigin::signed(validator),
        PROVIDER,
        ROUND,
        ScoreDimension::Compute,
    )
}

#[test]
fn successful_duties_about_a_bonded_provider_are_free_and_repeats_are_not() {
    use frame_support::dispatch::Pays;
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        set_has_open_bond(PROVIDER, true);
        let assigned = committee();
        for member in assigned.iter().take(3) {
            assert_eq!(duty_evidence(*member).expect("accepted").pays_fee, Pays::No);
        }
        let repeated = duty_evidence(assigned[0]).expect_err("duplicate");
        assert_eq!(repeated.post_info.pays_fee, Pays::Yes);

        enter_closing_round();
        assert_eq!(duty_close(assigned[0]).expect("closed").pays_fee, Pays::No);
        let again = duty_close(assigned[1]).expect_err("already closed");
        assert_eq!(again.post_info.pays_fee, Pays::Yes);
    });
}

#[test]
fn duties_about_an_account_without_a_bond_keep_their_fee() {
    use frame_support::dispatch::Pays;
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        for member in assigned.iter().take(3) {
            assert_eq!(
                duty_evidence(*member).expect("accepted").pays_fee,
                Pays::Yes
            );
        }
        enter_closing_round();
        assert_eq!(duty_close(assigned[0]).expect("closed").pays_fee, Pays::Yes);
    });
}

#[test]
fn closing_requires_an_active_validator() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        for member in assigned.iter().take(3) {
            assert_ok!(submit(*member, ScoreDimension::Network, 5_000));
        }
        enter_closing_round();
        assert_noop!(
            NetworkValidator::close_round(
                RuntimeOrigin::signed(2),
                PROVIDER,
                ROUND,
                ScoreDimension::Network
            ),
            crate::Error::<Test>::NotAnActiveValidator
        );
    });
}

#[test]
fn a_quorum_of_a_larger_committee_leaves_one_submission_little_say() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        // Three submissions for five seats, and a score held of 0: no single
        // submission moves it.
        for (member, score) in assigned.iter().take(3).zip([0u16, 4_200, 10_000]) {
            assert_ok!(submit(*member, ScoreDimension::Storage, score));
        }
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Storage
        ));
        assert_eq!(recorded(), vec![(PROVIDER, ScoreDimension::Storage, 0)]);
    });
}

#[test]
fn the_active_set_is_bounded() {
    new_test_ext().execute_with(|| {
        // MaxValidators is 16.
        register_validators(16);
        Balances::force_set_balance(RuntimeOrigin::root(), 99, 1_000).expect("fund");
        assert_noop!(
            NetworkValidator::register_validator(RuntimeOrigin::signed(99), 100),
            crate::Error::<Test>::TooManyValidators
        );
    });
}

// ---------------------------------------------------------------------
// ADR-047 §1 (issue #240): rounds belong to the runtime. Before this,
// `round` was a plain caller-supplied number the pallet never tied to
// the block, so a cartel of MinQuorum validators could search round
// numbers offline for one whose committee favoured them, submit chosen
// scores for it, and close it. Rounds are now `block_number /
// RoundLength`: evidence is admissible only for the current round or the
// one immediately before it, and only ended rounds inside the bounded
// closing window may close.
// ---------------------------------------------------------------------

#[test]
fn current_round_is_block_number_divided_by_round_length_at_every_boundary() {
    new_test_ext().execute_with(|| {
        // The same boundary table the Go daemon pins in
        // control-plane/internal/networkvalidator/round_test.go: at and
        // across every round boundary, both sides must derive the same
        // round. That agreement is what lets the daemon submit evidence
        // for a round the runtime will admit.
        for (block, want_round) in [
            (0_u64, 0_u64),
            (1, 0),
            (99, 0),
            (100, 1),
            (101, 1),
            (199, 1),
            (200, 2),
            (12_345, 123),
            (999_999, 9_999),
        ] {
            System::set_block_number(block);
            assert_eq!(
                NetworkValidator::current_round().expect("RoundLength is nonzero"),
                want_round,
                "block {block} should be round {want_round}"
            );
        }
    });
}

#[test]
fn evidence_for_a_future_round_is_rejected() {
    new_test_ext().execute_with(|| {
        enter_scoring_round(); // block 700 -> round 7
        register_validators(6);
        let member = committee()[0];
        // Round 8 has not started yet.
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(member),
                PROVIDER,
                ROUND + 1,
                ScoreDimension::Compute,
                5_000,
                10,
                payload_hash_for(member)
            ),
            crate::Error::<Test>::RoundNotOpen
        );
        // Nor can an absurd round number (the old attack's extreme case)
        // reach any state: u64::MAX is not the current round.
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(member),
                PROVIDER,
                u64::MAX,
                ScoreDimension::Compute,
                5_000,
                10,
                payload_hash_for(member)
            ),
            crate::Error::<Test>::RoundNotOpen
        );
    });
}

#[test]
fn evidence_for_a_round_older_than_the_grace_is_rejected() {
    new_test_ext().execute_with(|| {
        register_validators(6);
        let member = NetworkValidator::committee(&PROVIDER, ROUND)[0];
        // Block 900 -> round 9. ROUND (7) is two rounds old: the
        // one-round grace (round 8) has expired, so the evidence is no
        // longer admissible even though the validator is assigned.
        System::set_block_number(9 * RoundLength::get());
        assert_noop!(
            submit(member, ScoreDimension::Compute, 5_000),
            crate::Error::<Test>::RoundNotOpen
        );
    });
}

#[test]
fn evidence_for_the_current_or_previous_round_is_accepted() {
    new_test_ext().execute_with(|| {
        enter_scoring_round(); // block 700 -> round 7 = ROUND, current
        register_validators(6);
        let committee = NetworkValidator::committee(&PROVIDER, ROUND);
        assert_ok!(submit(committee[0], ScoreDimension::Compute, 5_000));

        // Block 800 -> round 8: ROUND is now the immediately previous
        // round -- still admissible, that is the one-round grace for
        // evidence gathered at a boundary.
        System::set_block_number(8 * RoundLength::get());
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(committee[1]),
            PROVIDER,
            ROUND,
            ScoreDimension::Storage,
            5_000,
            10,
            payload_hash_for(committee[1])
        ));

        // Block 900 -> round 9: the grace has expired (see
        // evidence_for_a_round_older_than_the_grace_is_rejected above);
        // a third committee member cannot still file for ROUND.
        System::set_block_number(9 * RoundLength::get());
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(committee[2]),
                PROVIDER,
                ROUND,
                ScoreDimension::Reliability,
                5_000,
                10,
                payload_hash_for(committee[2])
            ),
            crate::Error::<Test>::RoundNotOpen
        );
    });
}

#[test]
fn close_round_rejects_a_round_that_has_not_ended() {
    new_test_ext().execute_with(|| {
        enter_scoring_round(); // block 700 -> round 7
        register_validators(6);
        let assigned = committee();
        for member in assigned.iter().take(3) {
            assert_ok!(submit(*member, ScoreDimension::Compute, 5_000));
        }
        // Quorum exists, but the chain is still in round 7: the round has
        // not ended, so it cannot close yet.
        assert_noop!(
            NetworkValidator::close_round(
                RuntimeOrigin::signed(assigned[0]),
                PROVIDER,
                ROUND,
                ScoreDimension::Compute
            ),
            crate::Error::<Test>::RoundNotEnded
        );
        // One block into round 8: ended and inside the window -> closes.
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
    });
}

#[test]
fn close_round_rejects_a_round_outside_the_closing_window() {
    new_test_ext().execute_with(|| {
        enter_scoring_round(); // block 700 -> round 7
        register_validators(6);
        let assigned = committee();
        for member in assigned.iter().take(3) {
            assert_ok!(submit(*member, ScoreDimension::Compute, 5_000));
            assert_ok!(submit(*member, ScoreDimension::Storage, 5_000));
        }
        // The window edge: round 7 stays closable while
        // current_round() <= 7 + ROUND_CLOSE_WINDOW_ROUNDS = 10, i.e. up
        // to block (7 + 4) * 100 - 1 = 1099 (round 10).
        System::set_block_number(
            (ROUND + 1 + crate::ROUND_CLOSE_WINDOW_ROUNDS) * RoundLength::get() - 1,
        );
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        // One block later the chain is in round 11 -- four rounds past
        // round 7: the Storage evidence for ROUND is stranded, exactly
        // the bound ADR-047 §1 asks for.
        System::set_block_number(
            (ROUND + 1 + crate::ROUND_CLOSE_WINDOW_ROUNDS) * RoundLength::get(),
        );
        assert_noop!(
            NetworkValidator::close_round(
                RuntimeOrigin::signed(assigned[0]),
                PROVIDER,
                ROUND,
                ScoreDimension::Storage
            ),
            crate::Error::<Test>::RoundOutsideClosingWindow
        );
    });
}

#[test]
fn a_cartel_searching_round_numbers_cannot_reach_a_round_outside_the_current_window() {
    new_test_ext().execute_with(|| {
        // The attack (issue #240): MinQuorum validators colluding with a
        // provider search round numbers offline for one whose committee
        // gives the cartel quorum, then submit and close it with chosen
        // scores. Step 1 -- the offline search -- is pure computation and
        // still works; what must no longer be possible is step 2:
        // reaching that round on-chain.
        register_validators(6);
        let cartel: Vec<u64> = (10..10 + MinQuorum::get() as u64).collect();
        // Committee size 5 out of 6 candidates: every committee excludes
        // exactly one validator, so a round gives the cartel quorum
        // (>= MinQuorum slots) exactly when the excluded one is not a
        // cartel member. The search over 0..64 must find one.
        let mut grind_round = None;
        for candidate in 0..64_u64 {
            let members = NetworkValidator::committee(&PROVIDER, candidate);
            let cartel_slots = members
                .iter()
                .filter(|member| cartel.contains(member))
                .count() as u32;
            if cartel_slots >= MinQuorum::get() {
                grind_round = Some(candidate);
                break;
            }
        }
        let grind_round = grind_round.expect(
            "with 6 validators and a committee of 5, some round in 0..64 gives the cartel quorum",
        );

        // Park the chain five rounds past the grind target: neither the
        // current round nor its predecessor.
        System::set_block_number((grind_round + 5) * RoundLength::get());
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(cartel[0]),
                PROVIDER,
                grind_round,
                ScoreDimension::Compute,
                10_000,
                10,
                payload_hash_for(cartel[0])
            ),
            crate::Error::<Test>::RoundNotOpen
        );

        // Control: the only rounds still reachable are the current one
        // (and its predecessor) whatever their committees look like. With
        // 6 validators and a committee of 5, the current round's committee
        // always shares at least 5 + 3 - 6 = 2 members with the cartel,
        // so a cartel member is guaranteed to exist on it -- and its
        // evidence is admitted like anyone else's.
        let current = NetworkValidator::current_round().expect("RoundLength is nonzero");
        let assigned_now = NetworkValidator::committee(&PROVIDER, current);
        let member = assigned_now
            .iter()
            .find(|candidate| cartel.contains(candidate))
            .copied()
            .expect("a committee of 5 out of 6 validators always overlaps a cartel of 3");
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(member),
            PROVIDER,
            current,
            ScoreDimension::Compute,
            10_000,
            10,
            payload_hash_for(member)
        ));
    });
}

// --- Disputes (ADR-011 §5) ---

/// Closes a round at `score`, returning the committee, so dispute tests
/// start from a real Final round. ADR-047 §1 (issue #240) requires the
/// round to have ended before it can close, so this drives the chain
/// through both phases: submissions while ROUND is current, the close
/// once ROUND has ended and is inside the closing window.
fn close_round_at(dimension: ScoreDimension, score: u16) -> Vec<u64> {
    enter_scoring_round();
    let assigned = committee();
    for member in assigned.iter().take(3) {
        assert_ok!(submit(*member, dimension, score));
    }
    enter_closing_round();
    assert_ok!(NetworkValidator::close_round(
        RuntimeOrigin::signed(assigned[0]),
        PROVIDER,
        ROUND,
        dimension
    ));
    assigned
}

#[test]
fn a_dispute_rolls_reputation_back_to_the_pre_round_value() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        // Establish a prior value via an earlier round -- ROUND - 1, which
        // covers blocks [600, 700) at RoundLength = 100. Its evidence is
        // submitted while it is current (block 650, inside round 6), and
        // it is closed once it has ended (block 700 puts the chain in
        // ROUND, one round past ROUND - 1 and inside that round's closing
        // window).
        System::set_block_number((ROUND - 1) * RoundLength::get() + 50);
        register_validators(6);
        let prior = NetworkValidator::committee(&PROVIDER, ROUND - 1);
        for member in prior.iter() {
            assert_ok!(NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(*member),
                PROVIDER,
                ROUND - 1,
                ScoreDimension::Compute,
                3_000,
                10,
                payload_hash_for(*member)
            ));
        }
        System::set_block_number(ROUND * RoundLength::get());
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(prior[0]),
            PROVIDER,
            ROUND - 1,
            ScoreDimension::Compute
        ));
        let before_disputed_round = current_score(PROVIDER, ScoreDimension::Compute);
        assert_eq!(before_disputed_round, 3_000);

        close_round_at(ScoreDimension::Compute, 9_000);
        assert_eq!(current_score(PROVIDER, ScoreDimension::Compute), 9_000);

        // The provider contests its own score.
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(PROVIDER),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        assert_eq!(
            current_score(PROVIDER, ScoreDimension::Compute),
            before_disputed_round,
            "a contested score must stop influencing reputation immediately"
        );
        let result =
            crate::Rounds::<Test>::get((PROVIDER, ROUND, ScoreDimension::Compute)).expect("round");
        assert_eq!(result.status, crate::RoundStatus::Disputed);
    });
}

#[test]
fn only_the_provider_or_a_committee_member_may_dispute() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        let validators = register_validators(8);
        let assigned = close_round_at(ScoreDimension::Network, 5_000);
        let outsider = validators
            .iter()
            .find(|candidate| !assigned.contains(candidate))
            .copied()
            .expect("some validators are unassigned");

        assert_noop!(
            NetworkValidator::dispute_round(
                RuntimeOrigin::signed(outsider),
                PROVIDER,
                ROUND,
                ScoreDimension::Network
            ),
            crate::Error::<Test>::NotEntitledToDispute
        );
        // A validator that sat on the committee may dispute.
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(assigned[1]),
            PROVIDER,
            ROUND,
            ScoreDimension::Network
        ));
    });
}

#[test]
fn a_suspended_committee_member_can_neither_attest_nor_dispute() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(8);
        let assigned = close_round_at(ScoreDimension::Network, 5_000);
        assert_ok!(NetworkValidator::suspend(
            RuntimeOrigin::root(),
            assigned[1]
        ));
        assert_noop!(
            submit(assigned[1], ScoreDimension::Compute, 5_000),
            crate::Error::<Test>::NotAnActiveValidator
        );
        assert_noop!(
            NetworkValidator::close_round(
                RuntimeOrigin::signed(assigned[1]),
                PROVIDER,
                ROUND,
                ScoreDimension::Compute
            ),
            crate::Error::<Test>::NotAnActiveValidator
        );
        assert_noop!(
            NetworkValidator::dispute_round(
                RuntimeOrigin::signed(assigned[1]),
                PROVIDER,
                ROUND,
                ScoreDimension::Network
            ),
            crate::Error::<Test>::NotEntitledToDispute
        );
        // Leaving does not give the right back.
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(
            assigned[1]
        )));
        assert_noop!(
            NetworkValidator::dispute_round(
                RuntimeOrigin::signed(assigned[1]),
                PROVIDER,
                ROUND,
                ScoreDimension::Network
            ),
            crate::Error::<Test>::NotEntitledToDispute
        );
    });
}

#[test]
fn a_dispute_must_land_inside_the_window() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close_round_at(ScoreDimension::Storage, 5_000);
        // close_round_at closed ROUND at block (ROUND + 2) * 100; the
        // dispute window runs DisputeWindow blocks past that.
        System::set_block_number((ROUND + 2) * RoundLength::get() + DisputeWindow::get() + 1);
        assert_noop!(
            NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                ROUND,
                ScoreDimension::Storage
            ),
            crate::Error::<Test>::DisputeWindowClosed
        );
    });
}

#[test]
fn a_round_cannot_be_disputed_twice() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close_round_at(ScoreDimension::Reliability, 5_000);
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(PROVIDER),
            PROVIDER,
            ROUND,
            ScoreDimension::Reliability
        ));
        assert_noop!(
            NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                ROUND,
                ScoreDimension::Reliability
            ),
            crate::Error::<Test>::AlreadyDisputed
        );
    });
}

#[test]
fn disputing_an_unknown_round_fails() {
    new_test_ext().execute_with(|| {
        register_validators(6);
        assert_noop!(
            NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                999,
                ScoreDimension::Compute
            ),
            crate::Error::<Test>::RoundNotFound
        );
    });
}

/// Lower or higher than the score the provider had before the round, 6_000.
#[test]
fn upholding_a_dispute_records_the_corrected_score() {
    for corrected in [2_000, 8_000] {
        new_test_ext().execute_with(|| {
            clear_recorded();
            assert_ok!(
                <RecordingUpdater as crate::ReputationUpdater<u64>>::record_dimension_score(
                    &PROVIDER,
                    ScoreDimension::Compute,
                    6_000,
                )
            );
            disputed_round(&[9_000, 9_000, 9_000, 9_000, 9_000]);
            assert_eq!(current_score(PROVIDER, ScoreDimension::Compute), 6_000);
            assert_ok!(rule(true, Some(corrected)));
            let result = crate::Rounds::<Test>::get((PROVIDER, ROUND, ScoreDimension::Compute))
                .expect("round");
            assert_eq!(result.status, crate::RoundStatus::DisputeUpheld);
            assert_eq!(result.score_bps, 9_000, "what the committee said stays");
            assert_eq!(current_score(PROVIDER, ScoreDimension::Compute), corrected);
        });
    }
}

/// A penalty from outside the rounds stays through a dispute and its end.
#[test]
fn a_dispute_keeps_a_penalty_applied_meanwhile() {
    let penalise = || {
        let score = current_score(PROVIDER, ScoreDimension::Compute);
        assert_ok!(
            <RecordingUpdater as crate::ReputationUpdater<u64>>::record_dimension_score(
                &PROVIDER,
                ScoreDimension::Compute,
                score - 500,
            )
        );
    };
    for (ruling, settled) in [(Some(true), 2_000), (Some(false), 9_000), (None, 9_000)] {
        new_test_ext().execute_with(|| {
            clear_recorded();
            register_validators(6);
            assert_ok!(
                <RecordingUpdater as crate::ReputationUpdater<u64>>::record_dimension_score(
                    &PROVIDER,
                    ScoreDimension::Compute,
                    6_000,
                )
            );
            close_round_at(ScoreDimension::Compute, 9_000);
            penalise();
            assert_ok!(NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                ROUND,
                ScoreDimension::Compute
            ));
            assert_eq!(current_score(PROVIDER, ScoreDimension::Compute), 5_500);
            penalise();
            assert_ok!(match ruling {
                Some(uphold) => rule(uphold, uphold.then_some(settled)),
                None => {
                    System::set_block_number(
                        System::block_number() + DisputeResolutionPeriod::get(),
                    );
                    NetworkValidator::expire_dispute(
                        RuntimeOrigin::signed(77),
                        PROVIDER,
                        ROUND,
                        ScoreDimension::Compute,
                    )
                }
            });
            assert_eq!(
                current_score(PROVIDER, ScoreDimension::Compute),
                settled - 1_000
            );
        });
    }
}

/// A newer round has set the score since: the ruling leaves it.
#[test]
fn upholding_an_older_round_leaves_the_newer_score() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        disputed_round(&[9_000, 9_000, 9_000, 9_000, 9_000]);
        crate::LatestClosedRound::<Test>::insert(PROVIDER, ScoreDimension::Compute, ROUND + 1);
        <RecordingUpdater as crate::ReputationUpdater<u64>>::record_dimension_score(
            &PROVIDER,
            ScoreDimension::Compute,
            7_000,
        )
        .expect("recorded");
        assert_ok!(rule(true, Some(2_000)));
        assert_eq!(current_score(PROVIDER, ScoreDimension::Compute), 7_000);
    });
}

#[test]
fn rejecting_a_dispute_reapplies_the_aggregate() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close_round_at(ScoreDimension::Compute, 9_000);
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(PROVIDER),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        assert_ne!(current_score(PROVIDER, ScoreDimension::Compute), 9_000);
        assert_ok!(NetworkValidator::resolve_dispute(
            RuntimeOrigin::root(),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute,
            false,
            None
        ));
        let result =
            crate::Rounds::<Test>::get((PROVIDER, ROUND, ScoreDimension::Compute)).expect("round");
        assert_eq!(result.status, crate::RoundStatus::DisputeRejected);
        assert_eq!(current_score(PROVIDER, ScoreDimension::Compute), 9_000);
    });
}

// ADR-018: upholding a dispute slashes exactly the validators whose
// submission was counted into the wrong aggregate -- not every committee
// member, and never more than what was actually reserved.
/// Closes ROUND with `scores` from the first seats and disputes it.
fn disputed_round(scores: &[u16]) -> Vec<u64> {
    register_validators(6);
    enter_scoring_round();
    let assigned = submit_scores(scores);
    enter_closing_round();
    assert_ok!(close_compute(assigned[0]));
    assert_ok!(NetworkValidator::dispute_round(
        RuntimeOrigin::signed(PROVIDER),
        PROVIDER,
        ROUND,
        ScoreDimension::Compute
    ));
    assigned
}

fn rule(uphold: bool, corrected: Option<u16>) -> sp_runtime::DispatchResult {
    NetworkValidator::resolve_dispute(
        RuntimeOrigin::root(),
        PROVIDER,
        ROUND,
        ScoreDimension::Compute,
        uphold,
        corrected,
    )
}

#[test]
fn an_upheld_dispute_slashes_those_far_from_the_corrected_score() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        // 4_500 is exactly at the tolerance from 4_000, 4_501 is past it.
        let assigned = disputed_round(&[4_000, 4_500, 4_501, 10_000, 10_000]);
        let issuance = <Balances as frame_support::traits::Currency<u64>>::total_issuance();

        assert_ok!(rule(true, Some(4_000)));

        for (seat, validator) in assigned.iter().enumerate() {
            let expected = if seat < 2 {
                100
            } else {
                100 - SlashAmount::get()
            };
            assert_eq!(
                Balances::reserved_balance(*validator),
                expected,
                "seat {seat}"
            );
            assert_eq!(
                crate::Validators::<Test>::get(validator)
                    .expect("still registered")
                    .stake,
                expected
            );
        }
        assert_eq!(
            <Balances as frame_support::traits::Currency<u64>>::total_issuance(),
            issuance - 3 * SlashAmount::get(),
            "slashed funds are burned (ADR-018 §3)"
        );
    });
}

#[test]
fn upholding_needs_a_score_in_range() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        disputed_round(&[4_000, 4_000, 4_000]);
        assert_noop!(
            rule(true, None),
            crate::Error::<Test>::CorrectedScoreRequired
        );
        assert_noop!(
            rule(true, Some(10_001)),
            crate::Error::<Test>::ScoreOutOfBounds
        );
        assert_ok!(rule(false, None));
    });
}

#[test]
fn every_submitter_is_held_while_the_round_is_disputed() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        let assigned = disputed_round(&[0, 5_000, 5_000, 5_000, 10_000]);
        for validator in &assigned {
            assert_eq!(
                crate::ValidatorHolds::<Test>::get(validator)
                    .expect("held")
                    .open_disputes,
                1
            );
        }
        assert_ok!(rule(false, None));
        for validator in &assigned {
            assert_eq!(
                crate::ValidatorHolds::<Test>::get(validator)
                    .expect("held")
                    .open_disputes,
                0
            );
        }
    });
}

#[test]
fn a_round_without_stored_scores_slashes_those_it_lists() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        let assigned = disputed_round(&[4_000, 4_000, 4_000]);
        crate::RoundScores::<Test>::remove((PROVIDER, ROUND, ScoreDimension::Compute));
        assert_ok!(rule(true, None));
        for validator in &assigned[..3] {
            assert_eq!(
                Balances::reserved_balance(*validator),
                100 - SlashAmount::get()
            );
        }
    });
}

#[test]
fn rejecting_a_dispute_slashes_no_one() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close_round_at(ScoreDimension::Compute, 9_000);
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(PROVIDER),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        assert_ok!(NetworkValidator::resolve_dispute(
            RuntimeOrigin::root(),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute,
            false,
            None
        ));
        for validator in 10u64..16 {
            assert_eq!(
                Balances::reserved_balance(validator),
                100,
                "rejecting a dispute must leave every validator's stake untouched"
            );
        }
    });
}

// A slash that exhausts a validator's reserved stake must force-suspend
// them -- otherwise a zero-stake validator would keep collecting
// committee assignments until someone notices and calls `suspend`
// manually (ADR-018 §3).
#[test]
fn a_slash_that_exhausts_stake_force_suspends_the_validator() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        let validators = register_validators(6);
        // Balance reserved for something else, which no slash may reach.
        for validator in &validators {
            assert_ok!(<Balances as frame_support::traits::ReservableCurrency<u64>>::reserve(
                validator, 30
            ));
        }
        // Two upheld disputes at SlashAmount=40 against a stake of 100
        // leaves 20; a third removes exactly what's left and must zero
        // the stake and force-suspend, not underflow or error.
        //
        // ADR-047 §1 (issue #240): each round must be evidenced while it
        // is current and closed only once it has ended, so the chain
        // walks forward one round per iteration: submit at round*100,
        // close at (round+1)*100 (ended, every seat in), dispute inside the
        // 20-block window at the same block.
        for round in [7u64, 8u64, 9u64] {
            let assigned = NetworkValidator::committee(&PROVIDER, round);
            System::set_block_number(round * RoundLength::get());
            for member in assigned.iter() {
                assert_ok!(NetworkValidator::submit_evidence(
                    RuntimeOrigin::signed(*member),
                    PROVIDER,
                    round,
                    ScoreDimension::Compute,
                    9_000,
                    10,
                    payload_hash_for(*member)
                ));
            }
            System::set_block_number((round + 1) * RoundLength::get());
            assert_ok!(NetworkValidator::close_round(
                RuntimeOrigin::signed(assigned[0]),
                PROVIDER,
                round,
                ScoreDimension::Compute
            ));
            assert_ok!(NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                round,
                ScoreDimension::Compute
            ));
            assert_ok!(NetworkValidator::resolve_dispute(
                RuntimeOrigin::root(),
                PROVIDER,
                round,
                ScoreDimension::Compute,
                true,
            Some(0)
            ));
        }

        // Every validator counted in all three rounds must now be suspended,
        // its stake at zero -- assert on the set, since who sits on each
        // committee is not chosen by this test.
        let mut any_suspended = false;
        for validator in &validators {
            let record = crate::Validators::<Test>::get(validator).expect("still registered");
            if record.stake == 0 {
                assert_eq!(
                    record.status,
                    crate::ValidatorStatus::Suspended,
                    "a validator slashed to zero stake must be force-suspended"
                );
                assert_eq!(
                    Balances::reserved_balance(validator),
                    30,
                    "the slash stops at the bond"
                );
                assert!(
                    !crate::ActiveValidatorSet::<Test>::get().contains(validator),
                    "a force-suspended validator must leave the active set (no further committee assignments)"
                );
                any_suspended = true;
            }
        }
        assert!(
            any_suspended,
            "three upheld disputes against a stake of 100 at SlashAmount=40 must zero out someone's stake"
        );
    });
}

/// The same rule for a validator that is already leaving when its bond runs out.
#[test]
fn a_slash_that_exhausts_the_stake_of_an_exiting_validator_is_remembered() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        enter_scoring_round();
        for member in committee() {
            assert_ok!(submit(member, ScoreDimension::Compute, 9_000));
        }
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(committee()[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        let counted =
            crate::RoundSubmitters::<Test>::get((&PROVIDER, ROUND, ScoreDimension::Compute));
        for validator in &counted {
            crate::Validators::<Test>::mutate(validator, |record| {
                record.as_mut().unwrap().stake = SlashAmount::get();
            });
        }
        let (leaving, staying) = (counted[0], counted[1]);
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(
            leaving
        )));
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(PROVIDER),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        assert_ok!(NetworkValidator::resolve_dispute(
            RuntimeOrigin::root(),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute,
            true,
            Some(0)
        ));
        assert_eq!(status(staying), Some(crate::ValidatorStatus::Suspended));
        assert!(matches!(
            status(leaving),
            Some(crate::ValidatorStatus::Exiting { .. })
        ));
        assert_eq!(
            crate::CarriedSuspensions::<Test>::iter_keys().collect::<Vec<_>>(),
            vec![leaving]
        );
    });
}

#[test]
fn resolving_requires_governance_and_an_actual_dispute() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        let assigned = close_round_at(ScoreDimension::Compute, 9_000);
        // Not disputed yet.
        assert_noop!(
            NetworkValidator::resolve_dispute(
                RuntimeOrigin::root(),
                PROVIDER,
                ROUND,
                ScoreDimension::Compute,
                true,
                Some(0)
            ),
            crate::Error::<Test>::NotDisputed
        );
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(PROVIDER),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        // A validator cannot settle its own dispute.
        assert_noop!(
            NetworkValidator::resolve_dispute(
                RuntimeOrigin::signed(assigned[0]),
                PROVIDER,
                ROUND,
                ScoreDimension::Compute,
                true,
                Some(0)
            ),
            DispatchError::BadOrigin
        );
    });
}

// --- Validator reward accrual (ADR-011 §5) ---

#[test]
fn only_submissions_surviving_trimming_are_rewarded() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        // Sorted by score, the 0 and the 10_000 are trimmed; the three
        // 6_000s survive and are the only ones paid.
        let scores = [0u16, 6_000, 6_000, 6_000, 10_000];
        for (member, score) in assigned.iter().zip(scores) {
            assert_ok!(submit(*member, ScoreDimension::Compute, score));
        }
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));

        let low_outlier = assigned[0];
        let high_outlier = assigned[4];
        assert_eq!(points_of(low_outlier), 0, "a low outlier earns nothing");
        assert_eq!(points_of(high_outlier), 0, "a high outlier earns nothing");
        for member in assigned.iter().take(4).skip(1) {
            assert_eq!(
                points_of(*member),
                PointsPerAcceptedSubmission::get(),
                "a non-outlier submitter is rewarded exactly once"
            );
        }
    });
}

#[test]
fn round_closed_event_reports_how_many_were_rewarded() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        for member in assigned.iter().take(3) {
            assert_ok!(submit(*member, ScoreDimension::Network, 5_000));
        }
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Network
        ));
        // Three submissions -> one trimmed at each end -> one rewarded.
        let rewarded: u64 = assigned
            .iter()
            .take(3)
            .map(|member| points_of(*member))
            .sum();
        assert_eq!(rewarded, PointsPerAcceptedSubmission::get());
    });
}

#[test]
fn tied_scores_are_trimmed_deterministically() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = committee();
        // All-equal scores: the mean is unambiguous, and the tie-break on
        // validator id must make the choice of who gets trimmed stable
        // rather than dependent on submission order.
        for member in assigned.iter() {
            assert_ok!(submit(*member, ScoreDimension::Storage, 5_000));
        }
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(assigned[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Storage
        ));
        assert_eq!(recorded(), vec![(PROVIDER, ScoreDimension::Storage, 5_000)]);
        // Five submitted, two trimmed, three paid.
        let paid = assigned
            .iter()
            .filter(|member| points_of(**member) > 0)
            .count();
        assert_eq!(paid, 3);
        // The trimmed pair is the lowest and highest validator id, since
        // all scores tie.
        let mut sorted = assigned.clone();
        sorted.sort_unstable();
        assert_eq!(points_of(sorted[0]), 0);
        assert_eq!(points_of(sorted[4]), 0);
    });
}

// ---------------------------------------------------------------------
// ADR-047 §2 (issue #231): per-round committee seeds. At the first
// block of each round the on_initialize hook stores
// RoundSeed[round] = parent_hash (one bounded write per round, pruned
// after the closing window), and committee()'s draw folds the seed in
// -- blake2_256((provider, round, nth, RoundSeed[round])) -- so a
// round's committee is unpredictable until that round starts. Rounds
// with no stored seed (round 0; the round in progress when the
// mechanism's runtime upgrade lands) keep the pre-§2 draw.
// ---------------------------------------------------------------------

/// The mock runtime's Hash type, built from a single repeated byte so
/// tests can name the seed they planted.
fn ph(b: u8) -> <Test as frame_system::Config>::Hash {
    [b; 32].into()
}

/// Drive the pallet's on_initialize hook for `block`, planting `parent`
/// as the block's parent -- what frame_system's initialize does before
/// any pallet hook runs on a real block.
fn run_on_initialize(block: u64, parent: [u8; 32]) {
    System::set_block_number(block);
    frame_system::Pallet::<Test>::set_parent_hash(parent.into());
    <NetworkValidator as frame_support::traits::Hooks<u64>>::on_initialize(block);
}

/// Independent mirror of the committee draw over ADR-047 §2's exact
/// formula, built from raw SCALE bytes rather than through the pallet's
/// own machinery: the AccountId's encoding (u64 in this mock) ++ round
/// (u64 LE) ++ nth (u32 LE) ++ the 32 raw seed bytes (when the round
/// has one), blake2_256 of that, first 8 bytes read little-endian as an
/// index into the remaining candidates, drawn without replacement.
fn expected_committee(provider: u64, round: u64, set: &[u64], seed: Option<[u8; 32]>) -> Vec<u64> {
    let mut candidates: Vec<u64> = set.iter().copied().filter(|c| *c != provider).collect();
    let wanted = (TargetCommitteeSize::get() as usize).min(candidates.len());
    let mut committee = Vec::new();
    for nth in 0..wanted {
        let mut input = Vec::new();
        input.extend_from_slice(&provider.to_le_bytes());
        input.extend_from_slice(&round.to_le_bytes());
        input.extend_from_slice(&(nth as u32).to_le_bytes());
        if let Some(seed) = seed {
            input.extend_from_slice(&seed);
        }
        let digest = sp_io::hashing::blake2_256(&input);
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&digest[..8]);
        let index = (u64::from_le_bytes(raw) % candidates.len() as u64) as usize;
        committee.push(candidates.remove(index));
    }
    committee
}

#[test]
fn round_seed_is_written_only_at_the_first_block_of_each_round() {
    new_test_ext().execute_with(|| {
        // Block 100 = round 1's first block: the seed is the parent
        // hash, and round 0 gets nothing (its first block is genesis,
        // which is built without executing the block -- on_initialize
        // never runs for it).
        run_on_initialize(100, [0xAA; 32]);
        assert_eq!(
            pallet_network_validator::RoundSeed::<Test>::get(1),
            Some(ph(0xAA))
        );
        assert!(pallet_network_validator::RoundSeed::<Test>::get(0).is_none());

        // Mid-round (block 150 = round 1): no write, existing seed
        // untouched.
        run_on_initialize(150, [0xBB; 32]);
        assert_eq!(
            pallet_network_validator::RoundSeed::<Test>::get(1),
            Some(ph(0xAA))
        );
        assert!(pallet_network_validator::RoundSeed::<Test>::get(2).is_none());

        // Block 200 = round 2's first block: a second seed; different
        // rounds carry different seeds (the chain produces a different
        // parent hash per block).
        run_on_initialize(200, [0xCC; 32]);
        assert_eq!(
            pallet_network_validator::RoundSeed::<Test>::get(2),
            Some(ph(0xCC))
        );
        assert_ne!(
            pallet_network_validator::RoundSeed::<Test>::get(1),
            pallet_network_validator::RoundSeed::<Test>::get(2)
        );
    });
}

#[test]
fn round_seed_pruning_is_bounded_one_seed_per_round() {
    new_test_ext().execute_with(|| {
        // Drive 15 consecutive round boundaries. After the hook runs
        // for round r, the map holds exactly the seeds of rounds
        // max(1, r - ROUND_CLOSE_WINDOW_ROUNDS - SEED_EXTRA_ROUNDS)..=r.
        // One insert and one removal per round -- no unbounded growth.
        let kept = crate::ROUND_CLOSE_WINDOW_ROUNDS + crate::SEED_EXTRA_ROUNDS;
        for round in 1..=15u64 {
            run_on_initialize(round * RoundLength::get(), [round as u8; 32]);
            let oldest_survivor = round.saturating_sub(kept);
            for probe in 0..=round {
                let present = pallet_network_validator::RoundSeed::<Test>::get(probe).is_some();
                if probe >= oldest_survivor && probe >= 1 {
                    assert!(present, "seed {probe} should survive at round {round}");
                } else {
                    assert!(
                        !present,
                        "seed {probe} should be pruned or never written at round {round}"
                    );
                }
            }
        }
        // The bounds themselves, in steady state.
        assert_eq!(
            pallet_network_validator::RoundSeed::<Test>::iter().count(),
            (kept + 1) as usize
        );
        assert_eq!(
            pallet_network_validator::RoundValidators::<Test>::iter().count(),
            (crate::ROUND_CLOSE_WINDOW_ROUNDS + 1) as usize
        );
    });
}

#[test]
fn committee_uses_the_round_seed_and_differs_without_it() {
    new_test_ext().execute_with(|| {
        // Seven validators score PROVIDER (= 1, not among them): a
        // 5-of-7 draw, so the seed measurably changes membership.
        let validators = register_validators(7);
        let round = 3u64;

        // Before the round starts (no seed stored): the pre-§2 draw.
        let unseeded = NetworkValidator::committee(&PROVIDER, round);
        assert_eq!(
            unseeded,
            expected_committee(PROVIDER, round, &validators, None)
        );

        // The round's first block: the hook plants the seed, and the
        // committee is now ADR-047 §2's exact seeded formula -- which
        // differs from what anyone could have computed before the round
        // started (that difference is the mechanism's whole point).
        run_on_initialize(round * RoundLength::get(), [0x11; 32]);
        let seeded = NetworkValidator::committee(&PROVIDER, round);
        assert_eq!(
            seeded,
            expected_committee(PROVIDER, round, &validators, Some([0x11; 32]))
        );
        assert_ne!(seeded, unseeded);

        // A different seed for the same round -> a different committee
        // (ADR test 3: "Committees for round r differ when RoundSeed[r]
        // differs").
        pallet_network_validator::RoundSeed::<Test>::insert(round, ph(0x22));
        let reseeds = NetworkValidator::committee(&PROVIDER, round);
        assert_eq!(
            reseeds,
            expected_committee(PROVIDER, round, &validators, Some([0x22; 32]))
        );
        assert_ne!(reseeds, seeded);

        // Different rounds carry different seeds -> different
        // committees over the same validator set.
        run_on_initialize(4 * RoundLength::get(), [0x33; 32]);
        let round4 = NetworkValidator::committee(&PROVIDER, 4);
        assert_eq!(
            round4,
            expected_committee(PROVIDER, 4, &validators, Some([0x33; 32]))
        );
        assert_ne!(round4, reseeds);
    });
}

#[test]
fn unseeded_rounds_keep_the_pre_seed_draw() {
    new_test_ext().execute_with(|| {
        let validators = register_validators(7);

        // Round 0: its first block is genesis, so no seed exists and
        // the committee keeps the pre-§2 draw.
        assert_eq!(
            NetworkValidator::committee(&PROVIDER, 0),
            expected_committee(PROVIDER, 0, &validators, None)
        );

        // The round in progress when a runtime upgrade installs the
        // mechanism (mid-round 1, the hook never ran for its first
        // block): the same fallback -- ADR-047 §7 step 2's "committees
        // change only for rounds that start after the upgrade" made
        // literal.
        System::set_block_number(150);
        assert_eq!(
            NetworkValidator::committee(&PROVIDER, 1),
            expected_committee(PROVIDER, 1, &validators, None)
        );

        // And an unseeded round's evidence flow is unchanged: a
        // pre-§2-draw committee member's evidence for round 0 is
        // admitted exactly as before the mechanism existed.
        System::set_block_number(50); // round 0
        let member = NetworkValidator::committee(&PROVIDER, 0)[0];
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(member),
            PROVIDER,
            0,
            ScoreDimension::Compute,
            5_000,
            10,
            payload_hash_for(member),
        ));
    });
}

#[test]
fn the_seed_is_in_place_before_the_rounds_first_extrinsics() {
    new_test_ext().execute_with(|| {
        let validators = register_validators(8);
        let round = 3u64;

        // The executive runs on_initialize BEFORE any extrinsic of the
        // block, so at round 3's first block the seed is already stored
        // when submit_evidence runs: evidence for round 3 is admitted
        // for the SEEDED committee, and refused for a validator the
        // pre-§2 draw would have assigned but the seeded draw did not.
        run_on_initialize(round * RoundLength::get(), [0x11; 32]);
        let seeded = NetworkValidator::committee(&PROVIDER, round);
        let unseeded = expected_committee(PROVIDER, round, &validators, None);
        let outsider = *unseeded
            .iter()
            .find(|v| !seeded.contains(v))
            .expect("the two draws must differ for this test to mean anything");
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(outsider),
                PROVIDER,
                round,
                ScoreDimension::Compute,
                5_000,
                10,
                payload_hash_for(outsider),
            ),
            crate::Error::<Test>::NotAssignedToRound
        );
        // A seeded member is admitted.
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(seeded[0]),
            PROVIDER,
            round,
            ScoreDimension::Compute,
            5_000,
            10,
            payload_hash_for(seeded[0]),
        ));
    });
}

#[test]
fn round_boundary_block_seeds_the_new_round_and_keeps_the_grace() {
    new_test_ext().execute_with(|| {
        register_validators(8);

        // Round 2's first block seeds round 2.
        run_on_initialize(2 * RoundLength::get(), [0x22; 32]);
        assert_eq!(
            pallet_network_validator::RoundSeed::<Test>::get(2),
            Some(ph(0x22))
        );

        // The last block of round 2 (299): not a boundary -- the hook
        // writes nothing, and no seed appears for the round that has
        // not started.
        run_on_initialize(299, [0x99; 32]);
        assert_eq!(
            pallet_network_validator::RoundSeed::<Test>::get(2),
            Some(ph(0x22))
        );
        assert!(pallet_network_validator::RoundSeed::<Test>::get(3).is_none());

        // Block 300 = round 3's first block: round 3 is seeded, and
        // round 2's seed is intact -- so the one-round grace still
        // admits round-2 evidence from the seeded round-2 committee.
        run_on_initialize(3 * RoundLength::get(), [0x33; 32]);
        assert_eq!(
            pallet_network_validator::RoundSeed::<Test>::get(3),
            Some(ph(0x33))
        );
        let member = NetworkValidator::committee(&PROVIDER, 2)[0];
        // current round = 3; round 2 is the immediately previous one.
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(member),
            PROVIDER,
            2,
            ScoreDimension::Compute,
            5_000,
            10,
            payload_hash_for(member),
        ));
    });
}

// ---------------------------------------------------------------------
// Owner review, 2026-12-10 (PR #308): the hook's charged weight and the
// upgrade-scenario test.
// ---------------------------------------------------------------------

#[test]
fn on_initialize_charges_reads_and_writes_at_round_boundaries() {
    new_test_ext().execute_with(|| {
        // The boundary path CHARGES -- reads_writes(2, 4): two reads
        // (ParentHash and the active set) + four writes (the RoundSeed and
        // RoundValidators inserts and their prune removals) -- and stays
        // free everywhere else. The mock's DbWeight is the SDK's RocksDB
        // constants (the prelude default `()` would compute 0/0 -- issue
        // #217's finding).
        System::set_block_number(100);
        frame_system::Pallet::<Test>::set_parent_hash([0xAAu8; 32].into());
        let boundary = <NetworkValidator as frame_support::traits::Hooks<u64>>::on_initialize(100);
        assert_ne!(
            boundary,
            frame_support::weights::Weight::zero(),
            "the boundary path writes RoundSeed and must not return a zero weight"
        );
        assert_eq!(
            boundary,
            frame_support::weights::constants::RocksDbWeight::get().reads_writes(2, 4)
        );

        // Mid-round: no storage work, zero weight.
        System::set_block_number(150);
        let mid = <NetworkValidator as frame_support::traits::Hooks<u64>>::on_initialize(150);
        assert_eq!(mid, frame_support::weights::Weight::zero());
    });
}

#[test]
fn round_in_progress_at_upgrade_keeps_its_committee() {
    new_test_ext().execute_with(|| {
        // The owner's optional test, stated as the upgrade scenario it
        // shows: the chain is mid-round 1 when the RoundSeed mechanism's
        // runtime upgrade lands. Round 1's first block (100) ran under
        // the OLD runtime, so no seed exists for it -- round 1 keeps the
        // committee it already had (the pre-§2 draw), exactly as ADR-047
        // §7 step 2 promises ("committees change only for rounds that
        // start after the upgrade").
        let validators = register_validators(7);
        System::set_block_number(150);
        let round1_before = NetworkValidator::committee(&PROVIDER, 1);
        assert_eq!(
            round1_before,
            expected_committee(PROVIDER, 1, &validators, None)
        );

        // The upgraded mechanism is live from round 2's first block on:
        // round 2 gets seeded -- and, the point of the test, round 1
        // STILL has the same committee afterwards (its seed was never
        // written and cannot appear retroactively).
        run_on_initialize(2 * RoundLength::get(), [0x22; 32]);
        assert!(pallet_network_validator::RoundSeed::<Test>::get(1).is_none());
        assert_eq!(NetworkValidator::committee(&PROVIDER, 1), round1_before);
        assert_eq!(
            NetworkValidator::committee(&PROVIDER, 2),
            expected_committee(PROVIDER, 2, &validators, Some([0x22; 32]))
        );

        // And the in-flight round's evidence flow is untouched: from
        // round 2, the one-round grace still admits round-1 evidence
        // from the round-1 committee the chain already had.
        let member = round1_before[0];
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(member),
            PROVIDER,
            1,
            ScoreDimension::Compute,
            5_000,
            10,
            payload_hash_for(member),
        ));
    });
}

// ---------------------------------------------------------------------
// ADR-047 Amendment 3: fixed committees, bonded disputes, held stakes and
// latest-round scoring.
// ---------------------------------------------------------------------

const DIMENSION: ScoreDimension = ScoreDimension::Compute;

/// Scores `round` at `score` with three committee members and closes it once
/// it takes no more evidence, returning those three.
fn close(round: u64, score: u16) -> Vec<u64> {
    System::set_block_number(round * RoundLength::get());
    let members: Vec<u64> = NetworkValidator::committee(&PROVIDER, round)
        .into_iter()
        .take(3)
        .collect();
    for member in &members {
        assert_ok!(NetworkValidator::submit_evidence(
            RuntimeOrigin::signed(*member),
            PROVIDER,
            round,
            DIMENSION,
            score,
            10,
            payload_hash_for(*member)
        ));
    }
    System::set_block_number((round + 2) * RoundLength::get());
    assert_ok!(NetworkValidator::close_round(
        RuntimeOrigin::signed(members[0]),
        PROVIDER,
        round,
        DIMENSION
    ));
    members
}

fn dispute(who: u64, round: u64) -> sp_runtime::DispatchResult {
    NetworkValidator::dispute_round(RuntimeOrigin::signed(who), PROVIDER, round, DIMENSION)
}

fn resolve(round: u64, uphold: bool) -> sp_runtime::DispatchResult {
    NetworkValidator::resolve_dispute(
        RuntimeOrigin::root(),
        PROVIDER,
        round,
        DIMENSION,
        uphold,
        uphold.then_some(0),
    )
}

fn expire(who: u64, round: u64) -> sp_runtime::DispatchResult {
    NetworkValidator::expire_dispute(RuntimeOrigin::signed(who), PROVIDER, round, DIMENSION)
}

fn counted(round: u64) -> u64 {
    crate::RoundSubmitters::<Test>::get((PROVIDER, round, DIMENSION))[0]
}

#[test]
fn set_changes_during_a_round_do_not_move_its_committee() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        let validators = register_validators(8);
        run_on_initialize(ROUND * RoundLength::get(), [0x11; 32]);
        let seats = committee();
        assert_eq!(seats.len(), TargetCommitteeSize::get() as usize);

        let outsider = validators
            .iter()
            .copied()
            .find(|v| !seats.contains(v))
            .expect("8 validators, 5 seats");
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(
            outsider
        )));
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(
            seats[0]
        )));
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), seats[1]));
        for late in 20u64..26 {
            Balances::force_set_balance(RuntimeOrigin::root(), late, 1_000).expect("fund");
            assert_ok!(NetworkValidator::register_validator(
                RuntimeOrigin::signed(late),
                100
            ));
        }

        assert_eq!(
            committee(),
            seats,
            "the seats are those of the round's first block"
        );
        assert_noop!(
            submit(20, DIMENSION, 100),
            crate::Error::<Test>::NotAssignedToRound
        );
        // A seat whose holder left is empty, not redrawn.
        assert_noop!(
            submit(seats[0], DIMENSION, 100),
            crate::Error::<Test>::NotAnActiveValidator
        );
        assert_ok!(submit(seats[2], DIMENSION, 100));

        // The next round draws from the set as it then stands.
        run_on_initialize((ROUND + 1) * RoundLength::get(), [0x22; 32]);
        let set = crate::ActiveValidatorSet::<Test>::get().into_inner();
        assert_eq!(
            NetworkValidator::committee(&PROVIDER, ROUND + 1),
            expected_committee(PROVIDER, ROUND + 1, &set, Some([0x22; 32]))
        );
        assert_eq!(committee(), seats);
    });
}

#[test]
fn round_sets_are_pruned_with_their_seeds() {
    new_test_ext().execute_with(|| {
        register_validators(4);
        for round in 1u64..=5 {
            run_on_initialize(round * RoundLength::get(), [round as u8; 32]);
        }
        let kept: Vec<u64> = (1u64..=5)
            .filter(|r| crate::RoundValidators::<Test>::contains_key(r))
            .collect();
        assert_eq!(kept, vec![2, 3, 4, 5]);
    });
}

#[test]
fn a_closed_round_keeps_its_committee_for_disputes() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        let validators = register_validators(8);
        run_on_initialize(ROUND * RoundLength::get(), [0x33; 32]);
        let seats = committee();
        close(ROUND, 5_000);
        // What pruning does, plus a set change.
        crate::RoundSeed::<Test>::remove(ROUND);
        crate::RoundValidators::<Test>::remove(ROUND);
        let outsider = validators
            .iter()
            .copied()
            .find(|v| !seats.contains(v))
            .expect("some are unassigned");
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(
            seats[3]
        )));

        assert_noop!(
            dispute(outsider, ROUND),
            crate::Error::<Test>::NotEntitledToDispute
        );
        assert_ok!(dispute(seats[4], ROUND));
    });
}

#[test]
fn a_dispute_bond_is_returned_if_upheld_and_burned_if_ruled_against() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 9_000);
        assert_ok!(dispute(PROVIDER, ROUND));
        assert_eq!(Balances::reserved_balance(PROVIDER), DisputeBond::get());
        assert_ok!(resolve(ROUND, true));
        assert_eq!(Balances::reserved_balance(PROVIDER), 0);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000);

        close(ROUND + 1, 9_000);
        let issuance = Balances::total_issuance();
        assert_ok!(dispute(PROVIDER, ROUND + 1));
        assert_ok!(resolve(ROUND + 1, false));
        assert_eq!(Balances::reserved_balance(PROVIDER), 0);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000 - DisputeBond::get());
        assert_eq!(Balances::total_issuance(), issuance - DisputeBond::get());
    });
}

#[test]
fn a_dispute_needs_the_bond() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 9_000);
        Balances::force_set_balance(RuntimeOrigin::root(), PROVIDER, 10).expect("fund");
        assert_noop!(
            dispute(PROVIDER, ROUND),
            crate::Error::<Test>::InsufficientFreeBalance
        );
    });
}

#[test]
fn an_account_has_one_open_dispute_per_provider_and_dimension() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        let seats = close(ROUND, 9_000);
        close(ROUND + 1, 8_000);
        // Both windows are open at this block in a runtime with a window
        // longer than a round; here, rewind to the first one's.
        System::set_block_number((ROUND + 1) * RoundLength::get());
        assert_ok!(dispute(PROVIDER, ROUND));
        assert_noop!(
            dispute(PROVIDER, ROUND + 1),
            crate::Error::<Test>::DisputeAlreadyOpen
        );
        // Someone else's dispute is not crowded out.
        let other = seats[0];
        let committee =
            crate::RoundCommittee::<Test>::get((PROVIDER, ROUND + 1, DIMENSION)).expect("closed");
        let other = if committee.contains(&other) {
            other
        } else {
            committee[0]
        };
        assert_ok!(dispute(other, ROUND + 1));
        assert_ok!(resolve(ROUND, false));
        assert!(crate::DisputesOf::<Test>::get(PROVIDER).is_empty());
        assert_eq!(crate::DisputesOf::<Test>::get(other).len(), 1);
    });
}

#[test]
fn an_account_has_at_most_three_open_disputes() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        let rounds = [
            ScoreDimension::Compute,
            ScoreDimension::Storage,
            ScoreDimension::Network,
        ];
        for dimension in rounds {
            close_round_at(dimension, 5_000);
            assert_ok!(NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                ROUND,
                dimension
            ));
        }
        close_round_at(ScoreDimension::Availability, 5_000);
        let fourth = || {
            NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                ROUND,
                ScoreDimension::Availability,
            )
        };
        assert_noop!(fourth(), crate::Error::<Test>::TooManyOpenDisputes);
        assert_eq!(Balances::reserved_balance(PROVIDER), 3 * DisputeBond::get());
        // Settling one frees a slot.
        assert_ok!(NetworkValidator::resolve_dispute(
            RuntimeOrigin::root(),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute,
            true,
            Some(0)
        ));
        assert_ok!(fourth());
    });
}

#[test]
fn governance_cannot_rule_after_the_resolution_period() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 9_000);
        assert_ok!(dispute(PROVIDER, ROUND));
        System::set_block_number(System::block_number() + DisputeResolutionPeriod::get());
        for uphold in [true, false] {
            assert_noop!(
                resolve(ROUND, uphold),
                crate::Error::<Test>::DisputeDeadlinePassed
            );
        }
        assert_ok!(expire(2, ROUND));
    });
}

#[test]
fn an_unruled_dispute_is_rejected_after_the_resolution_period() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 9_000);
        assert_ok!(dispute(PROVIDER, ROUND));
        let opened = System::block_number();

        System::set_block_number(opened + DisputeResolutionPeriod::get() - 1);
        assert_noop!(expire(2, ROUND), crate::Error::<Test>::DisputeNotExpired);
        System::set_block_number(opened + DisputeResolutionPeriod::get());
        assert_noop!(expire(2, ROUND + 1), crate::Error::<Test>::NotDisputed);
        assert_ok!(expire(2, ROUND));

        let result = crate::Rounds::<Test>::get((PROVIDER, ROUND, DIMENSION)).expect("round");
        assert_eq!(result.status, crate::RoundStatus::DisputeRejected);
        assert_eq!(current_score(PROVIDER, DIMENSION), 9_000);
        assert_eq!(Balances::reserved_balance(PROVIDER), 0);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000);
        assert!(!crate::OpenDisputes::<Test>::contains_key(
            PROVIDER,
            (ROUND, DIMENSION)
        ));
        assert!(crate::DisputesOf::<Test>::get(PROVIDER).is_empty());
        assert_eq!(
            crate::ValidatorHolds::<Test>::get(counted(ROUND))
                .expect("still inside the hold record")
                .open_disputes,
            0
        );
        assert_noop!(resolve(ROUND, true), crate::Error::<Test>::NotDisputed);
    });
}

#[test]
fn only_the_latest_closed_round_writes_the_score() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 3_000);
        close(ROUND + 1, 8_000);
        System::set_block_number((ROUND + 1) * RoundLength::get());

        assert_ok!(dispute(PROVIDER, ROUND));
        assert_eq!(
            current_score(PROVIDER, DIMENSION),
            8_000,
            "no rollback over a newer round"
        );
        assert_ok!(resolve(ROUND, false));
        assert_eq!(
            current_score(PROVIDER, DIMENSION),
            8_000,
            "no re-apply over a newer round"
        );
    });
}

#[test]
fn a_newer_round_closed_during_a_dispute_survives_the_ruling() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 3_000);
        assert_ok!(dispute(PROVIDER, ROUND));
        close(ROUND + 1, 8_000);
        assert_ok!(resolve(ROUND, false));
        assert_eq!(current_score(PROVIDER, DIMENSION), 8_000);
    });
}

#[test]
fn closing_an_older_round_last_keeps_the_newer_score() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        System::set_block_number(ROUND * RoundLength::get());
        let older: Vec<u64> = committee().into_iter().take(3).collect();
        for member in &older {
            assert_ok!(submit(*member, DIMENSION, 1_000));
        }
        close(ROUND + 1, 8_000);
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(older[0]),
            PROVIDER,
            ROUND,
            DIMENSION
        ));
        assert_eq!(current_score(PROVIDER, DIMENSION), 8_000);
        assert!(crate::Rounds::<Test>::get((PROVIDER, ROUND, DIMENSION)).is_some());
    });
}

#[test]
fn a_counted_validator_cannot_withdraw_before_its_disputes_are_settled() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        let validators = register_validators(6);
        close(ROUND, 9_000);
        let held = counted(ROUND);
        let closed_at = System::block_number();
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(held)));

        System::set_block_number(closed_at + UnbondingPeriod::get());
        assert_noop!(
            NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(held)),
            crate::Error::<Test>::StakeHeldByDisputeWindow
        );
        assert_ok!(dispute(PROVIDER, ROUND));
        System::set_block_number(closed_at + DisputeWindow::get() + 1);
        assert_noop!(
            NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(held)),
            crate::Error::<Test>::StakeHeldByDispute
        );

        // A validator that was not counted is not held.
        let free = validators
            .iter()
            .copied()
            .find(|v| crate::ValidatorHolds::<Test>::get(v).is_none())
            .expect("only the counted submission is held");
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(free)));
        System::set_block_number(System::block_number() + UnbondingPeriod::get());
        assert_ok!(NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(
            free
        )));

        assert_ok!(resolve(ROUND, false));
        assert_ok!(NetworkValidator::withdraw_unbonded(RuntimeOrigin::signed(
            held
        )));
        assert!(crate::ValidatorHolds::<Test>::get(held).is_none());
        assert_eq!(Balances::reserved_balance(held), 0);
    });
}

#[test]
fn a_dispute_opened_without_a_bond_still_settles() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 9_000);
        // What a round disputed before this upgrade looks like.
        crate::Rounds::<Test>::mutate((PROVIDER, ROUND, DIMENSION), |round| {
            round.as_mut().expect("closed").status = crate::RoundStatus::Disputed;
        });
        crate::LatestClosedRound::<Test>::remove(PROVIDER, DIMENSION);
        assert_noop!(expire(2, ROUND), crate::Error::<Test>::NotDisputed);
        assert_ok!(resolve(ROUND, false));
        assert_eq!(current_score(PROVIDER, DIMENSION), 9_000);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000);
    });
}

// ---------------------------------------------------------------------
// ADR-047 §2's fail-closed guard: a runtime that misconfigures
// RoundLength to 0 must not trap the block in on_initialize (a panic
// there halts the chain, and round arithmetic would divide by zero).
// Second mock runtime, wired with RoundLength = 0.
// ---------------------------------------------------------------------

mod zero_round_length {
    use super::*;

    frame_support::construct_runtime!(
        pub enum Test {
            System: frame_system,
            Balances: pallet_balances,
            NetworkValidator: pallet_network_validator,
        }
    );

    #[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
    impl frame_system::Config for Test {
        type Block = frame_system::mocking::MockBlock<Test>;
        type AccountData = pallet_balances::AccountData<u64>;
    }

    #[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
    impl pallet_balances::Config for Test {
        type ExistentialDeposit = frame_support::traits::ConstU64<1>;
        type AccountStore = System;
    }

    parameter_types! {
        pub const MinStake: u64 = 100;
        pub const UnbondingPeriod: u64 = 5;
        // The misconfiguration under test: rounds undefined.
        pub const RoundLength: u64 = 0;
    }

    impl crate::Config for Test {
        type Currency = Balances;
        type SuspensionOrigin = frame_system::EnsureRoot<u64>;
        type ReputationUpdater = super::RecordingUpdater;
        type ValidatorRewards = super::RecordingRewards;
        type EscrowInspector = super::TestEscrowInspector;
        type ProviderBondInspector = super::TestProviderBondInspector;
        type ProviderInspector = super::TestProviderInspector;
        type StorageRounds = ();
        type MinStake = MinStake;
        type UnbondingPeriod = UnbondingPeriod;
        type MaxSubmissionsPerRound = super::MaxSubmissionsPerRound;
        type MinQuorum = super::MinQuorum;
        type TargetCommitteeSize = super::TargetCommitteeSize;
        type MaxValidators = super::MaxValidators;
        type RoundLength = RoundLength;
        type DisputeWindow = super::DisputeWindow;
        type PointsPerAcceptedSubmission = super::PointsPerAcceptedSubmission;
        type SlashAmount = super::SlashAmount;
        type Departure = ();
        type DisputeBond = super::DisputeBond;
        type DisputeResolutionPeriod = super::DisputeResolutionPeriod;
        type MaxOpenDisputesPerAccount = super::MaxOpenDisputesPerAccount;
        type WeightInfo = ();
    }

    fn new_zero_ext() -> sp_io::TestExternalities {
        let storage = frame_system::GenesisConfig::<Test>::default()
            .build_storage()
            .unwrap();
        storage.into()
    }

    #[test]
    fn on_initialize_writes_nothing_and_never_traps_when_round_length_is_zero() {
        new_zero_ext().execute_with(|| {
            // The round derivation fails closed ...
            assert!(matches!(
                NetworkValidator::current_round(),
                Err(crate::Error::<Test>::RoundLengthZero)
            ));
            // ... and the hook, driven at blocks that would be round
            // boundaries under any cadence, writes nothing and returns
            // instead of dividing by zero: a panic in on_initialize
            // would halt the chain, not refuse an extrinsic.
            for block in [0_u64, 1, 100, 10_000] {
                System::set_block_number(block);
                frame_system::Pallet::<Test>::set_parent_hash([0xAAu8; 32].into());
                let weight =
                    <NetworkValidator as frame_support::traits::Hooks<u64>>::on_initialize(block);
                assert_eq!(weight, frame_support::weights::Weight::zero());
            }
            for round in [0_u64, 1, 100] {
                assert!(pallet_network_validator::RoundSeed::<Test>::get(round).is_none());
            }
        });
    }
}

// ---------------------------------------------------------------------
// What a round leaves in storage (ADR-047 Amendment 4).
// ---------------------------------------------------------------------

fn clear(round: u64) -> sp_runtime::DispatchResult {
    NetworkValidator::clear_round(RuntimeOrigin::signed(77), PROVIDER, round, DIMENSION)
}

#[test]
fn only_a_registered_provider_is_scored() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        let member = NetworkValidator::committee(&UNREGISTERED, ROUND)[0];
        assert_noop!(
            NetworkValidator::submit_evidence(
                RuntimeOrigin::signed(member),
                UNREGISTERED,
                ROUND,
                DIMENSION,
                5_000,
                10,
                payload_hash_for(member),
            ),
            crate::Error::<Test>::ProviderNotRegistered
        );
    });
}

#[test]
fn submissions_of_a_round_that_never_closed_are_removable_once_it_cannot_close() {
    new_test_ext().execute_with(|| {
        enter_scoring_round();
        register_validators(6);
        assert_ok!(submit(committee()[0], DIMENSION, 5_000));
        let last_closable = ROUND + crate::ROUND_CLOSE_WINDOW_ROUNDS;
        System::set_block_number((last_closable + 1) * RoundLength::get() - 1);
        assert_noop!(clear(ROUND), crate::Error::<Test>::NothingToClear);

        System::set_block_number((last_closable + 1) * RoundLength::get());
        assert_ok!(clear(ROUND));
        assert!(!crate::Evidence::<Test>::contains_key((
            PROVIDER, ROUND, DIMENSION
        )));
        assert_noop!(clear(ROUND), crate::Error::<Test>::NothingToClear);
        assert_noop!(clear(ROUND + 50), crate::Error::<Test>::NothingToClear);
    });
}

fn stored(round: u64) -> (bool, bool) {
    let key = (PROVIDER, round, DIMENSION);
    // The scores live and go with the list of submitters.
    assert_eq!(
        crate::RoundScores::<Test>::contains_key(key),
        crate::RoundSubmitters::<Test>::contains_key(key)
    );
    (
        crate::RoundCommittee::<Test>::contains_key(key),
        crate::RoundSubmitters::<Test>::contains_key(key),
    )
}

#[test]
fn a_committee_is_removable_once_its_round_cannot_be_disputed() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 9_000);
        let last = System::block_number() + DisputeWindow::get();
        System::set_block_number(last);
        assert_noop!(clear(ROUND), crate::Error::<Test>::NothingToClear);

        System::set_block_number(last + 1);
        assert_ok!(clear(ROUND));
        assert_eq!(stored(ROUND), (false, false));
        assert!(crate::Rounds::<Test>::contains_key((
            PROVIDER, ROUND, DIMENSION
        )));
        assert_noop!(clear(ROUND), crate::Error::<Test>::NothingToClear);
        assert_noop!(
            dispute(PROVIDER, ROUND),
            crate::Error::<Test>::DisputeWindowClosed
        );
    });
}

#[test]
fn an_open_dispute_keeps_what_its_ruling_needs() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        close(ROUND, 9_000);
        let judged = counted(ROUND);
        assert_ok!(dispute(PROVIDER, ROUND));
        System::set_block_number(System::block_number() + DisputeWindow::get() + 1);
        assert_noop!(clear(ROUND), crate::Error::<Test>::NothingToClear);

        assert_ok!(resolve(ROUND, true));
        assert_eq!(
            crate::Validators::<Test>::get(judged).unwrap().stake,
            100 - SlashAmount::get()
        );
        assert_ok!(clear(ROUND));
        assert_eq!(stored(ROUND), (false, false));
    });
}

#[test]
fn closing_rounds_keeps_the_stored_committees_bounded() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        register_validators(6);
        let lag = crate::ROUND_CLOSE_WINDOW_ROUNDS + 1;
        for round in ROUND..ROUND + 12 {
            close(round, 9_000);
        }
        for round in ROUND..ROUND + 12 {
            let kept = round + lag > ROUND + 11;
            assert_eq!(stored(round), (kept, kept), "round {round}");
        }
        assert_eq!(crate::Rounds::<Test>::iter().count(), 12);
    });
}

/// Submits `scores` from the first seats of the committee, in order.
fn submit_scores(scores: &[u16]) -> Vec<u64> {
    let assigned = committee();
    for (member, score) in assigned.iter().zip(scores) {
        assert_ok!(submit(*member, ScoreDimension::Compute, *score));
    }
    assigned
}

fn close_compute(caller: u64) -> frame_support::dispatch::DispatchResultWithPostInfo {
    NetworkValidator::close_round(
        RuntimeOrigin::signed(caller),
        PROVIDER,
        ROUND,
        ScoreDimension::Compute,
    )
}

#[test]
fn a_round_taking_evidence_closes_only_with_every_seat() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = submit_scores(&[6_000, 6_000, 6_000, 6_000]);
        System::set_block_number((ROUND + 1) * RoundLength::get());
        assert_noop!(
            close_compute(assigned[0]),
            crate::Error::<Test>::RoundAwaitingSubmissions
        );
        assert_ok!(submit(assigned[4], ScoreDimension::Compute, 6_000));
        assert_ok!(close_compute(assigned[0]));
    });
}

#[test]
fn once_evidence_ends_a_round_closes_on_the_quorum() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        enter_scoring_round();
        register_validators(6);
        let assigned = submit_scores(&[6_000, 6_000, 6_000]);
        System::set_block_number((ROUND + 2) * RoundLength::get() - 1);
        assert_noop!(
            close_compute(assigned[0]),
            crate::Error::<Test>::RoundAwaitingSubmissions
        );
        enter_closing_round();
        assert_ok!(close_compute(assigned[0]));
    });
}

/// ADR-011 Amendment 3: a seat that did not submit counts for the score held.
#[test]
fn the_score_is_the_median_of_the_committee() {
    for (held, scores, expected) in [
        // Every seat submitted: the score held has no say.
        (0, &[4_000u16, 4_000, 4_000, 10_000, 10_000][..], 4_000),
        (10_000, &[0, 0, 7_000, 7_000, 7_000], 7_000),
        // Three that agree set the score with two seats silent.
        (9_000, &[2_000, 2_000, 2_000], 2_000),
        // Two that agree do not: it stays between the third and the one held.
        (4_000, &[10_000, 10_000, 4_000], 4_000),
        (5_000, &[10_000, 10_000, 4_000], 5_000),
        (4_000, &[10_000, 10_000, 5_000], 5_000),
        (4_000, &[10_000, 10_000, 4_000, 4_000], 4_000),
    ] {
        new_test_ext().execute_with(|| {
            clear_recorded();
            <RecordingUpdater as crate::ReputationUpdater<u64>>::record_dimension_score(
                &PROVIDER,
                ScoreDimension::Compute,
                held,
            )
            .expect("recorded");
            enter_scoring_round();
            register_validators(6);
            let assigned = submit_scores(scores);
            enter_closing_round();
            assert_ok!(close_compute(assigned[0]));
            assert_eq!(
                recorded().last(),
                Some(&(PROVIDER, ScoreDimension::Compute, expected)),
                "held {held}, {scores:?}"
            );
        });
    }
}

/// With an even number of seats, the mean of the two middle ones, rounded down.
#[test]
fn an_even_committee_takes_the_mean_of_the_two_middle_scores() {
    for (held, scores, expected) in [
        (0, &[9_001u16, 9_000, 4_000, 4_000][..], 6_500),
        (5_000, &[9_000, 8_000, 4_000], 6_500),
        // The middle pair sums to an odd 12_003: the half is rounded down.
        (0, &[5_000, 6_001, 6_002, 8_000], 6_001),
    ] {
        new_test_ext().execute_with(|| {
            clear_recorded();
            <RecordingUpdater as crate::ReputationUpdater<u64>>::record_dimension_score(
                &PROVIDER,
                ScoreDimension::Compute,
                held,
            )
            .expect("recorded");
            enter_scoring_round();
            register_validators(4);
            let assigned = submit_scores(scores);
            enter_closing_round();
            assert_ok!(close_compute(assigned[0]));
            assert_eq!(
                recorded().last(),
                Some(&(PROVIDER, ScoreDimension::Compute, expected))
            );
        });
    }
}

// ---------------------------------------------------------------------
// Storage challenges (ADR-080).
// ---------------------------------------------------------------------

/// What was told since the last call.
fn storage_rounds() -> Vec<Told> {
    STORAGE_ROUNDS.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
}

#[test]
fn storage_rounds_are_reported_from_closing_to_settlement() {
    // Upheld, rejected, and not ruled in time.
    for ruling in [Some(true), Some(false), None] {
        new_test_ext().execute_with(|| {
            register_validators(6);
            storage_rounds();
            close_round_at(ScoreDimension::Storage, 4_000);
            assert_eq!(storage_rounds(), [Told::Closed(PROVIDER, ROUND, 4_000, 3)]);
            assert_ok!(NetworkValidator::dispute_round(
                RuntimeOrigin::signed(PROVIDER),
                PROVIDER,
                ROUND,
                ScoreDimension::Storage
            ));
            assert_eq!(storage_rounds(), [Told::Disputed(PROVIDER, ROUND)]);
            assert_ok!(match ruling {
                Some(uphold) => NetworkValidator::resolve_dispute(
                    RuntimeOrigin::root(),
                    PROVIDER,
                    ROUND,
                    ScoreDimension::Storage,
                    uphold,
                    uphold.then_some(300)
                ),
                None => {
                    System::set_block_number(
                        System::block_number() + DisputeResolutionPeriod::get(),
                    );
                    NetworkValidator::expire_dispute(
                        RuntimeOrigin::signed(77),
                        PROVIDER,
                        ROUND,
                        ScoreDimension::Storage,
                    )
                }
            });
            assert_eq!(
                storage_rounds(),
                [Told::Settled(
                    PROVIDER,
                    ROUND,
                    ruling == Some(true),
                    (ruling == Some(true)).then_some(300)
                )]
            );
        });
    }
}

/// The score of the node counts the silent seat, its challenge does not.
#[test]
fn a_storage_challenge_is_judged_by_the_submissions_alone() {
    new_test_ext().execute_with(|| {
        clear_recorded();
        <RecordingUpdater as crate::ReputationUpdater<u64>>::record_dimension_score(
            &PROVIDER,
            ScoreDimension::Storage,
            9_000,
        )
        .expect("recorded");
        register_validators(5);
        enter_scoring_round();
        let committee = committee();
        for (validator, score) in committee.iter().zip([10_000, 10_000, 0, 0]) {
            assert_ok!(submit(*validator, ScoreDimension::Storage, score));
        }
        storage_rounds();
        enter_closing_round();
        assert_ok!(NetworkValidator::close_round(
            RuntimeOrigin::signed(committee[0]),
            PROVIDER,
            ROUND,
            ScoreDimension::Storage
        ));
        assert_eq!(current_score(PROVIDER, ScoreDimension::Storage), 9_000);
        assert_eq!(storage_rounds(), [Told::Closed(PROVIDER, ROUND, 5_000, 4)]);
    });
}

#[test]
fn rounds_of_other_dimensions_are_not_reported_as_storage() {
    new_test_ext().execute_with(|| {
        register_validators(6);
        storage_rounds();
        close_round_at(ScoreDimension::Compute, 4_000);
        assert_ok!(NetworkValidator::dispute_round(
            RuntimeOrigin::signed(PROVIDER),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute
        ));
        assert_ok!(NetworkValidator::resolve_dispute(
            RuntimeOrigin::root(),
            PROVIDER,
            ROUND,
            ScoreDimension::Compute,
            true,
            Some(0)
        ));
        assert_eq!(storage_rounds(), []);
    });
}

fn set_address(who: u64, address: &[u8]) -> sp_runtime::DispatchResult {
    NetworkValidator::set_service_address(
        RuntimeOrigin::signed(who),
        address.to_vec().try_into().expect("within the bound"),
    )
}

#[test]
fn a_validators_service_address_is_its_own_and_goes_when_it_leaves() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let [one, two] = register_validators(2)[..] else {
            panic!("two validators");
        };
        let address = |who: u64| crate::ServiceAddresses::<Test>::get(who).map(Vec::from);
        let first = b"validator.example.org:9443".to_vec();

        assert_ok!(set_address(one, &first));
        assert_ok!(set_address(
            two,
            &[b'a'; crate::MAX_SERVICE_ADDRESS as usize]
        ));
        assert_eq!(address(one), Some(first));
        System::assert_last_event(crate::Event::ServiceAddressSet { validator: two }.into());

        assert_ok!(set_address(two, b""));
        assert_eq!(address(two), None);

        // A suspended validator keeps it; one that leaves does not.
        assert_ok!(NetworkValidator::suspend(RuntimeOrigin::root(), one));
        assert!(address(one).is_some());
        assert_ok!(NetworkValidator::reinstate(RuntimeOrigin::root(), one));
        assert_ok!(NetworkValidator::request_exit(RuntimeOrigin::signed(one)));
        assert_eq!(address(one), None);
        assert_noop!(
            set_address(one, b"v:1"),
            crate::Error::<Test>::AlreadyExiting
        );
        assert_noop!(
            set_address(PROVIDER, b"v:1"),
            crate::Error::<Test>::NotRegistered
        );
    });
}
