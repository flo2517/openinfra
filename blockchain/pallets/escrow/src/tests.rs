use crate as pallet_escrow;
use crate::{
    DisputeOutcome, EscrowState, LeaseId, LeaseResources, LeaseView, MeteringSummary,
    PriceSchedule, UsageLimits,
};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types,
    traits::{ConstU32, ConstU64, Currency, ReservableCurrency},
    BoundedVec,
};
use sp_core::{ed25519, Pair};
use sp_runtime::{BuildStorage, DispatchError};

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        Escrow: pallet_escrow,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountData = pallet_balances::AccountData<u64>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type RuntimeHoldReason = RuntimeHoldReason;
    type ExistentialDeposit = ConstU64<1>;
    type AccountStore = System;
}

const PAYER: u64 = 1;
const PROVIDER: u64 = 2;
const OTHER: u64 = 3;
const UNFUNDED: u64 = 4;
const LEASE: LeaseId = 42;
const OTHER_LEASE: LeaseId = 43;

/// The workload_id every [`signed_evidence`] fixture signs with -- the
/// tests in this file vary lease/sequence/period/counters, not workload
/// identity; the workload-id-specific tests below sign explicitly.
const TEST_WORKLOAD_ID: &str = "11111111-1111-1111-1111-111111111111";

/// Issue #234's cross-language fixture, copied byte-for-byte from
/// agent-api's `metering_signed_bytes_are_a_pinned_cross_language_fixture`
/// (`provider-agent/crates/agent-api/src/lib.rs`) and mirrored in
/// `control-plane/internal/metering/signing_test.go`: a fixed-field
/// summary, its pinned canonical-byte hex, and the Ed25519 signature over
/// it with the fixed 32-byte seed `[0x02; 32]`. If any of these drift,
/// the off-chain twins' fixture tests fail too -- that is the point: one
/// contract, pinned in all three languages' test suites.
const FIXTURE_WORKLOAD_ID: &str = "22222222-2222-2222-2222-222222222222";
const FIXTURE_LEASE_ID: LeaseId = 42;
const FIXTURE_SEQUENCE: u64 = 7;
const FIXTURE_PERIOD_START: u64 = 1_700_000_000;
const FIXTURE_PERIOD_END: u64 = 1_700_003_600;
const FIXTURE_CPU: u64 = 3600;
const FIXTURE_RAM: u64 = 16_384_000;
const FIXTURE_STORAGE: u64 = 100;
const FIXTURE_EGRESS: u64 = 512;
const FIXTURE_INGRESS: u64 = 256;
const FIXTURE_GPU: u64 = 0;
const FIXTURE_SCHEMA_VERSION: u16 = 1;
const FIXTURE_WIRE_BYTES_HEX: &str = "6f70656e696e6672612d6d65746572696e672d76330045454545454545454545454545454545454545454545454545454545454545450000002432323232323232322d323232322d323232322d323232322d3232323232323232323232320000000234320000000000000007000000006553f100000000006553ff10000000010000000000000e100000000000fa0000000000000000006400000000000002000000000000000100000000000000000000";
const FIXTURE_PUBLIC_KEY_HEX: &str =
    "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";
const FIXTURE_SIGNATURE_HEX: &str = "24b200481de77c70d488f72f471ea45b8ed1446bb96a9136680b84fc24da2efd8ae54da452cb673da74cd543098da10d713d696e4de4ca11c16c76a1960a1807";

/// The provider's real, registered signing key -- deterministic so tests
/// are reproducible.
fn provider_pair() -> ed25519::Pair {
    ed25519::Pair::from_seed(&[7u8; 32])
}

/// A key that is *not* registered as the provider's -- used to build a
/// forged signature.
fn forged_pair() -> ed25519::Pair {
    ed25519::Pair::from_seed(&[9u8; 32])
}

thread_local! {
    /// Per-test override of the provider's registered key, for the
    /// #234 fixture test whose evidence is signed by the cross-language
    /// fixture's own key (seed `[0x02; 32]`) rather than [`provider_pair`].
    /// `None` (the default) keeps the established behavior.
    static PROVIDER_KEY_OVERRIDE: std::cell::RefCell<Option<[u8; 32]>> =
        const { std::cell::RefCell::new(None) };
}

fn set_provider_key_override(key: Option<[u8; 32]>) {
    PROVIDER_KEY_OVERRIDE.with(|cell| *cell.borrow_mut() = key);
}

pub struct TestProviderKeyLookup;
impl crate::ProviderKeyLookup<u64> for TestProviderKeyLookup {
    fn public_key(provider: &u64) -> Option<[u8; 32]> {
        if *provider == PROVIDER {
            PROVIDER_KEY_OVERRIDE.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .copied()
                    .or_else(|| Some(provider_pair().public().0))
            })
        } else {
            None
        }
    }
}

thread_local! {
    static LEASE_EXISTS: std::cell::RefCell<bool> = const { std::cell::RefCell::new(true) };
    static PENALTIES: std::cell::RefCell<Vec<(u64, u16)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static REGISTERED_VALIDATORS: std::cell::RefCell<std::collections::BTreeSet<u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// Mock for the reserve-contamination guard's forward direction
/// (`fund_escrow` rejects a payer who is a registered Network Validator).
/// Controlled per-test via [`set_registered_validator`], independent of
/// `pallet-network-validator` -- this pallet carries no dependency on it,
/// same narrow-trait pattern as `TestProviderKeyLookup`/`TestLeaseExists`.
pub struct TestValidatorInspector;
impl crate::ValidatorRegistrationInspector<u64> for TestValidatorInspector {
    fn is_registered(account: &u64) -> bool {
        REGISTERED_VALIDATORS.with(|set| set.borrow().contains(account))
    }
}

fn set_registered_validator(account: u64, registered: bool) {
    REGISTERED_VALIDATORS.with(|set| {
        if registered {
            set.borrow_mut().insert(account);
        } else {
            set.borrow_mut().remove(&account);
        }
    });
}

thread_local! {
    static BONDED_PROVIDERS: std::cell::RefCell<std::collections::BTreeSet<u64>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// ADR-036 §5: mock for the reserve-contamination guard's third edge
/// (`fund_escrow` rejects an account with an open provider bond).
/// Controlled per-test via `set_bonded_provider`, same shape as
/// `TestValidatorInspector` above.
pub struct TestProviderBondInspector;
impl pallet_provider_registry::ProviderBondInspector<u64> for TestProviderBondInspector {
    fn has_open_bond(provider: &u64) -> bool {
        BONDED_PROVIDERS.with(|set| set.borrow().contains(provider))
    }
}

fn set_bonded_provider(account: u64, bonded: bool) {
    BONDED_PROVIDERS.with(|set| {
        if bonded {
            set.borrow_mut().insert(account);
        } else {
            set.borrow_mut().remove(&account);
        }
    });
}

/// Every lease is `PAYER`'s with `PROVIDER`, without a scheduling record,
/// unless a test says otherwise through [`set_lease`].
pub struct TestLeaseInspector;
impl crate::LeaseInspector<u64> for TestLeaseInspector {
    fn lease(lease_id: LeaseId) -> Option<LeaseView<u64>> {
        if !LEASE_EXISTS.with(|value| *value.borrow()) {
            return None;
        }
        Some(
            LEASES
                .with(|leases| leases.borrow().get(&lease_id).cloned())
                .unwrap_or(LeaseView {
                    provider: PROVIDER,
                    consumer: PAYER,
                    resources: None,
                    started: true,
                    over_since: None,
                }),
        )
    }

    fn complete_on_closing(lease_id: LeaseId) {
        CLOSINGS.with(|cell| cell.borrow_mut().push(lease_id));
    }
}

thread_local! {
    static CLOSINGS: std::cell::RefCell<std::vec::Vec<LeaseId>> =
        const { std::cell::RefCell::new(std::vec::Vec::new()) };
    static LEASES: std::cell::RefCell<std::collections::BTreeMap<LeaseId, LeaseView<u64>>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
    static DEPOSIT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static FIXED_NOW: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static RUNNING_NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn set_lease(lease_id: LeaseId, view: LeaseView<u64>) {
    LEASES.with(|leases| leases.borrow_mut().insert(lease_id, view));
}

/// Chain time. Unless a test pins it with [`set_now`], every read is a long
/// while after the previous one, so the elapsed-time bound never applies to
/// the tests that are about something else.
pub struct TestTime;
impl frame_support::traits::UnixTime for TestTime {
    fn now() -> core::time::Duration {
        core::time::Duration::from_secs(FIXED_NOW.get().unwrap_or_else(|| {
            let next = RUNNING_NOW.get() + 1_000_000;
            RUNNING_NOW.set(next);
            next
        }))
    }
}

fn set_now(secs: u64) {
    FIXED_NOW.set(Some(secs));
}

/// The deposit is nothing unless a test is about it, so that the balances of
/// every other test stay those of the escrow alone.
pub struct TestDisputeDeposit;
impl frame_support::traits::Get<u64> for TestDisputeDeposit {
    fn get() -> u64 {
        DEPOSIT.get()
    }
}

/// The lease's term ends now.
fn end_lease(lease_id: LeaseId) {
    let mut view =
        <TestLeaseInspector as crate::LeaseInspector<u64>>::lease(lease_id).expect("a lease");
    view.over_since = Some(System::block_number());
    set_lease(lease_id, view);
}

fn set_lease_exists(value: bool) {
    LEASE_EXISTS.with(|cell| *cell.borrow_mut() = value);
}

fn unlimited() -> UsageLimits {
    UsageLimits {
        cpu_millicores: u32::MAX,
        ram_mb: u64::MAX,
        storage_gb: u64::MAX,
        network_mb_per_second: u64::MAX,
    }
}

/// Move past the dispute window of everything charged so far.
fn pass_dispute_window() {
    System::set_block_number(System::block_number() + DisputeWindow::get() + 1);
}

/// Pay out an escrow's held charges once their window has closed.
fn release(lease_id: LeaseId) {
    pass_dispute_window();
    assert_ok!(Escrow::release_payout(
        RuntimeOrigin::signed(OTHER),
        lease_id
    ));
}

pub struct RecordingReputationPenalty;
impl crate::ReputationPenalty<u64> for RecordingReputationPenalty {
    fn apply(provider: &u64, penalty_bps: u16) -> sp_runtime::DispatchResult {
        PENALTIES.with(|cell| cell.borrow_mut().push((*provider, penalty_bps)));
        Ok(())
    }
}

fn penalties() -> Vec<(u64, u16)> {
    PENALTIES.with(|cell| cell.borrow().clone())
}

fn reset_fixtures() {
    set_lease_exists(true);
    LEASES.with(|leases| leases.borrow_mut().clear());
    CLOSINGS.with(|cell| cell.borrow_mut().clear());
    FIXED_NOW.set(None);
    RUNNING_NOW.set(0);
    DEPOSIT.set(0);
    PENALTIES.with(|cell| cell.borrow_mut().clear());
    REGISTERED_VALIDATORS.with(|set| set.borrow_mut().clear());
    BONDED_PROVIDERS.with(|set| set.borrow_mut().clear());
    set_provider_key_override(None);
}

parameter_types! {
    pub const RefundWindow: u64 = 10;
    pub const DisputeWindow: u64 = 10;
    pub const DisputeLapse: u64 = 100;
    // Unix seconds since #234 (the evidence period is the Agent's signed
    // Unix-second window). 3600 mirrors agent-api's
    // MAX_METERING_PERIOD_SECONDS -- the producing side's own bound -- so
    // the cross-language fixture's 3600-second period is accepted; the
    // runtime wires the real bound (EscrowMaxMeteringPeriod).
    pub const MaxMeteringPeriodSeconds: u64 = 3600;
    pub const MinEscrowAmount: u64 = 10;
    pub const ReliabilityPenaltyBps: u16 = 500;
    // ADR-030 Sec4: 2,000 bps (20%), matching the runtime's own default.
    pub const MaxFeeBasisPoints: u16 = 2_000;
}

impl crate::Config for Test {
    type Currency = Balances;
    type ProviderKeyLookup = TestProviderKeyLookup;
    type LeaseInspector = TestLeaseInspector;
    type UnixTime = TestTime;
    type ReputationPenalty = RecordingReputationPenalty;
    type ValidatorInspector = TestValidatorInspector;
    type ProviderBondInspector = TestProviderBondInspector;
    type DisputeOrigin = frame_system::EnsureRoot<u64>;
    type PauseOrigin = frame_system::EnsureRoot<u64>;
    type FeeGovernanceOrigin = frame_system::EnsureRoot<u64>;
    type RefundWindow = RefundWindow;
    type DisputeWindow = DisputeWindow;
    type MaxMeteringPeriodSeconds = MaxMeteringPeriodSeconds;
    type MinEscrowAmount = MinEscrowAmount;
    type ReliabilityPenaltyBps = ReliabilityPenaltyBps;
    type MaxFeeBasisPoints = MaxFeeBasisPoints;
    type BlockTimeMillis = frame_support::traits::ConstU64<3_000>;
    type DisputeLapse = DisputeLapse;
    type DisputeDeposit = TestDisputeDeposit;
    type DepositHolds = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type WeightInfo = ();
}

const TREASURY: u64 = 5;

fn new_test_ext() -> sp_io::TestExternalities {
    reset_fixtures();
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![
            (PAYER, 1_000_000),
            (PROVIDER, 1_000_000),
            (OTHER, 1_000_000),
            (UNFUNDED, MinEscrowAmount::get() - 1),
            // `repatriate_reserved` (pallet_balances::do_transfer_reserved)
            // rejects a beneficiary that does not already exist on-chain
            // (`Error::DeadAccount`) -- mirrors this ADR's own
            // "Genesis/dev-chain concern" note that a real chain needs a
            // pre-existing `TreasuryAccount` for the fee path to work at
            // all. Funded at exactly `ExistentialDeposit` so fee tests can
            // assert on the exact delta the fee transfer adds.
            (TREASURY, 1),
        ],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(|| {
        System::set_block_number(1);
        // ADR-030's own default is 100 bps, but every pre-existing test
        // in this file predates ADR-030 and asserts on fee-less balances
        // -- explicitly disable the fee here so those assertions stay
        // correct, and let the dedicated fee tests in the "ADR-030"
        // section below opt back in per-test via
        // `set_fee_basis_points`/`set_treasury_account`.
        crate::FeeBasisPoints::<Test>::put(0);
    });
    ext
}

fn price() -> PriceSchedule {
    PriceSchedule {
        cpu_core_second: 2,
        ram_mb_second: 1,
        storage_gb_second: 3,
        network_mb: 5,
    }
}

fn fund(max_charge: u64) -> sp_runtime::DispatchResult {
    Escrow::fund_escrow(
        RuntimeOrigin::signed(PAYER),
        LEASE,
        PROVIDER,
        max_charge,
        price(),
        1,
        unlimited(),
    )
}

#[allow(clippy::too_many_arguments)]
fn signed_evidence(
    pair: &ed25519::Pair,
    lease_id: LeaseId,
    sequence: u64,
    period_start: u64,
    period_end: u64,
    cpu: u64,
    ram: u64,
    storage: u64,
    egress: u64,
    ingress: u64,
    gpu: u64,
    schema_version: u16,
) -> MeteringSummary {
    let mut evidence = MeteringSummary {
        workload_id: bounded_workload_id(TEST_WORKLOAD_ID),
        lease_id,
        sequence,
        period_start,
        period_end,
        cpu_core_seconds: cpu,
        ram_mb_seconds: ram,
        storage_gb_seconds: storage,
        network_egress_mb: egress,
        network_ingress_mb: ingress,
        gpu_seconds: gpu,
        metering_schema_version: schema_version,
        final_statement: true,
        signature: [0u8; 64],
    };
    let payload = Escrow::metering_signing_payload(&evidence);
    evidence.signature = pair.sign(&payload).0;
    evidence
}

/// `workload_id` as the pallet's bounded on-chain type
/// (`BoundedVec<u8, ConstU32<64>>`). Every test workload id is a
/// UUID-shaped string, far below the 64-byte bound; a failure here would
/// mean the bound itself regressed.
fn bounded_workload_id(workload_id: &str) -> BoundedVec<u8, ConstU32<64>> {
    workload_id
        .as_bytes()
        .to_vec()
        .try_into()
        .expect("test workload_id fits the on-chain bound")
}

/// The "normal" evidence used by most `complete_and_payout` tests:
/// charged_amount = 10*2 + 20*1 + 5*3 + (3+2)*5 = 20+20+15+25 = 80.
fn normal_evidence() -> MeteringSummary {
    signed_evidence(&provider_pair(), LEASE, 1, 0, 10, 10, 20, 5, 3, 2, 100, 1)
}

/// The same statement, signed as periodic: what `stream_settle` takes.
fn periodic(mut evidence: MeteringSummary) -> MeteringSummary {
    evidence.final_statement = false;
    let payload = Escrow::metering_signing_payload(&evidence);
    evidence.signature = provider_pair().sign(&payload).0;
    evidence
}

// ---------------------------------------------------------------------
// fund_escrow
// ---------------------------------------------------------------------

#[test]
fn fund_escrow_reserves_funds_and_creates_record() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_eq!(Balances::reserved_balance(PAYER), 200);
        assert_eq!(Balances::free_balance(PAYER), 999_800);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.payer, PAYER);
        assert_eq!(escrow.provider, PROVIDER);
        assert_eq!(escrow.max_charge, 200);
        assert_eq!(escrow.state, EscrowState::Funded);
        assert_eq!(escrow.last_evidence_sequence, 0);
    });
}

#[test]
fn fund_escrow_rejects_duplicate_lease_id() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_noop!(fund(200), crate::Error::<Test>::EscrowAlreadyFunded);
    });
}

#[test]
fn fund_escrow_rejects_below_minimum() {
    new_test_ext().execute_with(|| {
        assert_noop!(fund(1), crate::Error::<Test>::EscrowBelowMinimum);
    });
}

#[test]
fn fund_escrow_rejects_insufficient_free_balance() {
    new_test_ext().execute_with(|| {
        set_lease(
            LEASE,
            LeaseView {
                provider: PROVIDER,
                consumer: UNFUNDED,
                resources: None,
                started: true,
                over_since: None,
            },
        );
        assert_noop!(
            Escrow::fund_escrow(
                RuntimeOrigin::signed(UNFUNDED),
                LEASE,
                PROVIDER,
                1_000_000,
                price(),
                1,
                unlimited()
            ),
            crate::Error::<Test>::InsufficientFreeBalance
        );
    });
}

#[test]
fn fund_escrow_rejects_nonexistent_lease() {
    new_test_ext().execute_with(|| {
        set_lease_exists(false);
        assert_noop!(fund(200), crate::Error::<Test>::LeaseDoesNotExist);
    });
}

#[test]
fn fund_escrow_rejects_unsigned_origin() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Escrow::fund_escrow(
                RuntimeOrigin::none(),
                LEASE,
                PROVIDER,
                200,
                price(),
                1,
                unlimited()
            ),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn fund_escrow_rejects_when_paused() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(fund(200), crate::Error::<Test>::Paused);
    });
}

// ---------------------------------------------------------------------
// complete_and_payout: happy path
// ---------------------------------------------------------------------

#[test]
fn complete_and_payout_pays_provider_and_refunds_remainder() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER), // permissionless: any relayer
            LEASE,
            normal_evidence()
        ));
        // charged_amount = 80, remainder = 120.
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 999_920);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Completed);
        assert_eq!(escrow.last_evidence_sequence, 1);
    });
}

#[test]
fn complete_and_payout_emits_settled_event_with_evidence_hash() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        let evidence = normal_evidence();
        let expected_hash = frame_support::Hashable::blake2_256(&evidence);
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowSettled {
                    lease_id: LEASE,
                    provider: PROVIDER,
                    charged_amount: 80,
                    evidence_hash,
                }) if evidence_hash == expected_hash
            )
        });
        assert!(
            found,
            "EscrowSettled with the expected evidence hash was not emitted"
        );
    });
}

#[test]
fn complete_and_payout_zero_usage_refunds_everything() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        let evidence = signed_evidence(&provider_pair(), LEASE, 1, 0, 10, 0, 0, 0, 0, 0, 0, 1);
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
    });
}

// ---------------------------------------------------------------------
// complete_and_payout: adversarial cases
// ---------------------------------------------------------------------

#[test]
fn complete_and_payout_rejects_double_completion() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        let replay = signed_evidence(&provider_pair(), LEASE, 2, 10, 20, 1, 1, 1, 1, 1, 0, 1);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, replay),
            crate::Error::<Test>::EscrowNotFunded
        );
    });
}

#[test]
fn complete_and_payout_rejects_forged_signature() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        // Signed by a key that is not the registered provider's.
        let forged = signed_evidence(&forged_pair(), LEASE, 1, 0, 10, 10, 20, 5, 3, 2, 100, 1);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, forged),
            crate::Error::<Test>::InvalidSignature
        );
    });
}

#[test]
fn complete_and_payout_rejects_tampered_evidence() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        // Validly signed, then a field is mutated after signing -- the
        // signature no longer covers the bytes actually submitted.
        let mut evidence = normal_evidence();
        evidence.cpu_core_seconds += 1;
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::InvalidSignature
        );
    });
}

#[test]
fn complete_and_payout_rejects_sequence_replay() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let first = signed_evidence(&provider_pair(), LEASE, 5, 0, 10, 1, 1, 1, 1, 1, 0, 1);
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            first
        ));
        // A second escrow so the replayed sequence is checked, not
        // rejected merely because the first escrow already completed.
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            OTHER_LEASE,
            PROVIDER,
            1_000,
            price(),
            1,
            unlimited()
        ));
        let replay = signed_evidence(&provider_pair(), OTHER_LEASE, 5, 0, 10, 1, 1, 1, 1, 1, 0, 1);
        // sequence 5 was already consumed on LEASE, but each escrow tracks
        // its own last_evidence_sequence starting at 0, so this must
        // succeed for OTHER_LEASE...
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            OTHER_LEASE,
            replay
        ));
        // ...while resubmitting the same sequence again against the same
        // escrow is a replay.
        let same_sequence_again =
            signed_evidence(&provider_pair(), LEASE, 5, 10, 20, 1, 1, 1, 1, 1, 0, 1);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, same_sequence_again),
            crate::Error::<Test>::EscrowNotFunded
        );
    });
}

#[test]
fn complete_and_payout_rejects_lease_id_mismatch() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            OTHER_LEASE,
            PROVIDER,
            200,
            price(),
            1,
            unlimited()
        ));
        // Evidence genuinely signed for OTHER_LEASE, replayed against LEASE.
        let evidence =
            signed_evidence(&provider_pair(), OTHER_LEASE, 1, 0, 10, 1, 1, 1, 1, 1, 0, 1);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::LeaseIdMismatch
        );
    });
}

#[test]
fn complete_and_payout_caps_a_charge_over_the_escrow_and_degrades() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50)); // charged_amount(80) > max_charge(50)
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Degraded);
        assert_eq!(escrow.cumulative_charged, 50);
        assert_eq!(Balances::reserved_balance(PAYER), 50);
    });
}

#[test]
fn complete_and_payout_rejects_period_too_long() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = signed_evidence(
            &provider_pair(),
            LEASE,
            1,
            0,
            MaxMeteringPeriodSeconds::get() + 1,
            1,
            1,
            1,
            1,
            1,
            0,
            1,
        );
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::MeteringPeriodTooLong
        );
    });
}

#[test]
fn complete_and_payout_rejects_invalid_period() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = signed_evidence(&provider_pair(), LEASE, 1, 10, 5, 1, 1, 1, 1, 1, 0, 1);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::InvalidMeteringPeriod
        );
    });
}

#[test]
fn complete_and_payout_rejects_schema_version_mismatch() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = signed_evidence(&provider_pair(), LEASE, 1, 0, 10, 1, 1, 1, 1, 1, 0, 2);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::MeteringSchemaVersionMismatch
        );
    });
}

#[test]
fn complete_and_payout_rejects_unregistered_provider() {
    new_test_ext().execute_with(|| {
        set_lease(
            LEASE,
            LeaseView {
                provider: OTHER,
                consumer: PAYER,
                resources: None,
                started: true,
                over_since: None,
            },
        );
        // Fund an escrow naming a provider ProviderKeyLookup has no key for.
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            OTHER,
            200,
            price(),
            1,
            unlimited()
        ));
        let evidence = signed_evidence(&provider_pair(), LEASE, 1, 0, 10, 1, 1, 1, 1, 1, 0, 1);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::ProviderKeyNotFound
        );
    });
}

#[test]
fn a_charge_too_large_to_compute_is_capped_at_max_charge() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            PROVIDER,
            1_000,
            PriceSchedule {
                cpu_core_second: u64::MAX,
                ..price()
            },
            1,
            unlimited()
        ));
        let evidence = signed_evidence(
            &provider_pair(),
            LEASE,
            1,
            0,
            10,
            u64::MAX,
            0,
            0,
            0,
            0,
            0,
            1,
        );
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        let escrow = crate::Escrows::<Test>::get(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Degraded);
        assert_eq!(escrow.cumulative_charged, 1_000);
    });
}

#[test]
fn complete_and_payout_rejects_network_sum_overflow() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = signed_evidence(
            &provider_pair(),
            LEASE,
            1,
            0,
            10,
            0,
            0,
            0,
            u64::MAX,
            u64::MAX,
            0,
            1,
        );
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::ArithmeticOverflow
        );
    });
}

#[test]
fn complete_and_payout_rejects_when_paused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, normal_evidence()),
            crate::Error::<Test>::Paused
        );
    });
}

#[test]
fn complete_and_payout_blocked_while_disputed() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, normal_evidence()),
            crate::Error::<Test>::EscrowNotFunded
        );
    });
}

// ---------------------------------------------------------------------
// refund_escrow
// ---------------------------------------------------------------------

#[test]
fn refund_escrow_rejects_before_window_elapses() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        end_lease(LEASE);
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::RefundWindowNotElapsed
        );
    });
}

#[test]
fn refund_escrow_succeeds_after_window_elapses() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Refunded);
    });
}

#[test]
fn refund_escrow_rejects_non_payer() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        System::set_block_number(1 + RefundWindow::get());
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(OTHER), LEASE),
            crate::Error::<Test>::NotPayer
        );
    });
}

#[test]
fn refund_escrow_rejects_when_paused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::Paused
        );
    });
}

#[test]
fn refund_escrow_rejects_after_dispute() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        System::set_block_number(1 + RefundWindow::get());
        // Self-service refund must not be able to bypass an open dispute --
        // only resolve_dispute can move a Disputed escrow forward.
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::EscrowNotFunded
        );
    });
}

// ---------------------------------------------------------------------
// dispute_escrow
// ---------------------------------------------------------------------

#[test]
fn dispute_escrow_allowed_for_payer_and_provider() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Disputed);

        assert_ok!(fund_other_lease());
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PROVIDER),
            OTHER_LEASE,
            [2u8; 32]
        ));
        assert_eq!(
            Escrow::escrows(OTHER_LEASE).unwrap().state,
            EscrowState::Disputed
        );
    });
}

fn fund_other_lease() -> sp_runtime::DispatchResult {
    Escrow::fund_escrow(
        RuntimeOrigin::signed(PAYER),
        OTHER_LEASE,
        PROVIDER,
        200,
        price(),
        1,
        unlimited(),
    )
}

#[test]
fn dispute_escrow_rejects_unrelated_account() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(OTHER), LEASE, [1u8; 32]),
            crate::Error::<Test>::NotPartyToEscrow
        );
    });
}

#[test]
fn dispute_escrow_rejects_double_dispute() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PAYER), LEASE, [1u8; 32]),
            crate::Error::<Test>::AlreadyDisputed
        );
    });
}

#[test]
fn dispute_escrow_allowed_after_completion_within_window() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        System::set_block_number(1 + DisputeWindow::get());
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Disputed);
    });
}

#[test]
fn dispute_escrow_rejects_after_window_elapsed_post_completion() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        System::set_block_number(2 + DisputeWindow::get());
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PAYER), LEASE, [1u8; 32]),
            crate::Error::<Test>::DisputeWindowElapsed
        );
    });
}

#[test]
fn dispute_escrow_rejects_when_paused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PAYER), LEASE, [1u8; 32]),
            crate::Error::<Test>::Paused
        );
    });
}

// ---------------------------------------------------------------------
// resolve_dispute
// ---------------------------------------------------------------------

#[test]
fn resolve_dispute_pay_provider_outcome() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        assert_eq!(Balances::free_balance(PAYER), 999_920);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().state,
            EscrowState::Completed
        );
        // A rejected dispute (provider paid as originally billed) applies
        // no reputation penalty to either side.
        assert!(penalties().is_empty());
    });
}

#[test]
fn resolve_dispute_refund_payer_outcome_applies_penalty() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Refunded);
        assert_eq!(penalties(), vec![(PROVIDER, ReliabilityPenaltyBps::get())]);
    });
}

#[test]
fn resolve_dispute_rejects_non_root_origin() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_noop!(
            Escrow::resolve_dispute(
                RuntimeOrigin::signed(PAYER),
                LEASE,
                DisputeOutcome::RefundPayer
            ),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn resolve_dispute_rejects_when_not_disputed() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_noop!(
            Escrow::resolve_dispute(RuntimeOrigin::root(), LEASE, DisputeOutcome::RefundPayer),
            crate::Error::<Test>::NotDisputed
        );
    });
}

#[test]
fn resolve_dispute_rejects_payout_exceeding_cap() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_noop!(
            Escrow::resolve_dispute(
                RuntimeOrigin::root(),
                LEASE,
                DisputeOutcome::PayProvider(201)
            ),
            crate::Error::<Test>::PayoutExceedsCap
        );
    });
}

#[test]
fn resolve_dispute_rejects_when_paused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(
            Escrow::resolve_dispute(RuntimeOrigin::root(), LEASE, DisputeOutcome::RefundPayer),
            crate::Error::<Test>::Paused
        );
    });
}

// ---------------------------------------------------------------------
// set_paused / emergency pause semantics
// ---------------------------------------------------------------------

#[test]
fn set_paused_requires_root() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Escrow::set_paused(RuntimeOrigin::signed(PAYER), true),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn pause_freezes_reserved_funds_without_seizing_or_refunding() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        // Every transition is blocked...
        assert_noop!(fund(200), crate::Error::<Test>::Paused);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, normal_evidence()),
            crate::Error::<Test>::Paused
        );
        // ...but the reservation itself is untouched: not seized, not
        // auto-refunded (ADR-029 Sec10).
        assert_eq!(Balances::reserved_balance(PAYER), 200);
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Funded);
        // Unpausing restores normal operation.
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), false));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
    });
}

// ---------------------------------------------------------------------
// unauthorized (unsigned) origin on every non-governance privileged call
//
// `fund_escrow_rejects_unsigned_origin` already covers fund_escrow above;
// `resolve_dispute_rejects_non_root_origin` and `set_paused_requires_root`
// already cover the two EnsureRoot-gated calls. The three remaining
// ensure_signed-gated calls are covered here.
// ---------------------------------------------------------------------

#[test]
fn complete_and_payout_rejects_unsigned_origin() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::none(), LEASE, normal_evidence()),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn refund_escrow_rejects_unsigned_origin() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        System::set_block_number(1 + RefundWindow::get());
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::none(), LEASE),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn dispute_escrow_rejects_unsigned_origin() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::none(), LEASE, [1u8; 32]),
            DispatchError::BadOrigin
        );
    });
}

// ---------------------------------------------------------------------
// zero-remainder boundary: charged_amount == max_charge exactly, so the
// `if !remainder.is_zero()` unreserve branch in both complete_and_payout
// and resolve_dispute's PayProvider arm must be skippable without leaving
// any stray reservation behind.
// ---------------------------------------------------------------------

#[test]
fn complete_and_payout_exact_max_charge_leaves_no_remainder() {
    new_test_ext().execute_with(|| {
        // charged_amount = 10*2 + 20*1 + 5*3 + (3+2)*5 = 80; fund exactly 80.
        assert_ok!(fund(80));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 999_920);
    });
}

#[test]
fn resolve_dispute_pay_provider_exact_max_charge_leaves_no_remainder() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(80));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 999_920);
    });
}

// ---------------------------------------------------------------------
// invariant / property-style tests
//
// This workspace has no proptest/quickcheck dependency anywhere (checked
// across every pallet's Cargo.toml); rather than introduce one unilaterally
// for a single pallet, these sweep a deterministic table of cases to assert
// the same invariants a property test would, over a range of inputs.
// ---------------------------------------------------------------------

#[test]
fn invariant_total_balance_conserved_and_charge_plus_remainder_equals_max_charge_across_cases() {
    // (max_charge, cpu, ram, storage, egress, ingress) -- each case funds a
    // fresh lease and completes it, then checks the two invariants that
    // must hold no matter the usage figures: (1) payer + provider free
    // balance combined never changes (funds only ever move between the
    // two parties, never minted or burned), and (2) charged_amount +
    // refunded remainder == max_charge exactly (no dust lost or created).
    let cases: [(u64, u64, u64, u64, u64, u64); 5] = [
        (1_000, 10, 20, 5, 3, 2),      // ordinary partial usage
        (1_000, 0, 0, 0, 0, 0),        // zero usage, full refund
        (80, 10, 20, 5, 3, 2),         // usage exactly exhausts max_charge
        (10, 0, 1, 0, 0, 0),           // tiny usage just above MinEscrowAmount
        (5_000, 100, 200, 50, 30, 20), // large usage, still under cap
    ];

    for (idx, (max_charge, cpu, ram, storage, egress, ingress)) in cases.into_iter().enumerate() {
        new_test_ext().execute_with(|| {
            let lease_id: LeaseId = 1_000 + idx as LeaseId;
            let total_before = Balances::free_balance(PAYER)
                + Balances::reserved_balance(PAYER)
                + Balances::free_balance(PROVIDER);

            assert_ok!(Escrow::fund_escrow(
                RuntimeOrigin::signed(PAYER),
                lease_id,
                PROVIDER,
                max_charge,
                price(),
                1,
                unlimited()
            ));
            let evidence = signed_evidence(
                &provider_pair(),
                lease_id,
                1,
                0,
                10,
                cpu,
                ram,
                storage,
                egress,
                ingress,
                0,
                1,
            );
            assert_ok!(Escrow::complete_and_payout(
                RuntimeOrigin::signed(OTHER),
                lease_id,
                evidence
            ));

            pass_dispute_window();
            if crate::PayoutHolds::<Test>::contains_key(lease_id) {
                release(lease_id);
            }

            let total_after = Balances::free_balance(PAYER)
                + Balances::reserved_balance(PAYER)
                + Balances::free_balance(PROVIDER);
            assert_eq!(
                total_before, total_after,
                "case {idx}: total balance across payer+provider must be conserved"
            );
            assert_eq!(
                Balances::reserved_balance(PAYER),
                0,
                "case {idx}: no reservation may survive a completed escrow"
            );

            let provider_price = price();
            let expected_charge = cpu * provider_price.cpu_core_second
                + ram * provider_price.ram_mb_second
                + storage * provider_price.storage_gb_second
                + (egress + ingress) * provider_price.network_mb;
            let provider_gain = Balances::free_balance(PROVIDER) - 1_000_000;
            assert_eq!(
                provider_gain, expected_charge,
                "case {idx}: provider must be paid exactly the computed charge"
            );
            assert_eq!(
                provider_gain + (max_charge - expected_charge),
                max_charge,
                "case {idx}: charged_amount + refunded remainder must equal max_charge"
            );
        });
    }
}

// ---------------------------------------------------------------------
// Reserve-balance contamination guard: fund_escrow rejects a payer who is
// currently a registered Network Validator (the same account is not
// blocked in escrow's own tests from also being tracked by
// `pallet-network-validator` in production -- both reserve against the
// same untagged pallet_balances reserved pool, see this pallet's module
// doc comment).
// ---------------------------------------------------------------------

#[test]
fn fund_escrow_rejects_registered_validator() {
    new_test_ext().execute_with(|| {
        set_registered_validator(PAYER, true);
        assert_noop!(fund(200), crate::Error::<Test>::PayerIsRegisteredValidator);
        // No partial state: nothing reserved, no record created.
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert!(Escrow::escrows(LEASE).is_none());
    });
}

#[test]
fn fund_escrow_succeeds_once_validator_status_is_cleared() {
    new_test_ext().execute_with(|| {
        set_registered_validator(PAYER, true);
        assert_noop!(fund(200), crate::Error::<Test>::PayerIsRegisteredValidator);
        set_registered_validator(PAYER, false);
        assert_ok!(fund(200));
    });
}

#[test]
fn fund_escrow_does_not_reject_an_unrelated_validator() {
    new_test_ext().execute_with(|| {
        // Only PAYER's own validator status matters, not the provider's or
        // some other account's.
        set_registered_validator(PROVIDER, true);
        set_registered_validator(OTHER, true);
        assert_ok!(fund(200));
    });
}

// ---------------------------------------------------------------------
// ADR-036 §5: reserve-balance contamination guard, third edge --
// fund_escrow rejects a payer who currently has an open bond in
// pallet-provider-registry.
// ---------------------------------------------------------------------

#[test]
fn fund_escrow_rejects_bonded_provider() {
    new_test_ext().execute_with(|| {
        set_bonded_provider(PAYER, true);
        assert_noop!(fund(200), crate::Error::<Test>::PayerIsBondedProvider);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert!(Escrow::escrows(LEASE).is_none());
    });
}

#[test]
fn fund_escrow_succeeds_once_bond_is_cleared() {
    new_test_ext().execute_with(|| {
        set_bonded_provider(PAYER, true);
        assert_noop!(fund(200), crate::Error::<Test>::PayerIsBondedProvider);
        set_bonded_provider(PAYER, false);
        assert_ok!(fund(200));
    });
}

// ---------------------------------------------------------------------
// PayerOpenEscrowCount bookkeeping: backs the reverse guard (a Network
// Validator registration must not succeed for an account with an open
// escrow as payer). Exercised directly here since pallet-escrow has no
// dependency on pallet-network-validator to dispatch through.
// ---------------------------------------------------------------------

#[test]
fn fund_escrow_increments_payer_open_escrow_count() {
    new_test_ext().execute_with(|| {
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
        assert_ok!(fund(200));
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);
        assert_ok!(fund_other_lease());
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 2);
    });
}

#[test]
fn complete_and_payout_decrements_payer_open_escrow_count() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        release(LEASE);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

#[test]
fn refund_escrow_decrements_payer_open_escrow_count() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

#[test]
fn resolve_dispute_from_funded_decrements_payer_open_escrow_count_once() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        // Still open (Disputed still holds the reservation) until resolved.
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

#[test]
fn redispute_after_completion_does_not_double_decrement_payer_open_escrow_count() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        // Already decremented by complete_and_payout.
        // The held charge keeps the slot open.
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);
        System::set_block_number(1 + DisputeWindow::get());
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        // Must not underflow past zero (saturating) or go negative.
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

// ---------------------------------------------------------------------
// resolve_dispute's shortfall write-off fail-safe.
//
// These reproduce the actual finding's mechanism directly with Balances
// primitives (reserve + slash_reserved), the same shape any other pallet
// sharing this account's reserved balance would trigger -- exactly what
// pallet-network-validator's slash_round_submitters does in production,
// without needing pallet-escrow to depend on pallet-network-validator to
// demonstrate it. `reserve_contamination_strands_escrow_until_writeoff`
// is the direct "would have failed before this fix, passes after" case:
// every existing settlement path (complete_and_payout, refund_escrow)
// still fails closed exactly as before -- that guarantee is not weakened
// -- but resolve_dispute can now recover the escrow instead of leaving it
// permanently stuck.
// ---------------------------------------------------------------------

#[test]
fn reserve_contamination_strands_escrow_until_writeoff() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_eq!(Balances::reserved_balance(PAYER), 200);

        // Simulate an unrelated pallet (e.g. pallet-network-validator)
        // also reserving against the *same* AccountId, then slashing a
        // flat amount from the account's total reserved balance --
        // exactly what pallet_balances::ReservableCurrency's untagged
        // reserved pool allows, and exactly the mechanism this PR's fix
        // closes off going forward via the fund_escrow/register_validator
        // guards. Reserve 500 (e.g. validator stake), then slash 600 --
        // more than that 500 -- so the slash eats into the escrow's own
        // 200, leaving only 100 actually reserved for PAYER in total.
        assert_ok!(Balances::reserve(&PAYER, 500));
        assert_eq!(Balances::reserved_balance(PAYER), 700);
        let (imbalance, shortfall) = Balances::slash_reserved(&PAYER, 600);
        drop(imbalance);
        assert_eq!(
            shortfall, 0,
            "600 was available to slash out of 700 reserved"
        );
        assert_eq!(Balances::reserved_balance(PAYER), 100);

        // Every fund-moving path now fails closed -- no partial payment,
        // the escrow stays exactly as it was (Funded, still recording
        // max_charge = 200) because it genuinely cannot deliver on that
        // recorded amount from what's actually left reserved.
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, normal_evidence()),
            crate::Error::<Test>::ReserveAccountingInconsistent
        );
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::ReserveAccountingInconsistent
        );
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Funded);

        // The fail-safe: a root-gated resolve_dispute can now recover it.
        // Dispute evidence indicates the provider should be paid the full
        // 80 owed; pay that first (same priority the normal path always
        // used), return whatever's left to the payer, and write off
        // exactly the portion that's genuinely gone.
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));

        // Provider made whole for the full disputed amount (it was
        // actually available: 100 reserved >= 80 owed).
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        // Payer gets back only what was actually left (100 - 80 = 20),
        // not the nominal remainder (200 - 80 = 120) -- the other 100 was
        // already gone before this call ever ran. PAYER's free balance
        // reflects: 1_000_000 - 200 (fund_escrow) - 500 (the simulated
        // other-pallet reserve, never returned -- it was slashed) + 20
        // (the remainder actually recovered here) = 999_320.
        assert_eq!(Balances::free_balance(PAYER), 999_320);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().state,
            EscrowState::Completed
        );
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);

        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowShortfallWrittenOff {
                    lease_id: LEASE,
                    payer: PAYER,
                    provider: PROVIDER,
                    expected_total: 200,
                    provider_amount: 80,
                    payer_amount: 20,
                    shortfall: 100,
                })
            )
        });
        assert!(
            found,
            "EscrowShortfallWrittenOff was not emitted with the expected amounts"
        );
    });
}

#[test]
fn resolve_dispute_refund_payer_writes_off_confirmed_shortfall() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        // Drain everything but 50 of PAYER's reserved balance via the same
        // shared-pool mechanism.
        assert_ok!(Balances::reserve(&PAYER, 500));
        let (imbalance, shortfall) = Balances::slash_reserved(&PAYER, 650);
        drop(imbalance);
        assert_eq!(shortfall, 0);
        assert_eq!(Balances::reserved_balance(PAYER), 50);

        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PROVIDER),
            LEASE,
            [2u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));

        // Payer gets back only the 50 that was actually there, not the
        // nominal 200. PAYER's free balance reflects: 1_000_000 - 200
        // (fund_escrow) - 500 (the simulated other-pallet reserve, never
        // returned -- it was slashed) + 50 (actually recovered here) =
        // 999_350.
        assert_eq!(Balances::free_balance(PAYER), 999_350);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Refunded);
        // The provider-loss reliability penalty still applies -- the
        // write-off changes what could be *paid*, not the dispute's own
        // finding of who was at fault.
        assert_eq!(penalties(), vec![(PROVIDER, ReliabilityPenaltyBps::get())]);

        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowShortfallWrittenOff {
                    lease_id: LEASE,
                    payer: PAYER,
                    provider: PROVIDER,
                    expected_total: 200,
                    provider_amount: 0,
                    payer_amount: 50,
                    shortfall: 150,
                })
            )
        });
        assert!(
            found,
            "EscrowShortfallWrittenOff was not emitted with the expected amounts"
        );
    });
}

#[test]
fn resolve_dispute_without_shortfall_never_emits_writeoff_event() {
    new_test_ext().execute_with(|| {
        // The ordinary, non-contaminated case -- confirms the write-off
        // event is genuinely conditional, not emitted on every resolution.
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowShortfallWrittenOff { .. })
            )
        });
        assert!(
            !found,
            "EscrowShortfallWrittenOff must not fire when nothing is actually short"
        );
        assert!(
            !System::events().into_iter().any(|record| matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::DisputeMovedNoFunds { .. })
            )),
            "this resolution moved funds"
        );
    });
}

// ---------------------------------------------------------------------
// Dispute re-arming / double-payment fix (second finding, same session as
// the reserve-contamination write-off fix above).
//
// `dispute_of_normally_completed_escrow_cannot_double_pay_from_unrelated_escrow`
// is the direct "would have failed before this fix, passes after" case: it
// reproduces the exact mechanism the finding described -- escrow A settles
// normally, a second, unrelated, still-`Funded` escrow B gives the payer
// enough account-wide reserved balance to look "not short," and disputing
// A (once, exactly as ADR-029 Sec4.4 allows) must not let `resolve_dispute`
// silently pay the provider a second time out of B's reservation.
// ---------------------------------------------------------------------

#[test]
fn dispute_of_normally_completed_escrow_cannot_double_pay_from_unrelated_escrow() {
    new_test_ext().execute_with(|| {
        // Escrow A (LEASE) settles normally: provider paid 80, A's own
        // reservation is fully released back/forward, nothing left
        // reserved for A specifically.
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        // The charge is held, the remainder is back with the payer.
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert_eq!(Balances::reserved_balance(PAYER), 80);

        // PAYER has a second, entirely unrelated, still-open escrow B
        // (OTHER_LEASE) with its own 200 reserved -- this is exactly the
        // account-wide balance the buggy shortfall check could mistake for
        // "A still has funds available."
        assert_ok!(fund_other_lease());
        assert_eq!(Balances::reserved_balance(PAYER), 280);

        // Within the legitimate post-completion dispute window, dispute A
        // -- allowed exactly once, by design (ADR-029 Sec4.4).
        System::set_block_number(1 + DisputeWindow::get());
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));

        // Resolving that dispute as PayProvider(80) must not pay the
        // provider a second time, and must not touch escrow B's funds at
        // all -- before the fix, the account-level shortfall check saw
        // B's 200 reserved, concluded "enough is reserved for A," and
        // silently drained B to pay A's provider again.
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));

        assert_eq!(
            Balances::free_balance(PROVIDER),
            1_000_080,
            "provider must not be paid a second time for the same charge"
        );
        assert_eq!(
            Balances::reserved_balance(PAYER),
            200,
            "escrow B's reserved funds must be completely untouched"
        );
        let escrow_b = Escrow::escrows(OTHER_LEASE).unwrap();
        assert_eq!(
            escrow_b.state,
            EscrowState::Funded,
            "escrow B must be untouched and still funded"
        );
        assert_eq!(escrow_b.max_charge, 200);

        // A's dispute resolves as a full, honest write-off: nothing left
        // to pay, nothing left to return, since A's own funds were already
        // fully disbursed by the earlier normal completion.
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().state,
            EscrowState::Completed
        );
        assert!(
            !System::events().into_iter().any(|record| matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowShortfallWrittenOff { .. })
            )),
            "nothing was short"
        );
    });
}

#[test]
fn dispute_of_normally_refunded_escrow_does_not_drain_unrelated_escrow() {
    new_test_ext().execute_with(|| {
        // Escrow A (LEASE) self-refunds normally.
        assert_ok!(fund(200));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);

        // A second, unrelated, still-open escrow B with its own reserved
        // funds.
        assert_ok!(fund_other_lease());
        assert_eq!(Balances::reserved_balance(PAYER), 200);
        assert_eq!(Balances::free_balance(PAYER), 999_800);

        // Still within DisputeWindow of A's refund -- the payer disputes
        // it, exactly once, as ADR-029 Sec4.4 allows.
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [3u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));

        // Escrow B's funds must be completely untouched.
        assert_eq!(Balances::reserved_balance(PAYER), 200);
        assert_eq!(Balances::free_balance(PAYER), 999_800);
        assert_eq!(
            Escrow::escrows(OTHER_LEASE).unwrap().state,
            EscrowState::Funded
        );
        // The reputation consequence still applies even though no new
        // funds moved -- the dispute's finding of fault is independent of
        // what could be recovered.
        assert_eq!(penalties(), vec![(PROVIDER, ReliabilityPenaltyBps::get())]);

        assert!(
            !System::events().into_iter().any(|record| matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowShortfallWrittenOff { .. })
            )),
            "nothing of the refunded escrow was expected to be reserved"
        );
        assert!(
            System::events().into_iter().any(|record| matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::DisputeMovedNoFunds {
                    lease_id: LEASE,
                    paid_out: 0,
                })
            )),
            "the refund was already complete, so the resolution moved nothing"
        );
    });
}

#[test]
fn second_dispute_of_an_already_resolved_escrow_is_rejected() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().state,
            EscrowState::Completed
        );

        // Still well within a fresh DisputeWindow of the resolution block
        // (settled_at was reset to it) -- the second dispute must still be
        // rejected, regardless of window timing, because this escrow has
        // already used its one lifetime dispute opportunity.
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PAYER), LEASE, [2u8; 32]),
            crate::Error::<Test>::EscrowAlreadyDisputedOnce
        );
    });
}

#[test]
fn second_dispute_of_a_refund_payer_resolution_is_rejected() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Refunded);

        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PROVIDER), LEASE, [4u8; 32]),
            crate::Error::<Test>::EscrowAlreadyDisputedOnce
        );
    });
}

#[test]
fn first_ever_dispute_after_normal_completion_is_still_allowed() {
    // Regression guard, per ADR-029 Sec4.4: a completed payout is
    // disputable exactly once, within DisputeWindow -- this fix must not
    // remove that intended feature, only block a *second* dispute.
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        System::set_block_number(1 + DisputeWindow::get());
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Disputed);
        assert!(Escrow::escrows(LEASE).unwrap().disputed_once);
    });
}

#[test]
fn first_legitimate_dispute_from_funded_still_pays_out_normally_with_no_other_escrows() {
    // Regression guard: the ordinary, non-contaminated, single-escrow case
    // (no other open escrow to ever confuse the shortfall check with) must
    // behave exactly as before this fix -- a real transfer, not a write-off.
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        assert_eq!(Balances::free_balance(PAYER), 999_920);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowShortfallWrittenOff { .. })
            )
        });
        assert!(
            !found,
            "a clean, single-escrow dispute from Funded must not write anything off"
        );
    });
}

// ---------------------------------------------------------------------
// ADR-030: protocol usage fee
//
// Every pre-existing test above runs with the fee disabled
// (`new_test_ext` explicitly zeroes `FeeBasisPoints`); these tests
// exercise the fee path itself, opting fee/treasury state back in per
// test via `set_fee_basis_points`/`set_treasury_account`.
// ---------------------------------------------------------------------

/// Evidence that charges exactly `cpu * price().cpu_core_second` --
/// every other usage dimension is zero, so the charge is trivial to
/// predict by hand.
fn fee_evidence(lease_id: LeaseId, sequence: u64, cpu: u64) -> MeteringSummary {
    signed_evidence(
        &provider_pair(),
        lease_id,
        sequence,
        0,
        10,
        cpu,
        0,
        0,
        0,
        0,
        0,
        1,
    )
}

#[test]
fn default_fee_basis_points_is_100_bps_per_adr030() {
    // Deliberately not `new_test_ext()`, which explicitly zeroes the fee
    // for every other test in this file -- this checks the pallet's own
    // un-overridden `ValueQuery` default.
    sp_io::TestExternalities::default().execute_with(|| {
        assert_eq!(Escrow::fee_basis_points(), 100);
    });
}

#[test]
fn complete_and_payout_applies_default_fee_to_treasury_and_provider() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 100));
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        assert_ok!(fund(20_000));
        // charged_amount = 5_000 * 2 = 10_000; fee = 10_000 * 100 / 10_000 = 100.
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            fee_evidence(LEASE, 1, 5_000)
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000 + 9_900);
        assert_eq!(Balances::free_balance(TREASURY), 1 + 100);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        // max_charge (20_000) - charged_amount (10_000) = 10_000 refunded.
        assert_eq!(Balances::free_balance(PAYER), 1_000_000 - 20_000 + 10_000);

        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::ProtocolFeeCollected {
                    lease_id: LEASE,
                    fee_amount: 100,
                    treasury_account: TREASURY,
                })
            )
        });
        assert!(found, "ProtocolFeeCollected was not emitted");
    });
}

#[test]
fn fee_at_hard_cap_computes_correctly() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 2_000));
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        assert_ok!(fund(20_000));
        // charged_amount = 10_000; fee = 10_000 * 2_000 / 10_000 = 2_000.
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            fee_evidence(LEASE, 1, 5_000)
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000 + 8_000);
        assert_eq!(Balances::free_balance(TREASURY), 1 + 2_000);
    });
}

#[test]
fn set_fee_basis_points_rejects_above_hard_cap_and_leaves_storage_unchanged() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 500));
        assert_noop!(
            Escrow::set_fee_basis_points(RuntimeOrigin::root(), 2_001),
            crate::Error::<Test>::FeeExceedsCap
        );
        assert_eq!(Escrow::fee_basis_points(), 500);
    });
}

#[test]
fn set_fee_basis_points_at_exactly_the_cap_is_accepted() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 2_000));
        assert_eq!(Escrow::fee_basis_points(), 2_000);
    });
}

#[test]
fn zero_fee_sends_full_amount_to_provider_and_emits_no_fee_event() {
    new_test_ext().execute_with(|| {
        // FeeBasisPoints is already 0 by default (new_test_ext);
        // TreasuryAccount is deliberately left unset, to prove a zero
        // rate needs no configured treasury at all.
        assert_ok!(fund(200));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        assert_eq!(Balances::free_balance(TREASURY), 1);
        let fee_event_found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::ProtocolFeeCollected { .. })
            )
        });
        assert!(
            !fee_event_found,
            "a zero fee must not emit ProtocolFeeCollected"
        );
    });
}

#[test]
fn fund_escrow_never_touches_the_fee_path() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 2_000));
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        assert_ok!(fund(20_000));
        assert_eq!(Balances::free_balance(TREASURY), 1);
        let fee_event_found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::ProtocolFeeCollected { .. })
            )
        });
        assert!(
            !fee_event_found,
            "fund_escrow must never emit ProtocolFeeCollected"
        );
    });
}

#[test]
fn refund_escrow_never_touches_the_fee_path() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 2_000));
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        assert_ok!(fund(20_000));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(Balances::free_balance(TREASURY), 1);
        let fee_event_found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::ProtocolFeeCollected { .. })
            )
        });
        assert!(
            !fee_event_found,
            "refund_escrow must never emit ProtocolFeeCollected"
        );
    });
}

#[test]
fn resolve_dispute_refund_payer_never_touches_the_fee_path() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 2_000));
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        assert_ok!(fund(20_000));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(Balances::free_balance(TREASURY), 1);
        let fee_event_found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::ProtocolFeeCollected { .. })
            )
        });
        assert!(
            !fee_event_found,
            "resolve_dispute's RefundPayer outcome must never emit ProtocolFeeCollected"
        );
    });
}

#[test]
fn resolve_dispute_pay_provider_applies_identical_fee_logic_as_complete_and_payout() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 100));
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        assert_ok!(fund(20_000));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(10_000)
        ));
        // Identical split to complete_and_payout's own 10_000-at-100bps
        // case: fee = 100, provider = 9_900.
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000 + 9_900);
        assert_eq!(Balances::free_balance(TREASURY), 1 + 100);

        let settled_event_found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::DisputeResolved {
                    lease_id: LEASE,
                    provider_amount: 9_900,
                    ..
                })
            )
        });
        assert!(
            settled_event_found,
            "DisputeResolved.provider_amount must report the post-fee amount actually paid"
        );
        let fee_event_found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::ProtocolFeeCollected {
                    lease_id: LEASE,
                    fee_amount: 100,
                    treasury_account: TREASURY,
                })
            )
        });
        assert!(fee_event_found, "ProtocolFeeCollected was not emitted");
    });
}

#[test]
fn payout_with_treasury_unset_and_nonzero_fee_fails_closed() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 100));
        // TreasuryAccount is deliberately left unset.
        assert_ok!(fund(20_000));
        assert_noop!(
            Escrow::complete_and_payout(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                fee_evidence(LEASE, 1, 5_000)
            ),
            crate::Error::<Test>::TreasuryAccountNotConfigured
        );
        // No funds moved: the reservation is untouched and the escrow is
        // still Funded.
        assert_eq!(Balances::reserved_balance(PAYER), 20_000);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Funded);
    });
}

#[test]
fn dispute_pay_provider_with_treasury_unset_and_nonzero_fee_fails_closed() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 100));
        assert_ok!(fund(20_000));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_noop!(
            Escrow::resolve_dispute(
                RuntimeOrigin::root(),
                LEASE,
                DisputeOutcome::PayProvider(10_000)
            ),
            crate::Error::<Test>::TreasuryAccountNotConfigured
        );
        assert_eq!(Balances::reserved_balance(PAYER), 20_000);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Disputed);
    });
}

#[test]
fn set_fee_basis_points_rejects_non_root_origin() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Escrow::set_fee_basis_points(RuntimeOrigin::signed(OTHER), 100),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn set_treasury_account_rejects_non_root_origin() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Escrow::set_treasury_account(RuntimeOrigin::signed(OTHER), TREASURY),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn set_fee_basis_points_emits_update_event_with_old_and_new() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 250));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::FeeBasisPointsUpdated { old: 0, new: 250 })
            )
        });
        assert!(
            found,
            "FeeBasisPointsUpdated{{old: 0, new: 250}} not emitted"
        );
    });
}

#[test]
fn set_treasury_account_emits_update_event_with_old_and_new() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::TreasuryAccountUpdated {
                    old: None,
                    new: TREASURY,
                })
            )
        });
        assert!(
            found,
            "TreasuryAccountUpdated{{old: None, new: TREASURY}} not emitted"
        );
    });
}

#[test]
fn invariant_provider_amount_plus_fee_amount_equals_charged_amount_across_fee_bps() {
    // Sweeps the boundary and mid-range fee rates (0, 1, 100 [default],
    // 2_000 [hard cap]) against a fixed charged_amount of 10_000, and
    // checks both (1) the conservation invariant the task requires
    // exactly, and (2) that the total balance across payer + provider +
    // treasury is conserved (nothing minted or burned by the split).
    let fee_bps_cases: [u16; 4] = [0, 1, 100, 2_000];

    for (idx, fee_bps) in fee_bps_cases.into_iter().enumerate() {
        new_test_ext().execute_with(|| {
            assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), fee_bps));
            assert_ok!(Escrow::set_treasury_account(
                RuntimeOrigin::root(),
                TREASURY
            ));

            let lease_id: LeaseId = 2_000 + idx as LeaseId;
            let total_before = Balances::free_balance(PAYER)
                + Balances::reserved_balance(PAYER)
                + Balances::free_balance(PROVIDER)
                + Balances::free_balance(TREASURY);

            assert_ok!(Escrow::fund_escrow(
                RuntimeOrigin::signed(PAYER),
                lease_id,
                PROVIDER,
                20_000,
                price(),
                1,
                unlimited()
            ));
            let evidence = fee_evidence(lease_id, 1, 5_000); // charged_amount = 10_000
            assert_ok!(Escrow::complete_and_payout(
                RuntimeOrigin::signed(OTHER),
                lease_id,
                evidence
            ));

            release(lease_id);
            let provider_amount = Balances::free_balance(PROVIDER) - 1_000_000;
            // TREASURY starts genesis-funded at 1 (ExistentialDeposit) so
            // `repatriate_reserved` accepts it as a beneficiary; subtract
            // that base amount to isolate the fee actually collected.
            let fee_amount = Balances::free_balance(TREASURY) - 1;
            assert_eq!(
                provider_amount + fee_amount,
                10_000,
                "fee_bps {fee_bps}: provider_amount + fee_amount must equal charged_amount exactly"
            );

            let total_after = Balances::free_balance(PAYER)
                + Balances::reserved_balance(PAYER)
                + Balances::free_balance(PROVIDER)
                + Balances::free_balance(TREASURY);
            assert_eq!(
                total_before, total_after,
                "fee_bps {fee_bps}: total balance across payer+provider+treasury must be conserved"
            );
        });
    }
}

// ---------------------------------------------------------------------
// stream_settle: happy path (issue #51 -- streaming settlement)
// ---------------------------------------------------------------------

/// Evidence that charges exactly `cpu * price().cpu_core_second` (== `cpu *
/// 2`) over `[period_start, period_end)` -- every other usage dimension is
/// zero, so both the charge and the period-overlap bookkeeping are trivial
/// to predict by hand across a sequence of calls.
fn stream_evidence(
    lease_id: LeaseId,
    sequence: u64,
    period_start: u64,
    period_end: u64,
    cpu: u64,
) -> MeteringSummary {
    periodic(signed_evidence(
        &provider_pair(),
        lease_id,
        sequence,
        period_start,
        period_end,
        cpu,
        0,
        0,
        0,
        0,
        0,
        1,
    ))
}

/// [`stream_evidence`], signed as the lease's final statement.
fn last_statement(
    lease_id: LeaseId,
    sequence: u64,
    period_start: u64,
    period_end: u64,
    cpu: u64,
) -> MeteringSummary {
    let mut evidence = stream_evidence(lease_id, sequence, period_start, period_end, cpu);
    evidence.final_statement = true;
    evidence.signature = provider_pair()
        .sign(&Escrow::metering_signing_payload(&evidence))
        .0;
    evidence
}

#[test]
fn stream_settle_pays_period_and_leaves_escrow_funded() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = stream_evidence(LEASE, 1, 0, 10, 10); // charge = 20
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_020);
        assert_eq!(Balances::reserved_balance(PAYER), 980);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Funded);
        assert_eq!(escrow.cumulative_charged, 20);
        assert_eq!(escrow.last_evidence_sequence, 1);
        assert_eq!(escrow.last_period_end, 10);
        assert_eq!(escrow.last_streamed_at, Some(1));
    });
}

#[test]
fn stream_settle_emits_escrow_streamed_event() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = stream_evidence(LEASE, 1, 0, 10, 10);
        let expected_hash = frame_support::Hashable::blake2_256(&evidence);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowStreamed {
                    lease_id: LEASE,
                    provider: PROVIDER,
                    period_charged: 20,
                    cumulative_charged: 20,
                    evidence_hash,
                }) if evidence_hash == expected_hash
            )
        });
        assert!(
            found,
            "EscrowStreamed was not emitted with the expected fields"
        );
    });
}

#[test]
fn stream_settle_accumulates_across_multiple_periods() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 2, 10, 20, 15) // total 15, charge 10
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_030);
        assert_eq!(Balances::reserved_balance(PAYER), 970);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Funded);
        assert_eq!(escrow.cumulative_charged, 30);
        assert_eq!(escrow.last_period_end, 20);
    });
}

// ---------------------------------------------------------------------
// stream_settle: adversarial cases
// ---------------------------------------------------------------------

#[test]
fn stream_settle_rejects_forged_signature() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let mut forged = stream_evidence(LEASE, 1, 0, 10, 10);
        forged.signature = forged_pair()
            .sign(&Escrow::metering_signing_payload(&forged))
            .0;
        assert_noop!(
            Escrow::stream_settle(RuntimeOrigin::signed(OTHER), LEASE, forged),
            crate::Error::<Test>::InvalidSignature
        );
    });
}

#[test]
fn stream_settle_rejects_sequence_replay() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 5, 0, 10, 1)
        ));
        // Same sequence again, later (non-overlapping) period -- still a
        // replay because `sequence` did not strictly increase.
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 5, 10, 20, 1)
            ),
            crate::Error::<Test>::EvidenceSequenceReplay
        );
    });
}

#[test]
fn stream_settle_rejects_replay_of_the_exact_same_evidence_message() {
    // Issue #51's own acceptance criterion: replay of a settlement message
    // must be rejected outright (idempotency), not silently re-accrued.
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = stream_evidence(LEASE, 1, 0, 10, 10);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence.clone()
        ));
        assert_noop!(
            Escrow::stream_settle(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::EvidenceSequenceReplay
        );
        // Only ever charged once.
        assert_eq!(Escrow::escrows(LEASE).unwrap().cumulative_charged, 20);
    });
}

#[test]
fn stream_settle_rejects_period_overlap() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10)
        ));
        // period_start = 5 re-claims part of the [0, 10) window already
        // paid for, even though the sequence number is higher -- exactly
        // the double-accrual vector `MeteringPeriodOverlap` closes that
        // `EvidenceSequenceReplay` alone does not.
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 2, 5, 15, 1)
            ),
            crate::Error::<Test>::MeteringPeriodOverlap
        );
    });
}

#[test]
fn stream_settle_accepts_a_period_starting_exactly_at_the_previous_periods_end() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10)
        ));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 2, 10, 20, 11) // period_start == last_period_end
        ));
    });
}

#[test]
fn stream_settle_rejects_lease_id_mismatch() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(fund_other_lease());
        let evidence = stream_evidence(OTHER_LEASE, 1, 0, 10, 1);
        assert_noop!(
            Escrow::stream_settle(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::LeaseIdMismatch
        );
    });
}

#[test]
fn stream_settle_rejects_schema_version_mismatch() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let evidence = periodic(signed_evidence(
            &provider_pair(),
            LEASE,
            1,
            0,
            10,
            10,
            0,
            0,
            0,
            0,
            0,
            2,
        ));
        assert_noop!(
            Escrow::stream_settle(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::MeteringSchemaVersionMismatch
        );
    });
}

#[test]
fn stream_settle_rejects_unregistered_provider() {
    new_test_ext().execute_with(|| {
        set_lease(
            LEASE,
            LeaseView {
                provider: OTHER,
                consumer: PAYER,
                resources: None,
                started: true,
                over_since: None,
            },
        );
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            OTHER, // not registered in TestProviderKeyLookup
            1_000,
            price(),
            1,
            unlimited()
        ));
        let evidence = stream_evidence(LEASE, 1, 0, 10, 10);
        assert_noop!(
            Escrow::stream_settle(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::ProviderKeyNotFound
        );
    });
}

#[test]
fn stream_settle_rejects_when_paused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 1, 0, 10, 10)
            ),
            crate::Error::<Test>::Paused
        );
    });
}

#[test]
fn stream_settle_rejects_unsigned_origin() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::none(),
                LEASE,
                stream_evidence(LEASE, 1, 0, 10, 10)
            ),
            DispatchError::BadOrigin
        );
    });
}

#[test]
fn stream_settle_rejects_when_escrow_not_in_funded_state() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 2, 10, 20, 1)
            ),
            crate::Error::<Test>::EscrowNotFunded
        );
    });
}

// ---------------------------------------------------------------------
// stream_settle: explicit degradation (under-funded tenant, issue #51)
// ---------------------------------------------------------------------

#[test]
fn stream_settle_caps_and_degrades_when_period_exceeds_remaining_cap() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        let evidence = stream_evidence(LEASE, 1, 0, 10, 100); // charge = 200 > 50
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_050);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Degraded);
        assert_eq!(escrow.cumulative_charged, 50);
        assert_eq!(escrow.settled_at, Some(1));
    });
}

// Issue #184: a dispute over an escrow whose streamed charge was already
// released, with the remainder refunded, moves nothing and reports no
// shortfall.
#[test]
fn a_dispute_after_everything_was_paid_says_that_it_moved_nothing() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(200));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge = 20
        ));
        release(LEASE);
        end_lease(LEASE);
        System::set_block_number(System::block_number() + RefundWindow::get() + 1);
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        System::reset_events();
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(20)
        ));

        assert_eq!(Balances::free_balance(PROVIDER), 1_000_020);
        assert!(System::events().into_iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Escrow(crate::Event::DisputeMovedNoFunds {
                lease_id: LEASE,
                paid_out: 20,
            })
        )));
        assert!(!System::events().into_iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Escrow(crate::Event::EscrowShortfallWrittenOff { .. })
        )));
    });
}

#[test]
fn stream_settle_emits_escrow_degraded_event_with_requested_and_capped_amounts() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        let evidence = stream_evidence(LEASE, 1, 0, 10, 100); // charge = 200
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowDegraded {
                    lease_id: LEASE,
                    provider: PROVIDER,
                    capped_amount: 50,
                    requested_amount: 200,
                })
            )
        });
        assert!(found, "EscrowDegraded not emitted with expected fields");
    });
}

#[test]
fn stream_settle_decrements_payer_open_escrow_count_when_degraded() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 100)
        ));
        release(LEASE);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

#[test]
fn stream_settle_after_degraded_rejects_further_calls() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 100) // caps at 50, Degraded
        ));
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 2, 10, 20, 1)
            ),
            crate::Error::<Test>::EscrowNotFunded
        );
    });
}

#[test]
fn stream_settle_exact_cap_completes_without_degrading() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(20));
        let evidence = stream_evidence(LEASE, 1, 0, 10, 10); // charge = 20 == max_charge
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Completed);
        assert_eq!(escrow.cumulative_charged, 20);
        release(LEASE);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        let found_degraded = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowDegraded { .. })
            )
        });
        assert!(
            !found_degraded,
            "an exact-cap period must not be reported as degraded"
        );
    });
}

// ---------------------------------------------------------------------
// stream_settle: ADR-030 fee split applies per period
// ---------------------------------------------------------------------

#[test]
fn stream_settle_applies_fee_split_to_each_period() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 1_000)); // 10%
        assert_ok!(Escrow::set_treasury_account(
            RuntimeOrigin::root(),
            TREASURY
        ));
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 100) // charge 200, fee 20, provider 180
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_180);
        assert_eq!(Balances::free_balance(TREASURY) - 1, 20);
        assert_eq!(Escrow::escrows(LEASE).unwrap().cumulative_charged, 200);
    });
}

// ---------------------------------------------------------------------
// complete_and_payout after streaming: final settlement / early termination
// ---------------------------------------------------------------------

#[test]
fn complete_and_payout_finalizes_a_streamed_escrow_and_refunds_true_remainder() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        // Lease ends / terminates early: one final settlement call.
        let final_evidence = last_statement(LEASE, 2, 10, 15, 15); // total 15, charge 10
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            final_evidence
        ));
        // Total charged across the stream: 20 + 10 = 30; remainder 970
        // returned to the payer.
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_030);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 999_970);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Completed);
        assert_eq!(escrow.cumulative_charged, 30);
    });
}

#[test]
fn complete_and_payout_after_streaming_settles_exactly_once() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10)
        ));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            last_statement(LEASE, 2, 10, 15, 15)
        ));
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 3, 15, 20, 1)
            ),
            crate::Error::<Test>::EscrowNotFunded
        );
        assert_noop!(
            Escrow::complete_and_payout(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                last_statement(LEASE, 3, 15, 20, 1)
            ),
            crate::Error::<Test>::EscrowNotFunded
        );
    });
}

#[test]
fn complete_and_payout_after_streaming_caps_at_the_remaining_amount() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(30));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20, remaining_cap now 10
        ));
        // A total of 20 adds 20 more, over the 10 that remain.
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            last_statement(LEASE, 2, 10, 20, 20)
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Degraded);
        assert_eq!(escrow.cumulative_charged, 30);
    });
}

// ---------------------------------------------------------------------
// refund_escrow: generalized for streaming
// ---------------------------------------------------------------------

#[test]
fn refund_escrow_after_streaming_refunds_only_the_unstreamed_remainder() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        // The charge already made stays reserved for the provider.
        assert_eq!(Balances::reserved_balance(PAYER), 20);
        // Only the unstreamed 980 comes back -- the 20 already streamed to
        // the provider stays with the provider.
        release(LEASE);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 999_980);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_020);
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Refunded);
    });
}

#[test]
fn refund_escrow_emits_amount_equal_to_the_unstreamed_remainder() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10)
        ));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::EscrowRefunded {
                    lease_id: LEASE,
                    payer: PAYER,
                    amount: 980,
                })
            )
        });
        assert!(
            found,
            "EscrowRefunded.amount should be the unstreamed remainder (980)"
        );
    });
}

#[test]
fn a_running_lease_is_never_refunded_and_nothing_partial_is_taken_once_over() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(5);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 1)
        ));
        // However long the provider stays silent.
        System::set_block_number(5 + 100 * RefundWindow::get());
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::LeaseStillRunning
        );
        end_lease(LEASE);
        let over = System::block_number();
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 2, 10, 20, 2)
            ),
            crate::Error::<Test>::LeaseOver
        );
        System::set_block_number(over + RefundWindow::get() - 1);
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::RefundWindowNotElapsed
        );
        System::set_block_number(over + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
    });
}

// ---------------------------------------------------------------------
// dispute_escrow / resolve_dispute: mid-stream and generalized arithmetic
// ---------------------------------------------------------------------

#[test]
fn dispute_escrow_allowed_while_actively_streaming() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10)
        ));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Disputed);
    });
}

#[test]
fn dispute_escrow_disputable_from_degraded_within_window() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 100) // caps at 50, Degraded
        ));
        System::set_block_number(1 + DisputeWindow::get());
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Disputed);
    });
}

#[test]
fn dispute_escrow_rejects_after_window_elapsed_post_degraded() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 100)
        ));
        System::set_block_number(2 + DisputeWindow::get());
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PAYER), LEASE, [1u8; 32]),
            crate::Error::<Test>::DisputeWindowElapsed
        );
    });
}

// A `Degraded` escrow has already released the entirety of its reserved
// funds to the provider (capped-and-paid at degrade time, reserved balance
// left at 0 -- see stream_settle_caps_and_degrades_when_period_exceeds_
// remaining_cap above); disputing and then resolving it afterward must hit
// the same escrow-scoped write-off branch a post-Completed/post-Refunded
// dispute does (funds_still_reserved == false), never attempt a transfer
// against the payer's *other* open escrows, and never move currency twice
// for the same charge.

#[test]
fn resolve_dispute_after_degraded_never_double_pays() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 100) // charge 200, caps at 50, Degraded
        ));
        assert_eq!(Balances::reserved_balance(PAYER), 50);
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(50)
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_050);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().state,
            EscrowState::Completed
        );
        pass_dispute_window();
        assert_noop!(
            Escrow::release_payout(RuntimeOrigin::signed(OTHER), LEASE),
            crate::Error::<Test>::NothingToRelease
        );
    });
}

#[test]
fn resolve_dispute_refund_payer_after_degraded_never_double_refunds() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(50));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 100) // charge 200, caps at 50, Degraded
        ));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Refunded);
        pass_dispute_window();
        assert_noop!(
            Escrow::release_payout(RuntimeOrigin::signed(OTHER), LEASE),
            crate::Error::<Test>::NothingToRelease
        );
    });
}

#[test]
fn resolve_dispute_pay_provider_after_streaming_pays_only_the_incremental_amount() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        // Governance adjudicates a lifetime total of 50 for the provider --
        // 20 of that was already streamed, so only 30 more should move.
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(50)
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_050);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 999_950);
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().state,
            EscrowState::Completed
        );
    });
}

#[test]
fn resolve_dispute_pay_provider_rejects_amount_below_already_streamed() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        release(LEASE);
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_noop!(
            Escrow::resolve_dispute(
                RuntimeOrigin::root(),
                LEASE,
                DisputeOutcome::PayProvider(10) // below the 20 already streamed
            ),
            crate::Error::<Test>::PayoutBelowAlreadyStreamed
        );
    });
}

#[test]
fn resolve_dispute_refund_payer_after_streaming_keeps_streamed_payout_and_refunds_remainder() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        release(LEASE);
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        // The 20 already streamed on verified evidence is not clawed back
        // -- only the still-reserved 980 is returned (module doc comment's
        // slashing-seam section: already-streamed funds are outside this
        // pallet's reach).
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_020);
        assert_eq!(Balances::free_balance(PAYER), 999_980);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Escrow::escrows(LEASE).unwrap().state, EscrowState::Refunded);
        assert_eq!(penalties(), vec![(PROVIDER, ReliabilityPenaltyBps::get())]);
    });
}

// ---------------------------------------------------------------------
// chain reorganization and message replay (issue #51's own test bar)
// ---------------------------------------------------------------------

#[test]
fn stream_settle_same_evidence_applied_in_two_independent_forks_never_double_accrues() {
    // Models a chain reorg: the same signed `MeteringSummary` might be
    // included in two competing, not-yet-final forks, but only one fork is
    // ever finalized -- so it must be applied at most once in whichever
    // history actually wins. Two independent `TestExternalities` built
    // from the same genesis stand in for "fork A" and "fork B": each is
    // its own canonical history and each accrues the evidence exactly
    // once, never twice within itself -- the property that matters, since
    // only one of them ever becomes the real chain. Replay *within* one
    // canonical history is covered separately by
    // `stream_settle_rejects_replay_of_the_exact_same_evidence_message`.
    for _fork in 0..2 {
        new_test_ext().execute_with(|| {
            assert_ok!(fund(1_000));
            let evidence = stream_evidence(LEASE, 1, 0, 10, 10);
            assert_ok!(Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                evidence
            ));
            release(LEASE);
            assert_eq!(Balances::free_balance(PROVIDER), 1_000_020);
            assert_eq!(Escrow::escrows(LEASE).unwrap().cumulative_charged, 20);
        });
    }
}

// ---------------------------------------------------------------------
// streaming invariants
// ---------------------------------------------------------------------

#[test]
fn invariant_streaming_conserves_total_balance_across_scenarios() {
    // For every scenario: (payer free + payer reserved + provider free)
    // must be identical before and after -- money only ever moves between
    // payer and provider (fee disabled via new_test_ext's FeeBasisPoints=0
    // default), never created or destroyed, across any sequence of
    // stream_settle / complete_and_payout / refund_escrow /
    // dispute_escrow / resolve_dispute calls.
    let scenarios: Vec<fn()> = vec![
        || {
            assert_ok!(fund(1_000));
            assert_ok!(Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 1, 0, 10, 10)
            ));
            assert_ok!(Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 2, 10, 20, 15)
            ));
            assert_ok!(Escrow::complete_and_payout(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                last_statement(LEASE, 3, 20, 25, 16)
            ));
        },
        || {
            assert_ok!(fund(50));
            assert_ok!(Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 1, 0, 10, 100) // caps and degrades
            ));
        },
        || {
            assert_ok!(fund(1_000));
            assert_ok!(Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 1, 0, 10, 10)
            ));
            end_lease(LEASE);
            System::set_block_number(1 + RefundWindow::get());
            assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        },
        || {
            assert_ok!(fund(1_000));
            assert_ok!(Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 1, 0, 10, 10)
            ));
            assert_ok!(Escrow::dispute_escrow(
                RuntimeOrigin::signed(PAYER),
                LEASE,
                [1u8; 32]
            ));
            assert_ok!(Escrow::resolve_dispute(
                RuntimeOrigin::root(),
                LEASE,
                DisputeOutcome::PayProvider(50)
            ));
        },
        || {
            assert_ok!(fund(1_000));
            assert_ok!(Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                stream_evidence(LEASE, 1, 0, 10, 10)
            ));
            assert_ok!(Escrow::dispute_escrow(
                RuntimeOrigin::signed(PAYER),
                LEASE,
                [1u8; 32]
            ));
            assert_ok!(Escrow::resolve_dispute(
                RuntimeOrigin::root(),
                LEASE,
                DisputeOutcome::RefundPayer
            ));
        },
    ];

    for (idx, scenario) in scenarios.into_iter().enumerate() {
        new_test_ext().execute_with(|| {
            let total_before = Balances::free_balance(PAYER)
                + Balances::reserved_balance(PAYER)
                + Balances::free_balance(PROVIDER);
            scenario();
            let total_after = Balances::free_balance(PAYER)
                + Balances::reserved_balance(PAYER)
                + Balances::free_balance(PROVIDER);
            assert_eq!(
                total_before, total_after,
                "scenario {idx}: total balance across payer+provider must be conserved"
            );
        });
    }
}

// ---------------------------------------------------------------------
// Issue #234: the pallet verifies the SHIPPED off-chain signing layout
// ---------------------------------------------------------------------
//
// The tests below pin the on-chain verifier against the off-chain
// contract from three directions:
//
//   1. `metering_signing_payload` must produce, byte for byte, the
//      canonical layout agent-api signs and `internal/metering` verifies
//      -- pinned against the same cross-language fixture hex all three
//      codebases carry.
//   2. Evidence signed with the off-chain layout (constructed in-test by
//      the Agent's algorithm, NOT by the pallet's builder) must be
//      accepted by `stream_settle` and `complete_and_payout`, with the
//      fixture's pinned key producing the fixture's pinned signature.
//   3. The pre-#234 raw-SCALE-tuple signature must be rejected
//      `InvalidSignature`, and a post-signing workload_id swap must be
//      rejected too (the workload_id is inside the signed bytes).

/// Minimal hex encoder -- the pallet workspace carries no `hex`
/// dependency and these fixtures only ever need to encode.
fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// The decoding counterpart of [`to_hex`], fixed at 32 bytes (the
/// fixtures' public keys).
fn hex32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "hex32 expects exactly 32 bytes of hex");
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("valid hex fixture");
    }
    out
}

/// The off-chain canonical layout, built exactly the way
/// `provider-agent/crates/agent-api/src/lib.rs`'s `metering_signed_bytes`
/// builds it (and `control-plane/internal/metering/signing.go` mirrors):
/// domain ++ genesis hash ++ be_u32-prefixed workload_id/lease_id strings ++ big-endian
/// integers. Deliberately independent of the pallet's own builder: a test
/// that signed with the builder's output and checked it against the
/// builder would prove nothing.
#[allow(clippy::too_many_arguments)]
fn off_chain_signed_bytes(
    workload_id: &str,
    lease_id: LeaseId,
    sequence: u64,
    period_start: u64,
    period_end: u64,
    metering_schema_version: u16,
    cpu: u64,
    ram: u64,
    storage: u64,
    egress: u64,
    ingress: u64,
    gpu: u64,
    final_statement: bool,
) -> Vec<u8> {
    const OFF_CHAIN_DOMAIN: &[u8] = b"openinfra-metering-v3\0";
    let lease_id_string = lease_id.to_string();
    let mut signed = Vec::new();
    signed.extend_from_slice(OFF_CHAIN_DOMAIN);
    // The genesis hash of FRAME's test chains.
    signed.extend_from_slice(&[0x45; 32]);
    signed.extend_from_slice(&(workload_id.len() as u32).to_be_bytes());
    signed.extend_from_slice(workload_id.as_bytes());
    signed.extend_from_slice(&(lease_id_string.len() as u32).to_be_bytes());
    signed.extend_from_slice(lease_id_string.as_bytes());
    signed.extend_from_slice(&sequence.to_be_bytes());
    signed.extend_from_slice(&period_start.to_be_bytes());
    signed.extend_from_slice(&period_end.to_be_bytes());
    signed.extend_from_slice(&u32::from(metering_schema_version).to_be_bytes());
    signed.extend_from_slice(&cpu.to_be_bytes());
    signed.extend_from_slice(&ram.to_be_bytes());
    signed.extend_from_slice(&storage.to_be_bytes());
    signed.extend_from_slice(&egress.to_be_bytes());
    signed.extend_from_slice(&ingress.to_be_bytes());
    signed.extend_from_slice(&gpu.to_be_bytes());
    signed.push(u8::from(final_statement));
    signed
}

/// The cross-language fixture's summary as an on-chain struct (signature
/// left zeroed; the tests that verify set it explicitly).
fn fixture_evidence() -> MeteringSummary {
    MeteringSummary {
        workload_id: bounded_workload_id(FIXTURE_WORKLOAD_ID),
        lease_id: FIXTURE_LEASE_ID,
        sequence: FIXTURE_SEQUENCE,
        period_start: FIXTURE_PERIOD_START,
        period_end: FIXTURE_PERIOD_END,
        cpu_core_seconds: FIXTURE_CPU,
        ram_mb_seconds: FIXTURE_RAM,
        storage_gb_seconds: FIXTURE_STORAGE,
        network_egress_mb: FIXTURE_EGRESS,
        network_ingress_mb: FIXTURE_INGRESS,
        gpu_seconds: FIXTURE_GPU,
        metering_schema_version: FIXTURE_SCHEMA_VERSION,
        final_statement: false,
        signature: [0u8; 64],
    }
}

#[test]
fn metering_signing_payload_matches_the_pinned_off_chain_fixture() {
    new_test_ext().execute_with(|| {
        let evidence = fixture_evidence();
        let payload = Escrow::metering_signing_payload(&evidence);
        assert_eq!(
            to_hex(&payload),
            FIXTURE_WIRE_BYTES_HEX,
            "the pallet's signing payload drifted from the pinned \
             cross-language fixture -- update agent-api, \
             internal/metering and this fixture together, never alone"
        );
        // The in-test mirror of the Agent's algorithm produces the same
        // bytes for the same fields (two independent implementations of
        // one contract, agreeing).
        assert_eq!(
            payload,
            off_chain_signed_bytes(
                FIXTURE_WORKLOAD_ID,
                FIXTURE_LEASE_ID,
                FIXTURE_SEQUENCE,
                FIXTURE_PERIOD_START,
                FIXTURE_PERIOD_END,
                FIXTURE_SCHEMA_VERSION,
                FIXTURE_CPU,
                FIXTURE_RAM,
                FIXTURE_STORAGE,
                FIXTURE_EGRESS,
                FIXTURE_INGRESS,
                FIXTURE_GPU,
                false,
            )
        );
        assert_eq!(crate::METERING_SIGNING_DOMAIN, b"openinfra-metering-v3\0");
    });
}

#[test]
fn stream_settle_accepts_an_evidence_signed_with_the_off_chain_layout() {
    new_test_ext().execute_with(|| {
        // The fixture's fixed-seed key must derive, in sp-core, the same
        // keypair the Agent's ed25519-dalek identity derives from the
        // same seed -- pinned by the fixture's public-key and signature
        // hex.
        let pair = ed25519::Pair::from_seed(&[0x02u8; 32]);
        assert_eq!(to_hex(&pair.public().0), FIXTURE_PUBLIC_KEY_HEX);
        // Register the fixture's key as this provider's: the mock's
        // default key (seed [7; 32]) is a different identity.
        set_provider_key_override(Some(hex32(FIXTURE_PUBLIC_KEY_HEX)));
        let payload = off_chain_signed_bytes(
            FIXTURE_WORKLOAD_ID,
            FIXTURE_LEASE_ID,
            FIXTURE_SEQUENCE,
            FIXTURE_PERIOD_START,
            FIXTURE_PERIOD_END,
            FIXTURE_SCHEMA_VERSION,
            FIXTURE_CPU,
            FIXTURE_RAM,
            FIXTURE_STORAGE,
            FIXTURE_EGRESS,
            FIXTURE_INGRESS,
            FIXTURE_GPU,
            false,
        );
        assert_eq!(to_hex(&payload), FIXTURE_WIRE_BYTES_HEX);
        let signature = pair.sign(&payload);
        assert_eq!(to_hex(&signature.0), FIXTURE_SIGNATURE_HEX);

        // The fixture's full charge against the test price card:
        // 3600*2 + 16_384_000*1 + 100*3 + (512+256)*5 = 16_395_340.
        let fixture_charge: u64 = 16_395_340;
        // PAYER's free balance must stay at or above the ExistentialDeposit
        // after the reservation: reserving its *entire* free balance would
        // drop it under ED while it holds a consumer ref, and the SDK's
        // provider-refcount law rejects that (ConsumerRemaining) before
        // fund_escrow even runs. One wei of headroom is the whole fix.
        let _imbalance = <Balances as Currency<u64>>::deposit_creating(&PAYER, 19_000_001);
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            PROVIDER,
            20_000_000,
            price(),
            FIXTURE_SCHEMA_VERSION,
            unlimited()
        ));

        let mut evidence = fixture_evidence();
        evidence.signature = signature.0;
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        release(LEASE);
        assert_eq!(
            Balances::free_balance(PROVIDER),
            1_000_000 + fixture_charge,
            "the fixture evidence's own counters must drive the payout"
        );
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.state, EscrowState::Funded);
        assert_eq!(escrow.cumulative_charged, fixture_charge);
        assert_eq!(escrow.last_evidence_sequence, FIXTURE_SEQUENCE);
        assert_eq!(escrow.last_period_end, FIXTURE_PERIOD_END);
    });
}

#[test]
fn complete_and_payout_accepts_an_evidence_signed_with_the_off_chain_layout() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        // Signed with the off-chain algorithm, not the pallet's builder:
        // same charge as `normal_evidence` (80), but the bytes come from
        // the Agent-side layout.
        let payload = off_chain_signed_bytes(
            TEST_WORKLOAD_ID,
            LEASE,
            1,
            0,
            10,
            1,
            10,
            20,
            5,
            3,
            2,
            0,
            true,
        );
        let mut evidence = MeteringSummary {
            workload_id: bounded_workload_id(TEST_WORKLOAD_ID),
            lease_id: LEASE,
            sequence: 1,
            period_start: 0,
            period_end: 10,
            cpu_core_seconds: 10,
            ram_mb_seconds: 20,
            storage_gb_seconds: 5,
            network_egress_mb: 3,
            network_ingress_mb: 2,
            gpu_seconds: 0,
            metering_schema_version: 1,
            final_statement: true,
            signature: [0u8; 64],
        };
        evidence.signature = provider_pair().sign(&payload).0;
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
    });
}

#[test]
fn rejects_the_legacy_pre_234_scale_tuple_signature() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        // The pre-#234 builder's bytes: a raw SCALE tuple of the old
        // struct's fields, little-endian, no domain prefix, no
        // workload_id, numeric lease_id (the mock runtime's BlockNumber
        // is u64, hence the 8-byte period endpoints here).
        let mut legacy_payload = Vec::new();
        legacy_payload.extend_from_slice(&LEASE.to_le_bytes());
        legacy_payload.extend_from_slice(&1u64.to_le_bytes()); // sequence
        legacy_payload.extend_from_slice(&0u64.to_le_bytes()); // period_start
        legacy_payload.extend_from_slice(&10u64.to_le_bytes()); // period_end
        legacy_payload.extend_from_slice(&10u64.to_le_bytes()); // cpu
        legacy_payload.extend_from_slice(&20u64.to_le_bytes()); // ram
        legacy_payload.extend_from_slice(&5u64.to_le_bytes()); // storage
        legacy_payload.extend_from_slice(&3u64.to_le_bytes()); // egress
        legacy_payload.extend_from_slice(&2u64.to_le_bytes()); // ingress
        legacy_payload.extend_from_slice(&0u64.to_le_bytes()); // gpu
        legacy_payload.extend_from_slice(&1u16.to_le_bytes()); // schema
        let mut evidence = MeteringSummary {
            workload_id: bounded_workload_id(TEST_WORKLOAD_ID),
            lease_id: LEASE,
            sequence: 1,
            period_start: 0,
            period_end: 10,
            cpu_core_seconds: 10,
            ram_mb_seconds: 20,
            storage_gb_seconds: 5,
            network_egress_mb: 3,
            network_ingress_mb: 2,
            gpu_seconds: 0,
            metering_schema_version: 1,
            final_statement: true,
            signature: [0u8; 64],
        };
        evidence.signature = provider_pair().sign(&legacy_payload).0;
        // Both settlement calls share one verification pipeline, so the
        // legacy signature must be rejected identically by both.
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence.clone()),
            crate::Error::<Test>::InvalidSignature
        );
        assert_noop!(
            Escrow::stream_settle(
                RuntimeOrigin::signed(OTHER),
                LEASE,
                MeteringSummary {
                    final_statement: false,
                    ..evidence
                }
            ),
            crate::Error::<Test>::InvalidSignature
        );
    });
}

#[test]
fn rejects_a_workload_id_swapped_after_signing() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let payload = off_chain_signed_bytes(
            TEST_WORKLOAD_ID,
            LEASE,
            1,
            0,
            10,
            1,
            10,
            20,
            5,
            3,
            2,
            0,
            true,
        );
        let mut evidence = MeteringSummary {
            workload_id: bounded_workload_id(TEST_WORKLOAD_ID),
            lease_id: LEASE,
            sequence: 1,
            period_start: 0,
            period_end: 10,
            cpu_core_seconds: 10,
            ram_mb_seconds: 20,
            storage_gb_seconds: 5,
            network_egress_mb: 3,
            network_ingress_mb: 2,
            gpu_seconds: 0,
            metering_schema_version: 1,
            final_statement: true,
            signature: [0u8; 64],
        };
        evidence.signature = provider_pair().sign(&payload).0;
        // The workload_id is inside the signed bytes: swapping it after
        // signing breaks the signature, so evidence signed for one
        // workload can never be re-pointed at another.
        evidence.workload_id = bounded_workload_id("99999999-9999-9999-9999-999999999999");
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::InvalidSignature
        );
    });
}

/// The pallet declares storage_version 2 = ADR-047 Amendment 2 §2's
/// `EscrowRecord` layout (the block-number field `last_period_end_block`
/// added next to `last_period_end`, which keeps its Unix-seconds unit).
/// History the declaration carries: 0 = pre-#248 (never stamped -- the
/// pallet predates the convention), 1 = the post-#248 layout (#271's
/// `MigrateEscrowStorageVersion` stamps 1 once every pre-#248 record has
/// been moved into `LegacyQuarantine`; it no longer panics -- #269's gate
/// did, and a panic halts the chain), 2 = Amendment 2's added field
/// (issue #231 slice 3's `MigrateEscrowPeriodBlock`, a
/// VersionedMigration<1, 2>, backfills it on every existing entry). Any
/// future `EscrowRecord` layout change must bump this constant AND
/// register a matching migration -- never change the layout under a fixed
/// version (the #248 failure mode this exists to prevent). This test is
/// the pallet-side drift guard for that declaration.
#[test]
fn storage_version_is_two_for_the_amendment_2_layout() {
    use frame_support::traits::GetStorageVersion;
    assert_eq!(
        <crate::Pallet<Test> as GetStorageVersion>::in_code_storage_version(),
        frame_support::traits::StorageVersion::new(2)
    );
}

// ---------------------------------------------------------------------------
// Issue #271: the legacy quarantine and its DisputeOrigin-gated release.
//
// The runtime's migration is what MOVES entries between `Escrows` and
// `LegacyQuarantine` (the strict legacy decode lives in the runtime crate);
// these tests exercise the pallet-side properties the migration relies on:
// a quarantined escrow is gone from `Escrows` (every settlement path fails
// `EscrowNotFound`), and the release extrinsic moves funds exactly as
// decided -- no more, no less, never to another account, never twice.
// ---------------------------------------------------------------------------

/// Moves a live escrow into the quarantine the way the runtime's migration
/// does: read the record's faithful fields (everything up to
/// `cumulative_charged` decodes identically in both layouts), remove it
/// from `Escrows`, and insert the structured quarantine entry with a
/// synthetic raw-bytes payload (the pallet-side tests care about the
/// structured fields; the byte-for-byte raw payload is asserted on the
/// runtime side, in `migrations.rs`'s tests).
fn quarantine_escrow(lease_id: LeaseId) {
    let record =
        crate::Escrows::<Test>::get(lease_id).expect("the escrow to quarantine must exist");
    crate::Escrows::<Test>::remove(lease_id);
    crate::LegacyQuarantine::<Test>::insert(
        lease_id,
        crate::QuarantinedEscrow::<Test> {
            raw: vec![0xde, 0xad, 0xbe, 0xef].try_into().unwrap(),
            payer: record.payer,
            provider: record.provider,
            max_charge: record.max_charge,
            cumulative_charged: record.cumulative_charged,
            state: record.state,
            settled_at: record.settled_at,
            quarantined_at: System::block_number(),
        },
    );
}

/// Same, for a synthetic entry with no live escrow behind it (terminal-
/// state cases whose funds left the reservation long ago).
fn plant_quarantine_entry(
    lease_id: LeaseId,
    max_charge: u64,
    cumulative_charged: u64,
    state: EscrowState,
    settled_at: Option<u64>,
) {
    crate::LegacyQuarantine::<Test>::insert(
        lease_id,
        crate::QuarantinedEscrow::<Test> {
            raw: vec![0xde, 0xad, 0xbe, 0xef].try_into().unwrap(),
            payer: PAYER,
            provider: PROVIDER,
            max_charge,
            cumulative_charged,
            state,
            settled_at,
            quarantined_at: System::block_number(),
        },
    );
}

#[test]
fn quarantined_escrow_cannot_complete_and_payout() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        quarantine_escrow(LEASE);
        // Gone from Escrows -> the settlement path fails EscrowNotFound
        // before it ever reads (misread) accounting.
        assert!(Escrow::escrows(LEASE).is_none());
        let evidence = signed_evidence(
            &provider_pair(),
            LEASE,
            1,
            1_700_000_000,
            1_700_003_600,
            10,
            20,
            5,
            3,
            2,
            0,
            1,
        );
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::EscrowNotFound
        );
        // The reservation is untouched by the failed attempt.
        assert_eq!(Balances::reserved_balance(PAYER), 1_000);
    });
}

#[test]
fn quarantined_escrow_cannot_stream_settle() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        quarantine_escrow(LEASE);
        let evidence = periodic(signed_evidence(
            &provider_pair(),
            LEASE,
            1,
            1_700_000_000,
            1_700_003_600,
            10,
            20,
            5,
            3,
            2,
            0,
            1,
        ));
        assert_noop!(
            Escrow::stream_settle(RuntimeOrigin::signed(OTHER), LEASE, evidence),
            crate::Error::<Test>::EscrowNotFound
        );
        assert_eq!(Balances::reserved_balance(PAYER), 1_000);
    });
}

#[test]
fn quarantined_escrow_cannot_refund() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(1 + RefundWindow::get());
        quarantine_escrow(LEASE);
        // Even the payer's self-service refund fails: the record is gone.
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::EscrowNotFound
        );
        assert_eq!(Balances::reserved_balance(PAYER), 1_000);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000 - 1_000);
    });
}

#[test]
fn quarantined_escrow_cannot_be_disputed_or_resolved() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        quarantine_escrow(LEASE);
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PAYER), LEASE, [0u8; 32]),
            crate::Error::<Test>::EscrowNotFound
        );
        assert_noop!(
            Escrow::resolve_dispute(
                RuntimeOrigin::root(),
                LEASE,
                crate::DisputeOutcome::PayProvider(1_000),
            ),
            crate::Error::<Test>::EscrowNotFound
        );
        assert_eq!(Balances::reserved_balance(PAYER), 1_000);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
    });
}

#[test]
fn release_quarantined_escrow_releases_the_remainder_to_the_payer() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        quarantine_escrow(LEASE);

        assert_ok!(Escrow::release_quarantined_escrow(
            RuntimeOrigin::root(),
            LEASE
        ));

        // The FULL reserved remainder is back in the payer's free balance
        // -- the account that reserved it at fund time, never anyone else.
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert_eq!(Balances::free_balance(OTHER), 1_000_000);
        // The entry is gone: a release can never run a second time.
        assert!(crate::LegacyQuarantine::<Test>::get(LEASE).is_none());
        // The contamination guard's counter closed with the funds.
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::QuarantinedEscrowReleased {
                    lease_id: LEASE,
                    payer: PAYER,
                    provider: PROVIDER,
                    released_amount: 1_000,
                })
            )
        });
        assert!(found, "QuarantinedEscrowReleased was not emitted");
    });
}

#[test]
fn release_quarantined_escrow_releases_only_the_unstreamed_remainder() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        // Simulate a pre-#248 stream of 400 the way `stream_settle` would
        // have: the currency ACTUALLY moved (payer's reservation ->
        // provider), and the record's faithful `cumulative_charged` field
        // carries 400. Both layouts decode that field identically, so the
        // quarantine entry carries it -- and the release releases exactly
        // the 600 that still remain reserved (the 400 already repatriated
        // pre-#248 is not double-counted as refundable).
        let shortfall = Balances::repatriate_reserved(
            &PAYER,
            &PROVIDER,
            400,
            frame_support::traits::BalanceStatus::Free,
        )
        .unwrap();
        assert_eq!(shortfall, 0);
        crate::Escrows::<Test>::mutate(LEASE, |maybe| {
            if let Some(record) = maybe {
                record.cumulative_charged = 400;
            }
        });
        quarantine_escrow(LEASE);

        assert_ok!(Escrow::release_quarantined_escrow(
            RuntimeOrigin::root(),
            LEASE
        ));

        assert_eq!(Balances::reserved_balance(PAYER), 0);
        // The payer's free balance: 999_000 after funding, plus the 600
        // the release unreserved back. The 400 repatriated to the provider
        // never passed through the payer's free balance (repatriate moves
        // reserved -> beneficiary directly).
        assert_eq!(Balances::free_balance(PAYER), 999_600);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_400);
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::QuarantinedEscrowReleased {
                    released_amount: 600,
                    ..
                })
            )
        });
        assert!(found, "the release must report the 600 remainder");
    });
}

#[test]
fn release_quarantined_escrow_terminal_state_releases_nothing_and_does_not_double_decrement() {
    new_test_ext().execute_with(|| {
        // A second, still-open escrow keeps the payer's open count at 2,
        // so a double-decrement by the terminal release below would show.
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            OTHER_LEASE,
            PROVIDER,
            500,
            price(),
            1,
            unlimited()
        ));
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 2);

        // Settle LEASE the normal way (funds leave the reservation, the
        // count decrements to 1), then quarantine the terminal record.
        let evidence = normal_evidence();
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            evidence
        ));
        release(LEASE);
        quarantine_escrow(LEASE);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);

        assert_ok!(Escrow::release_quarantined_escrow(
            RuntimeOrigin::root(),
            LEASE
        ));

        // Zero moved: the reservation left when the escrow settled
        // pre-#248 (80 to the provider, 920 unreserved back to the
        // payer); releasing it again would have drawn on OTHER_LEASE's
        // reservation. The open count stays at 1 (OTHER_LEASE's slot).
        // The payer's free balance: 1_000_000 genesis, minus BOTH
        // reservations (LEASE 1_000 + OTHER_LEASE 500), plus the 920
        // `complete_and_payout` unreserved back.
        assert_eq!(Balances::reserved_balance(PAYER), 500);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000 - 1_500 + 920);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);
        assert!(crate::LegacyQuarantine::<Test>::get(LEASE).is_none());
    });
}

#[test]
fn release_quarantined_escrow_releases_a_disputed_from_funded_entry() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        // Disputed pre-#248 and never resolved: `settled_at` unset is the
        // funds-still-reserved signal, exactly as resolve_dispute reads
        // it -- the reservation is still on-chain and must be releasable.
        crate::Escrows::<Test>::mutate(LEASE, |maybe| {
            if let Some(record) = maybe {
                record.state = EscrowState::Disputed;
            }
        });
        quarantine_escrow(LEASE);

        assert_ok!(Escrow::release_quarantined_escrow(
            RuntimeOrigin::root(),
            LEASE
        ));

        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

#[test]
fn release_quarantined_escrow_synthetic_terminal_entry_releases_nothing() {
    new_test_ext().execute_with(|| {
        // A synthetic terminal-state entry with no live escrow behind it
        // (the plant helper's case: an escrow that settled pre-#248, its
        // funds long gone from the reservation). The release moves no
        // currency, decrements no counter, and still clears the entry.
        plant_quarantine_entry(LEASE, 1_000, 1_000, EscrowState::Completed, Some(50));

        assert_ok!(Escrow::release_quarantined_escrow(
            RuntimeOrigin::root(),
            LEASE
        ));

        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
        assert!(crate::LegacyQuarantine::<Test>::get(LEASE).is_none());
        let found = System::events().into_iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Escrow(crate::Event::QuarantinedEscrowReleased {
                    lease_id: LEASE,
                    released_amount: 0,
                    ..
                })
            )
        });
        assert!(found, "the release event must report the zero amount");
    });
}

#[test]
fn release_quarantined_escrow_rejects_non_dispute_origin() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        quarantine_escrow(LEASE);
        // Neither the payer nor a random account: only DisputeOrigin
        // (root today, governance per ADR-049 §2) may release.
        assert_noop!(
            Escrow::release_quarantined_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            DispatchError::BadOrigin
        );
        assert_noop!(
            Escrow::release_quarantined_escrow(RuntimeOrigin::signed(OTHER), LEASE),
            DispatchError::BadOrigin
        );
        assert_eq!(Balances::reserved_balance(PAYER), 1_000);
    });
}

#[test]
fn release_quarantined_escrow_unknown_lease_finds_nothing() {
    new_test_ext().execute_with(|| {
        // A normal (non-quarantined) escrow is NOT releasable: the release
        // path reads LegacyQuarantine only.
        assert_ok!(fund(1_000));
        assert_noop!(
            Escrow::release_quarantined_escrow(RuntimeOrigin::root(), LEASE),
            crate::Error::<Test>::QuarantinedEscrowNotFound
        );
        assert_noop!(
            Escrow::release_quarantined_escrow(RuntimeOrigin::root(), OTHER_LEASE),
            crate::Error::<Test>::QuarantinedEscrowNotFound
        );
        assert_eq!(Balances::reserved_balance(PAYER), 1_000);
    });
}

#[test]
fn release_quarantined_escrow_is_one_shot() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        quarantine_escrow(LEASE);
        assert_ok!(Escrow::release_quarantined_escrow(
            RuntimeOrigin::root(),
            LEASE
        ));
        // The entry is removed on release: a second call finds nothing --
        // the reservation can never be drained twice (double-spend).
        assert_noop!(
            Escrow::release_quarantined_escrow(RuntimeOrigin::root(), LEASE),
            crate::Error::<Test>::QuarantinedEscrowNotFound
        );
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
    });
}

#[test]
fn release_quarantined_escrow_rejects_when_paused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        quarantine_escrow(LEASE);
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        // The emergency pause freezes every state transition in this
        // pallet, quarantine releases included: funds stay frozen until
        // governance unpauses.
        assert_noop!(
            Escrow::release_quarantined_escrow(RuntimeOrigin::root(), LEASE),
            crate::Error::<Test>::Paused
        );
        assert_eq!(Balances::reserved_balance(PAYER), 1_000);
        assert!(crate::LegacyQuarantine::<Test>::get(LEASE).is_some());
    });
}

#[test]
fn release_quarantined_escrow_fails_closed_on_reserve_shortfall() {
    new_test_ext().execute_with(|| {
        // Two escrows for the same payer: LEASE (1_000 reserved) and
        // OTHER_LEASE (500 reserved).
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            OTHER_LEASE,
            PROVIDER,
            500,
            price(),
            1,
            unlimited()
        ));
        quarantine_escrow(LEASE);

        // Simulate the #160 contamination class: 900 of the payer's
        // account-wide reservation consumed out-of-band (a validator
        // slash, say), leaving 600 -- LESS than LEASE's 1_000 remainder.
        // The release must fail closed WITHOUT moving anything: drawing
        // the 600 available would consume OTHER_LEASE's reservation.
        let unreleased = Balances::unreserve(&PAYER, 900);
        assert_eq!(unreleased, 0);
        assert_eq!(Balances::reserved_balance(PAYER), 600);

        assert_noop!(
            Escrow::release_quarantined_escrow(RuntimeOrigin::root(), LEASE),
            crate::Error::<Test>::ReserveAccountingInconsistent
        );
        // Nothing moved: OTHER_LEASE's 500 are intact, the payer's free
        // balance is untouched by the failed release, and the entry stays
        // in quarantine (the governance decision is retryable once the
        // underlying contamination is resolved).
        assert_eq!(Balances::reserved_balance(PAYER), 600);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000 - 1_500 + 900);
        assert!(crate::LegacyQuarantine::<Test>::get(LEASE).is_some());
    });
}

// ---------------------------------------------------------------------
// last_period_end_block (ADR-047 Amendment 2 §2, issue #231 slice 3)
// ---------------------------------------------------------------------
//
// The block-number counterpart of `last_period_end`: written wherever the
// seconds field is written (`complete_and_payout`, `stream_settle`), and
// by NOTHING else -- `resolve_dispute` resetting `settled_at` and
// `refund_escrow` closing the escrow are not period acceptances, so
// neither moves it (Amendment 2 §2's named rejection of `settled_at` as
// the clip anchor: every resolution resets it). `settle_provider_reward`
// clips a streaming escrow's rewarded duration to this block.

#[test]
fn fund_escrow_initializes_last_period_end_block_to_none() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.last_period_end_block, None);
        // The seconds field keeps its own initialization, unchanged.
        assert_eq!(escrow.last_period_end, 0);
    });
}

#[test]
fn complete_and_payout_moves_last_period_end_block_to_the_acceptance_block() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(5);
        // normal_evidence: period [0, 10) -- the seconds field records
        // the evidence's own period_end (10), the block field the block
        // of the acceptance (5). The two units never mix.
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.last_period_end_block, Some(5));
        assert_eq!(escrow.last_period_end, 10);
        // settled_at records the same acceptance block (both written by
        // the same call at the same block).
        assert_eq!(escrow.settled_at, Some(5));
    });
}

#[test]
fn stream_settle_moves_last_period_end_block_to_the_acceptance_block() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(7);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.last_period_end_block, Some(7));
        assert_eq!(escrow.last_period_end, 10);
        assert_eq!(escrow.last_streamed_at, Some(7));
    });
}

#[test]
fn final_period_via_complete_and_payout_moves_the_block_field() {
    // Amendment 2 test 11, first half: a streaming escrow whose FINAL
    // period is charged through `complete_and_payout` (the cumulative-
    // aware completion path) moves the field to the completion's block --
    // the reason the field exists next to `last_streamed_at`, which
    // `complete_and_payout` never sets.
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(3);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().last_period_end_block,
            Some(3)
        );
        System::set_block_number(9);
        // A larger charge than the streamed one: the final period.
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            signed_evidence(&provider_pair(), LEASE, 2, 10, 30, 30, 0, 0, 0, 0, 0, 1)
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(
            escrow.last_period_end_block,
            Some(9),
            "the completion moved the anchor"
        );
        assert_eq!(escrow.last_period_end, 30);
        assert_eq!(escrow.state, EscrowState::Completed);
    });
}

#[test]
fn resolve_dispute_does_not_move_last_period_end_block() {
    // Amendment 2 test 11, second half: a `resolve_dispute` is NOT a
    // period acceptance -- it resets `settled_at` (the signal
    // Amendment 2 §2 explicitly rejected as the clip anchor) but must
    // leave the block field on the block that actually accepted the last
    // charged period.
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(3);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        System::set_block_number(4);
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        System::set_block_number(20);
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(80)
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(
            escrow.last_period_end_block,
            Some(3),
            "resolve_dispute must NOT move the clip anchor"
        );
        // settled_at DID move to the resolution block -- the exact
        // divergence Amendment 2 §2 names.
        assert_eq!(escrow.settled_at, Some(20));
        assert_eq!(escrow.state, EscrowState::Completed);
    });
}

#[test]
fn resolve_dispute_refund_payer_does_not_move_last_period_end_block() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(3);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        System::set_block_number(4);
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        System::set_block_number(20);
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.last_period_end_block, Some(3));
        assert_eq!(escrow.state, EscrowState::Refunded);
    });
}

#[test]
fn refund_escrow_does_not_move_last_period_end_block() {
    // A refund closes the escrow; it accepts no period, so the field
    // keeps the block of the last acceptance (None when nothing ever
    // streamed).
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        System::set_block_number(3);
        assert_ok!(Escrow::stream_settle(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            stream_evidence(LEASE, 1, 0, 10, 10) // charge 20
        ));
        // RefundWindow (10 blocks) since last_streamed_at (3).
        end_lease(LEASE);
        System::set_block_number(13);
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        let escrow = Escrow::escrows(LEASE).unwrap();
        assert_eq!(escrow.last_period_end_block, Some(3));
        assert_eq!(escrow.state, EscrowState::Refunded);
    });
}

// ---------------------------------------------------------------------
// ADR-029 Amendment 1: lease parties, usage limits, held payouts, final
// statements
// ---------------------------------------------------------------------

fn fund_as(payer: u64, payee: u64, limits: UsageLimits) -> sp_runtime::DispatchResult {
    Escrow::fund_escrow(
        RuntimeOrigin::signed(payer),
        LEASE,
        payee,
        100_000,
        price(),
        1,
        limits,
    )
}

/// One core, 10 MB of RAM, 2 GB of storage, 1 MB/s of network.
fn small_limits() -> UsageLimits {
    UsageLimits {
        cpu_millicores: 1_000,
        ram_mb: 10,
        storage_gb: 2,
        network_mb_per_second: 1,
    }
}

/// A periodic statement claiming far more than [`small_limits`] allows.
fn greedy(sequence: u64, period_start: u64, period_end: u64) -> MeteringSummary {
    periodic(signed_evidence(
        &provider_pair(),
        LEASE,
        sequence,
        period_start,
        period_end,
        1_000_000,
        1_000_000,
        1_000_000,
        1_000_000,
        1_000_000,
        0,
        1,
    ))
}

fn stream(evidence: MeteringSummary) -> sp_runtime::DispatchResult {
    Escrow::stream_settle(RuntimeOrigin::signed(OTHER), LEASE, evidence)
}

fn release_call() -> sp_runtime::DispatchResult {
    Escrow::release_payout(RuntimeOrigin::signed(OTHER), LEASE)
}

/// price() over `seconds` at [`small_limits`]: cpu 1*2, ram 10*1,
/// storage 2*3, network 1*5 per second.
const SMALL_LIMITS_PER_SECOND: u64 = 2 + 10 + 6 + 5;

#[test]
fn fund_escrow_takes_only_the_lease_consumer_as_payer() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            fund_as(OTHER, PROVIDER, unlimited()),
            crate::Error::<Test>::NotLeaseConsumer
        );
        assert_ok!(fund_as(PAYER, PROVIDER, unlimited()));
    });
}

#[test]
fn fund_escrow_takes_only_the_lease_provider_as_payee() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            fund_as(PAYER, OTHER, unlimited()),
            crate::Error::<Test>::NotLeaseProvider
        );
    });
}

#[test]
fn fund_escrow_takes_a_scheduled_leases_own_resources() {
    new_test_ext().execute_with(|| {
        set_lease(
            LEASE,
            LeaseView {
                provider: PROVIDER,
                consumer: PAYER,
                resources: Some(LeaseResources {
                    cpu_millicores: 1_000,
                    ram_mb: 10,
                    storage_gb: 2,
                }),
                started: true,
                over_since: None,
            },
        );
        for wrong in [
            UsageLimits {
                cpu_millicores: 999,
                ..small_limits()
            },
            UsageLimits {
                ram_mb: 11,
                ..small_limits()
            },
            UsageLimits {
                storage_gb: 0,
                ..small_limits()
            },
        ] {
            assert_noop!(
                fund_as(PAYER, PROVIDER, wrong),
                crate::Error::<Test>::UsageLimitsMismatch
            );
        }
        // Bandwidth is not a scheduled resource: the payer states it.
        assert_ok!(fund_as(
            PAYER,
            PROVIDER,
            UsageLimits {
                network_mb_per_second: 7,
                ..small_limits()
            }
        ));
    });
}

#[test]
fn a_statement_is_billed_for_at_most_the_time_elapsed_since_funding() {
    new_test_ext().execute_with(|| {
        set_now(5_000);
        assert_ok!(fund_as(PAYER, PROVIDER, small_limits()));
        // No time has passed: nothing can be billed, whatever is claimed.
        assert_ok!(stream(greedy(1, 0, 3_600)));
        assert_eq!(Escrow::escrows(LEASE).unwrap().cumulative_charged, 0);

        // 100 s later, a statement claiming an hour is billed for 100 s.
        set_now(5_100);
        assert_ok!(stream(greedy(2, 3_600, 7_200)));
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().cumulative_charged,
            100 * SMALL_LIMITS_PER_SECOND
        );
        assert_eq!(Escrow::settled_usage(LEASE).ram_mb_seconds, 100 * 10);

        // The same 100 s cannot be billed again.
        assert_ok!(stream(greedy(3, 7_200, 10_800)));
        assert_eq!(
            Escrow::escrows(LEASE).unwrap().cumulative_charged,
            100 * SMALL_LIMITS_PER_SECOND
        );
    });
}

/// A periodic statement of the running total of CPU core-seconds, with the
/// other counters at zero.
fn cpu_total(sequence: u64, total: u64) -> MeteringSummary {
    stream_evidence(LEASE, sequence, sequence * 10, sequence * 10 + 10, total)
}

fn charged() -> u64 {
    Escrow::escrows(LEASE).unwrap().cumulative_charged
}

#[test]
fn a_later_statement_covers_the_skipped_ones() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream(cpu_total(1, 10)));
        // Statements 2 to 6 never reach the chain.
        assert_ok!(stream(cpu_total(7, 70)));
        assert_eq!(charged(), 70 * 2);
    });
}

#[test]
fn a_second_final_statement_is_refused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let settle =
            |evidence| Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, evidence);
        let last = |sequence, total| {
            let mut evidence = cpu_total(sequence, total);
            evidence.final_statement = true;
            evidence.signature = provider_pair()
                .sign(&Escrow::metering_signing_payload(&evidence))
                .0;
            evidence
        };
        assert_ok!(settle(last(1, 10)));
        // A later sequence and a higher total change nothing.
        assert_noop!(settle(last(2, 50)), crate::Error::<Test>::EscrowNotFunded);
        assert_noop!(
            stream(cpu_total(2, 50)),
            crate::Error::<Test>::EscrowNotFunded
        );
        assert_eq!(charged(), 20);
    });
}

#[test]
fn a_lease_running_at_the_upgrade_charges_only_what_its_totals_add() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        // Charged and paid before the upgrade, from figures of one period.
        assert_ok!(stream(cpu_total(1, 100)));
        pass_dispute_window();
        assert_ok!(Escrow::release_payout(RuntimeOrigin::signed(OTHER), LEASE));
        crate::SettledUsage::<Test>::remove(LEASE);
        crate::EscrowTerms::<Test>::remove(LEASE);

        // The Agent's totals start at zero with the upgrade, so its first ones
        // may be below the figures charged before.
        assert_ok!(stream(cpu_total(2, 30)));
        assert_eq!(charged(), (100 + 30) * 2);
        assert_ok!(stream(cpu_total(3, 50)));
        assert_eq!(charged(), (100 + 50) * 2);
        assert_noop!(
            stream(cpu_total(4, 49)),
            crate::Error::<Test>::TotalBelowSettled
        );
    });
}

#[test]
fn a_statement_signed_in_the_old_format_is_refused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let mut evidence = periodic(normal_evidence());
        let payload = Escrow::metering_signing_payload(&evidence);
        let mut old = b"openinfra-metering-v2\0".to_vec();
        old.extend_from_slice(&payload[crate::METERING_SIGNING_DOMAIN.len() + 32..]);
        evidence.signature = provider_pair().sign(&old).0;
        assert_noop!(stream(evidence), crate::Error::<Test>::InvalidSignature);
    });
}

/// The upgrade to the layout that names the chain, for a lease already over: its
/// final statement in the old form is refused, and the same totals signed again
/// pay the provider in full, up to the payer's refund.
#[test]
fn a_lease_over_at_the_upgrade_is_paid_from_the_totals_signed_again() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        end_lease(LEASE);
        let mut lost = normal_evidence();
        let payload = Escrow::metering_signing_payload(&lost);
        let mut old = b"openinfra-metering-v2\0".to_vec();
        old.extend_from_slice(&payload[crate::METERING_SIGNING_DOMAIN.len() + 32..]);
        lost.signature = provider_pair().sign(&old).0;
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, lost),
            crate::Error::<Test>::InvalidSignature
        );

        System::set_block_number(System::block_number() + RefundWindow::get() - 1);
        assert_noop!(
            Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE),
            crate::Error::<Test>::RefundWindowNotElapsed
        );
        let mut again = normal_evidence();
        again.sequence += 1;
        again.signature = provider_pair()
            .sign(&Escrow::metering_signing_payload(&again))
            .0;
        let before = Balances::total_balance(&PROVIDER);
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            again
        ));
        let owed = Escrow::escrows(LEASE).unwrap().cumulative_charged;
        pass_dispute_window();
        assert_ok!(Escrow::release_payout(RuntimeOrigin::signed(OTHER), LEASE));
        assert_eq!(owed, 10 * 2 + 20 + 5 * 3 + (3 + 2) * 5);
        assert_eq!(Balances::total_balance(&PROVIDER) - before, owed);
    });
}

#[test]
fn a_statement_signed_for_another_chain_is_refused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let mut evidence = periodic(normal_evidence());
        let mut other = Escrow::metering_signing_payload(&evidence);
        other[crate::METERING_SIGNING_DOMAIN.len()] ^= 1;
        evidence.signature = provider_pair().sign(&other).0;
        assert_noop!(stream(evidence), crate::Error::<Test>::InvalidSignature);
    });
}

#[test]
fn a_total_below_the_settled_one_is_refused() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream(periodic(normal_evidence())));
        // Each counter in turn goes one below what was settled.
        for counter in 0..6 {
            let mut lower = normal_evidence();
            lower.sequence = 2;
            lower.period_start = 100;
            lower.period_end = 110;
            match counter {
                0 => lower.cpu_core_seconds -= 1,
                1 => lower.ram_mb_seconds -= 1,
                2 => lower.storage_gb_seconds -= 1,
                3 => lower.network_egress_mb -= 1,
                4 => lower.network_ingress_mb -= 1,
                _ => lower.gpu_seconds -= 1,
            }
            assert_noop!(
                stream(periodic(lower)),
                crate::Error::<Test>::TotalBelowSettled
            );
        }
        assert_eq!(charged(), 80);
    });
}

#[test]
fn a_catch_up_statement_is_neither_blocked_nor_over_the_limits() {
    new_test_ext().execute_with(|| {
        set_now(5_000);
        assert_ok!(fund_as(PAYER, PROVIDER, small_limits()));
        set_now(5_010);
        assert_ok!(stream(greedy(1, 0, 10)));
        assert_eq!(charged(), 10 * SMALL_LIMITS_PER_SECOND);
        // An hour with nothing delivered, then one statement with a short
        // period: the whole hour is payable, and no second more.
        set_now(8_610);
        assert_ok!(stream(greedy(2, 3_600, 3_610)));
        assert_eq!(charged(), 3_610 * SMALL_LIMITS_PER_SECOND);
    });
}

/// Small deterministic generator, so that a failing case can be replayed.
struct Steps(u64);

impl Steps {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }
}

/// Settle `totals`, `(chain time, cpu, ram, storage, egress, ingress)`, and
/// return what the escrow charged.
fn charged_over(
    max_charge: u64,
    limits: UsageLimits,
    totals: &[(u64, [u64; 5])],
    only_the_last: bool,
) -> u64 {
    let mut result = 0;
    new_test_ext().execute_with(|| {
        set_now(5_000);
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            PROVIDER,
            max_charge,
            price(),
            1,
            limits
        ));
        for (index, (now, [cpu, ram, storage, egress, ingress])) in totals.iter().enumerate() {
            let last = index + 1 == totals.len();
            if only_the_last && !last {
                continue;
            }
            set_now(*now);
            let mut evidence = signed_evidence(
                &provider_pair(),
                LEASE,
                index as u64 + 1,
                index as u64 * 10,
                index as u64 * 10 + 10,
                *cpu,
                *ram,
                *storage,
                *egress,
                *ingress,
                0,
                1,
            );
            if !last {
                evidence = periodic(evidence);
                // A charge over the escrow closes it: later ones are refused.
                if Escrow::escrows(LEASE).unwrap().state == EscrowState::Funded {
                    assert_ok!(stream(evidence));
                }
            } else if Escrow::escrows(LEASE).unwrap().state == EscrowState::Funded {
                assert_ok!(Escrow::complete_and_payout(
                    RuntimeOrigin::signed(OTHER),
                    LEASE,
                    evidence
                ));
            }
        }
        result = charged();
    });
    result
}

#[test]
fn charging_in_one_go_or_in_steps_gives_the_same_total() {
    for seed in 0..60u64 {
        let mut steps = Steps(seed);
        // Limits that bind on some runs and not on others, and budgets that
        // are exhausted on some.
        let limits = UsageLimits {
            cpu_millicores: 1 + steps.below(3_000) as u32,
            ram_mb: 1 + steps.below(40),
            storage_gb: 1 + steps.below(8),
            network_mb_per_second: 1 + steps.below(4),
        };
        let max_charge = 1_000 + steps.below(200_000);
        let mut now = 5_000;
        let mut running = [0u64; 5];
        let totals: Vec<(u64, [u64; 5])> = (0..10)
            .map(|_| {
                now += 1 + steps.below(500);
                for counter in &mut running {
                    *counter += steps.below(2_000);
                }
                (now, running)
            })
            .collect();
        assert_eq!(
            charged_over(max_charge, limits, &totals, false),
            charged_over(max_charge, limits, &totals, true),
            "seed {seed}"
        );
    }
}

#[test]
fn usage_within_the_limits_is_billed_as_signed() {
    new_test_ext().execute_with(|| {
        set_now(5_000);
        assert_ok!(fund_as(PAYER, PROVIDER, small_limits()));
        set_now(6_000);
        // 10*2 + 20*1 + 5*3 + (3+2)*5 = 80
        let mut evidence = normal_evidence();
        evidence.period_end = 100;
        assert_ok!(stream(periodic(evidence)));
        assert_eq!(Escrow::escrows(LEASE).unwrap().cumulative_charged, 80);
    });
}

#[test]
fn an_escrow_without_billing_terms_is_billed_as_signed() {
    new_test_ext().execute_with(|| {
        set_now(5_000);
        assert_ok!(fund_as(PAYER, PROVIDER, small_limits()));
        // The shape of an escrow funded before the map existed.
        crate::EscrowTerms::<Test>::remove(LEASE);
        assert_ok!(stream(periodic(normal_evidence())));
        assert_eq!(Escrow::escrows(LEASE).unwrap().cumulative_charged, 80);
    });
}

#[test]
fn each_settlement_call_takes_only_its_own_kind_of_statement() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_noop!(
            Escrow::complete_and_payout(
                RuntimeOrigin::signed(PROVIDER),
                LEASE,
                periodic(normal_evidence())
            ),
            crate::Error::<Test>::StatementNotFinal
        );
        assert_noop!(
            stream(normal_evidence()),
            crate::Error::<Test>::StatementIsFinal
        );
    });
}

#[test]
fn the_final_flag_is_covered_by_the_signature() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        let mut flipped = periodic(normal_evidence());
        flipped.final_statement = true;
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, flipped),
            crate::Error::<Test>::InvalidSignature
        );
    });
}

#[test]
fn a_charge_is_paid_only_after_the_dispute_window() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert_eq!(Balances::reserved_balance(PAYER), 80);

        // The last block of the window.
        System::set_block_number(1 + DisputeWindow::get());
        assert_noop!(release_call(), crate::Error::<Test>::NothingToRelease);
        System::set_block_number(2 + DisputeWindow::get());
        assert_ok!(release_call());
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_080);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert!(Escrow::payout_hold(LEASE).is_none());
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
        assert_noop!(release_call(), crate::Error::<Test>::NothingToRelease);
    });
}

#[test]
fn a_steady_stream_does_not_postpone_its_own_payout() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(100_000));
        // One statement every 3 blocks, a window of 10: the first charge
        // keeps its date and is paid by a later statement.
        for i in 0..10u64 {
            System::set_block_number(1 + 3 * i);
            assert_ok!(stream(stream_evidence(
                LEASE,
                i + 1,
                i * 10,
                (i + 1) * 10,
                10 * (i + 1)
            )));
        }
        // Block 28. Charges of blocks 1 to 13 are paid; later ones are held.
        let paid = Balances::free_balance(PROVIDER) - 1_000_000;
        assert!(paid >= 4 * 20, "paid {paid}");
        assert_eq!(Balances::reserved_balance(PAYER), 100_000 - paid);
        pass_dispute_window();
        assert_ok!(release_call());
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000 + 10 * 20);
    });
}

#[test]
fn a_dispute_returns_a_held_charge_to_the_payer() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        System::set_block_number(100);
        assert_noop!(release_call(), crate::Error::<Test>::PayoutUnderDispute);
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        assert!(Escrow::payout_hold(LEASE).is_none());
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

#[test]
fn a_dispute_cannot_raise_a_closed_escrows_total() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            normal_evidence()
        ));
        // The provider could gain nothing from disputing it.
        assert_noop!(
            Escrow::dispute_escrow(RuntimeOrigin::signed(PROVIDER), LEASE, [1u8; 32]),
            crate::Error::<Test>::SettledDisputeByProvider
        );
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_noop!(
            Escrow::resolve_dispute(
                RuntimeOrigin::root(),
                LEASE,
                DisputeOutcome::PayProvider(81)
            ),
            crate::Error::<Test>::PayoutExceedsCap
        );
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::PayProvider(30)
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_030);
        assert_eq!(Balances::free_balance(PAYER), 999_970);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
    });
}

#[test]
fn a_dispute_pays_what_is_past_its_window_before_freezing_the_rest() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream(stream_evidence(LEASE, 1, 0, 10, 10)));
        pass_dispute_window();
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_020);
        assert_ok!(Escrow::resolve_dispute(
            RuntimeOrigin::root(),
            LEASE,
            DisputeOutcome::RefundPayer
        ));
        assert_eq!(Balances::free_balance(PAYER), 999_980);
        assert_eq!(Balances::reserved_balance(PAYER), 0);
    });
}

#[test]
fn a_refund_leaves_held_charges_for_the_provider() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream(stream_evidence(LEASE, 1, 0, 10, 10)));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE));
        assert_eq!(Balances::reserved_balance(PAYER), 20);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 1);
        release(LEASE);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_020);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
    });
}

#[test]
fn release_payout_is_refused_while_paused_or_unsigned() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream(stream_evidence(LEASE, 1, 0, 10, 10)));
        pass_dispute_window();
        assert_noop!(
            Escrow::release_payout(RuntimeOrigin::none(), LEASE),
            DispatchError::BadOrigin
        );
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(release_call(), crate::Error::<Test>::Paused);
    });
}

fn genesis(
    treasury_account: Option<u64>,
    fee_basis_points: Option<u16>,
) -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    crate::GenesisConfig::<Test> {
        treasury_account,
        fee_basis_points,
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    storage.into()
}

#[test]
fn genesis_stores_the_treasury_and_the_fee_it_is_given() {
    genesis(Some(9), Some(250)).execute_with(|| {
        assert_eq!(Escrow::treasury_account(), Some(9));
        assert_eq!(Escrow::fee_basis_points(), 250);
    });
    genesis(Some(9), None).execute_with(|| {
        assert_eq!(Escrow::treasury_account(), Some(9));
        assert_eq!(Escrow::fee_basis_points(), 100);
    });
    genesis(None, Some(0)).execute_with(|| {
        assert_eq!(Escrow::treasury_account(), None);
        assert_eq!(Escrow::fee_basis_points(), 0);
    });
}

#[test]
#[should_panic(expected = "a non-zero fee needs a treasury account")]
fn genesis_refuses_a_written_fee_with_no_treasury() {
    genesis(None, Some(100));
}

#[test]
#[should_panic(expected = "the fee is above MaxFeeBasisPoints")]
fn genesis_refuses_a_fee_above_the_cap() {
    genesis(Some(9), Some(2_001));
}

// ---------------------------------------------------------------------
// ADR-029 Amendment 2: the lease's end, lapsing disputes, deposits
// ---------------------------------------------------------------------

fn final_evidence(sequence: u64, cpu: u64) -> MeteringSummary {
    signed_evidence(
        &provider_pair(),
        LEASE,
        sequence,
        0,
        10,
        cpu,
        0,
        0,
        0,
        0,
        0,
        1,
    )
}

fn stream_cpu(sequence: u64, cpu: u64) -> sp_runtime::DispatchResult {
    Escrow::stream_settle(
        RuntimeOrigin::signed(OTHER),
        LEASE,
        stream_evidence(LEASE, sequence, (sequence - 1) * 10, sequence * 10, cpu),
    )
}

fn dispute(who: u64) -> sp_runtime::DispatchResult {
    Escrow::dispute_escrow(RuntimeOrigin::signed(who), LEASE, [7; 32])
}

fn refund() -> sp_runtime::DispatchResult {
    Escrow::refund_escrow(RuntimeOrigin::signed(PAYER), LEASE)
}

fn release_payout() -> sp_runtime::DispatchResult {
    Escrow::release_payout(RuntimeOrigin::signed(OTHER), LEASE)
}

fn resolve(outcome: DisputeOutcome<u64>) -> sp_runtime::DispatchResult {
    Escrow::resolve_dispute(RuntimeOrigin::root(), LEASE, outcome)
}

fn escrow_state() -> EscrowState {
    crate::Escrows::<Test>::get(LEASE).expect("escrow").state
}

#[test]
fn nothing_is_charged_on_a_lease_that_never_started() {
    new_test_ext().execute_with(|| {
        set_lease(
            LEASE,
            LeaseView {
                provider: PROVIDER,
                consumer: PAYER,
                resources: None,
                started: false,
                over_since: None,
            },
        );
        assert_ok!(fund(1_000));
        assert_noop!(stream_cpu(1, 10), crate::Error::<Test>::LeaseNotStarted);
        assert_noop!(
            Escrow::complete_and_payout(RuntimeOrigin::signed(OTHER), LEASE, final_evidence(1, 10)),
            crate::Error::<Test>::LeaseNotStarted
        );
        // Its refund keeps the window from funding.
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(refund());
    });
}

#[test]
fn only_an_accepted_closing_completes_the_lease() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream_cpu(1, 10));
        assert!(CLOSINGS.with(|cell| cell.borrow().is_empty()));
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            signed_evidence(&provider_pair(), LEASE, 2, 10, 20, 15, 0, 0, 0, 0, 0, 1)
        ));
        assert_eq!(CLOSINGS.with(|cell| cell.borrow().clone()), vec![LEASE]);
    });
}

#[test]
fn no_usage_counts_after_the_leases_end() {
    new_test_ext().execute_with(|| {
        set_now(1_000);
        assert_ok!(Escrow::fund_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            PROVIDER,
            10_000,
            price(),
            1,
            UsageLimits {
                cpu_millicores: 1_000,
                ..unlimited()
            },
        ));
        System::set_block_number(101);
        end_lease(LEASE);
        // 100 blocks of 3 s after the end, 600 s after funding.
        System::set_block_number(201);
        set_now(1_600);
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            final_evidence(1, 1_000_000)
        ));
        let escrow = crate::Escrows::<Test>::get(LEASE).expect("escrow");
        assert_eq!(escrow.cumulative_charged, 300 * 2);
    });
}

#[test]
fn a_payment_that_fails_refuses_no_new_statement() {
    new_test_ext().execute_with(|| {
        // The fee goes to an account that does not exist: a fee under the
        // existential deposit cannot create it.
        assert_ok!(Escrow::set_treasury_account(RuntimeOrigin::root(), 999));
        <Balances as Currency<u64>>::make_free_balance_be(&999, 0);
        assert_ok!(Escrow::set_fee_basis_points(RuntimeOrigin::root(), 0));
        assert_ok!(fund(20_000));
        assert_ok!(stream_cpu(1, 100));
        // The payout itself fails from here on: the provider's account is gone.
        <Balances as Currency<u64>>::make_free_balance_be(&PROVIDER, 0);
        pass_dispute_window();
        assert_noop!(
            release_payout(),
            crate::Error::<Test>::ReserveAccountingInconsistent
        );
        assert_ok!(stream_cpu(2, 200));
        let hold = crate::PayoutHolds::<Test>::get(LEASE).expect("held");
        assert_eq!(
            hold.older.amount + hold.newer.map_or(0, |tranche| tranche.amount),
            400
        );
    });
}

#[test]
fn a_dispute_nobody_rules_on_lapses_and_every_deadline_starts_again() {
    new_test_ext().execute_with(|| {
        DEPOSIT.set(10);
        assert_ok!(fund(1_000));
        assert_ok!(stream_cpu(1, 10));
        System::set_block_number(5);
        end_lease(LEASE);
        assert_ok!(dispute(PAYER));
        assert_eq!(Balances::free_balance(PAYER), 1_000_000 - 1_000 - 10);
        assert_noop!(dispute(PROVIDER), crate::Error::<Test>::AlreadyDisputed);

        System::set_block_number(104);
        assert_noop!(refund(), crate::Error::<Test>::EscrowNotFunded);
        // From block 105 it has lapsed: no ruling any more, and the windows
        // start there, so the payer cannot take the rest at once.
        System::set_block_number(105);
        assert_noop!(
            resolve(DisputeOutcome::RefundPayer),
            crate::Error::<Test>::DisputeLapsed
        );
        assert_noop!(refund(), crate::Error::<Test>::RefundWindowNotElapsed);
        assert_eq!(escrow_state(), EscrowState::Disputed);
        System::set_block_number(105 + RefundWindow::get());
        assert_ok!(refund());
        assert_eq!(escrow_state(), EscrowState::Refunded);
        // The deposit came back with the rest of the escrow.
        assert_eq!(Balances::free_balance(PAYER), 1_000_000 - 20);
        System::assert_has_event(RuntimeEvent::Escrow(crate::Event::DisputeLapsed {
            lease_id: LEASE,
            opened_by: PAYER,
        }));
        // What was measured is still the provider's, a window later.
        assert_noop!(release_payout(), crate::Error::<Test>::NothingToRelease);
        System::set_block_number(106 + DisputeWindow::get());
        assert_ok!(release_payout());

        // The opener used its right. The escrow is settled, so the provider
        // has nothing to dispute it for.
        assert_noop!(
            dispute(PAYER),
            crate::Error::<Test>::EscrowAlreadyDisputedOnce
        );
        assert_noop!(
            dispute(PROVIDER),
            crate::Error::<Test>::SettledDisputeByProvider
        );
    });
}

#[test]
fn a_provider_collects_from_a_lapsed_dispute_with_no_call_of_the_payers() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream_cpu(1, 10));
        assert_ok!(dispute(PAYER));
        let lapsed = 1 + DisputeLapse::get();
        System::set_block_number(lapsed);
        assert_ok!(release_payout());
        assert_eq!(escrow_state(), EscrowState::Funded);
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000);
        System::set_block_number(lapsed + DisputeWindow::get() + 1);
        assert_ok!(release_payout());
        assert_eq!(Balances::free_balance(PROVIDER), 1_000_000 + 20);

        // The opener used its right; the other party still has its own, and
        // then neither has one.
        assert_noop!(
            dispute(PAYER),
            crate::Error::<Test>::EscrowAlreadyDisputedOnce
        );
        assert_ok!(dispute(PROVIDER));
        System::set_block_number(System::block_number() + DisputeLapse::get() + 20);
        assert_noop!(
            dispute(PROVIDER),
            crate::Error::<Test>::EscrowAlreadyDisputedOnce
        );
        assert_noop!(
            dispute(PAYER),
            crate::Error::<Test>::EscrowAlreadyDisputedOnce
        );
    });
}

#[test]
fn the_deposit_is_returned_or_burned_by_who_the_ruling_favours() {
    // (opener, ruling, returned); the statements alone give the provider 20.
    for (opener, outcome, returned) in [
        (PAYER, DisputeOutcome::RefundPayer, true),
        (PAYER, DisputeOutcome::PayProvider(19), true),
        (PAYER, DisputeOutcome::PayProvider(20), false),
        (PAYER, DisputeOutcome::PayProvider(30), false),
        (PROVIDER, DisputeOutcome::RefundPayer, false),
        (PROVIDER, DisputeOutcome::PayProvider(20), false),
        (PROVIDER, DisputeOutcome::PayProvider(21), true),
    ] {
        new_test_ext().execute_with(|| {
            System::set_block_number(1);
            DEPOSIT.set(10);
            assert_ok!(fund(1_000));
            assert_ok!(stream_cpu(1, 10));
            let issuance = <Balances as Currency<u64>>::total_issuance();
            assert_ok!(dispute(opener));
            assert_ok!(resolve(outcome));
            assert_eq!(
                issuance - <Balances as Currency<u64>>::total_issuance(),
                if returned { 0 } else { 10 },
                "{opener} {outcome:?}"
            );
            assert_eq!(Balances::reserved_balance(PAYER), 0);
            assert_eq!(Balances::reserved_balance(PROVIDER), 0);
        });
    }
}

#[test]
fn a_dispute_needs_the_deposit() {
    new_test_ext().execute_with(|| {
        DEPOSIT.set(10_000_000);
        assert_ok!(fund(1_000));
        assert_noop!(
            dispute(PAYER),
            crate::Error::<Test>::InsufficientFreeBalance
        );
    });
}

#[test]
fn every_deadline_starts_again_when_a_pause_ends() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(stream_cpu(1, 10));
        end_lease(LEASE);
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        System::set_block_number(500);
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), false));
        System::set_block_number(499 + RefundWindow::get());
        assert_noop!(refund(), crate::Error::<Test>::RefundWindowNotElapsed);
        assert_noop!(release_payout(), crate::Error::<Test>::NothingToRelease);
        System::set_block_number(501 + DisputeWindow::get());
        assert_ok!(release_payout());
        assert_ok!(refund());
    });
}

#[test]
fn a_pause_does_not_count_toward_a_disputes_lapse() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(1_000));
        assert_ok!(dispute(PAYER));
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        System::set_block_number(500);
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), false));
        System::set_block_number(499 + DisputeLapse::get());
        assert_ok!(resolve(DisputeOutcome::RefundPayer));
    });
}

/// A dispute lapses back to the state it was raised from. One `release_payout`
/// applies that, also when there is nothing to pay, and the deposit is back.
fn lapses_with_the_deposit_returned(opener: u64, from: EscrowState) {
    let free = Balances::free_balance(opener);
    assert_ok!(dispute(opener));
    assert_eq!(Balances::free_balance(opener), free - 10);
    assert_noop!(release_payout(), crate::Error::<Test>::PayoutUnderDispute);

    System::set_block_number(System::block_number() + DisputeLapse::get());
    assert_ok!(release_payout());
    assert_eq!(escrow_state(), from);
    assert!(Balances::free_balance(opener) >= free);
    assert!(crate::Disputes::<Test>::get(LEASE).is_none());
}

#[test]
fn a_lapse_with_nothing_to_pay_is_applied_on_a_lease_that_never_started() {
    new_test_ext().execute_with(|| {
        DEPOSIT.set(10);
        assert_ok!(fund(1_000));
        let mut view =
            <TestLeaseInspector as crate::LeaseInspector<u64>>::lease(LEASE).expect("a lease");
        view.started = false;
        set_lease(LEASE, view);
        lapses_with_the_deposit_returned(PROVIDER, EscrowState::Funded);
    });
}

#[test]
fn a_lapse_with_nothing_to_pay_is_applied_to_a_completed_escrow() {
    new_test_ext().execute_with(|| {
        DEPOSIT.set(10);
        assert_ok!(fund(1_000));
        // A closing statement that charged nothing holds nothing.
        assert_ok!(Escrow::complete_and_payout(
            RuntimeOrigin::signed(OTHER),
            LEASE,
            final_evidence(1, 0)
        ));
        lapses_with_the_deposit_returned(PAYER, EscrowState::Completed);
    });
}

#[test]
fn a_lapse_with_nothing_to_pay_is_applied_to_a_refunded_escrow() {
    new_test_ext().execute_with(|| {
        DEPOSIT.set(10);
        assert_ok!(fund(1_000));
        end_lease(LEASE);
        System::set_block_number(1 + RefundWindow::get());
        assert_ok!(refund());
        lapses_with_the_deposit_returned(PAYER, EscrowState::Refunded);
    });
}

#[test]
fn a_lapse_with_nothing_to_pay_is_applied_to_a_degraded_escrow() {
    new_test_ext().execute_with(|| {
        DEPOSIT.set(10);
        assert_ok!(fund(20));
        assert_ok!(stream_cpu(1, 1_000));
        assert_eq!(escrow_state(), EscrowState::Degraded);
        lapses_with_the_deposit_returned(PAYER, EscrowState::Degraded);
    });
}

// --- ADR-045 Amendment 7: a cancelled lease ------------------------------

/// The lease as a cancel leaves it: never started, and over.
fn cancel_lease() {
    set_lease(
        LEASE,
        LeaseView {
            provider: PROVIDER,
            consumer: PAYER,
            resources: None,
            started: false,
            over_since: Some(1),
        },
    );
}

#[test]
fn a_cancel_closes_nothing_for_a_lease_that_started_or_is_not_over() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(500));
        for (started, over_since) in [(true, None), (true, Some(1)), (false, None)] {
            set_lease(
                LEASE,
                LeaseView {
                    provider: PROVIDER,
                    consumer: PAYER,
                    resources: None,
                    started,
                    over_since,
                },
            );
            assert_ok!(Escrow::close_for_cancelled_lease(LEASE));
            assert_eq!(Balances::reserved_balance(PAYER), 500);
            assert_eq!(
                crate::Escrows::<Test>::get(LEASE).unwrap().state,
                crate::EscrowState::Funded
            );
        }
    });
}

#[test]
fn a_cancelled_lease_refunds_its_escrow_without_the_refund_window() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(500));
        assert_eq!(Balances::reserved_balance(PAYER), 500);
        cancel_lease();

        assert_ok!(Escrow::close_for_cancelled_lease(LEASE));

        assert_eq!(Balances::reserved_balance(PAYER), 0);
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
        let escrow = crate::Escrows::<Test>::get(LEASE).unwrap();
        assert_eq!(escrow.state, crate::EscrowState::Refunded);
        assert_eq!(crate::PayerOpenEscrowCount::<Test>::get(PAYER), 0);
        // Closing it again changes nothing.
        assert_ok!(Escrow::close_for_cancelled_lease(LEASE));
        assert_eq!(Balances::free_balance(PAYER), 1_000_000);
    });
}

#[test]
fn a_cancel_leaves_a_disputed_escrow_to_its_ruling() {
    new_test_ext().execute_with(|| {
        assert_ok!(fund(500));
        assert_ok!(Escrow::dispute_escrow(
            RuntimeOrigin::signed(PAYER),
            LEASE,
            [1u8; 32]
        ));
        cancel_lease();

        assert_ok!(Escrow::close_for_cancelled_lease(LEASE));

        assert_eq!(Balances::reserved_balance(PAYER), 500);
        assert_eq!(
            crate::Escrows::<Test>::get(LEASE).unwrap().state,
            crate::EscrowState::Disputed
        );
    });
}

#[test]
fn a_cancel_moves_no_money_while_paused_or_without_an_escrow() {
    new_test_ext().execute_with(|| {
        assert_ok!(Escrow::close_for_cancelled_lease(LEASE));
        assert_ok!(fund(500));
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        cancel_lease();
        assert_ok!(Escrow::close_for_cancelled_lease(LEASE));
        assert_eq!(Balances::reserved_balance(PAYER), 500);
    });
}

#[test]
fn fund_escrow_refuses_a_lease_whose_term_has_ended() {
    new_test_ext().execute_with(|| {
        set_lease(
            LEASE,
            LeaseView {
                provider: PROVIDER,
                consumer: PAYER,
                resources: None,
                started: false,
                over_since: Some(1),
            },
        );
        assert_noop!(fund(500), crate::Error::<Test>::LeaseOver);
    });
}
