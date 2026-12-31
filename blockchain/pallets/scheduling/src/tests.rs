//! Unit tests for pallet-scheduling: the scoring port, the decision
//! extrinsic's semantics (idempotency, atomicity, permissionlessness), the
//! abandon/confirm lifecycle, the rollback flag, and the bounded mirror.
//!
//! The cross-pallet seams are FAKE implementations over thread-local
//! state: these tests isolate scheduling's own logic (the part that is
//! new). The real-pallet semantics (resource-market's checked reserve,
//! pallet-lease's creation rules, reputation's vector shape) are the
//! runtime integration tests' job -- the same split pallet-resource-market's
//! own mock-runtime tests use for provider-registry.

use crate::{self as pallet_scheduling, *};
use codec::Encode as _;
use frame_support::traits::fungible::InspectHold as _;
use frame_support::{assert_noop, assert_ok, derive_impl, traits::ConstU32, BoundedVec};
use sp_runtime::{traits::Dispatchable as _, BuildStorage, DispatchError};

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        Scheduling: pallet_scheduling,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountData = pallet_balances::AccountData<u64>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type ExistentialDeposit = frame_support::traits::ConstU64<1>;
    type AccountStore = System;
    // ADR-046 §3 (issue #230): the deposit's tagged holds -- the mock's
    // RuntimeHoldReason is the one construct_runtime generates from the
    // pallets' HoldReason parts (Scheduling's SchedulingDeposit).
    type RuntimeHoldReason = RuntimeHoldReason;
}

impl pallet_scheduling::Config for Test {
    type Eligibility = FakeEligibility;
    type EncryptionKey = FakeEncryptionKey;
    type CandidateSource = FakeCandidate;
    type CapacityLedger = FakeLedger;
    type Reputation = FakeReputation;
    type LeaseCreator = FakeLease;
    type SchedulingModeOrigin = frame_system::EnsureRoot<u64>;
    type MaxSchedulableProviders = ConstU32<4>;
    type MaxZoneLen = ConstU32<64>;
    type DeploymentTimeout = frame_support::traits::ConstU64<10>;
    type CancelFeeWindow = frame_support::traits::ConstU64<5>;
    // ADR-046 §3/§4 (issue #230): the deposit's currency + holds and the
    // per-consumer pending bound. The mock's deposit parameters mirror
    // the runtime's wiring (10 fixed + 1 per 100 bytes, ceiling) so the
    // pallet-level tests exercise the real arithmetic.
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type SchedulingDeposit = frame_support::traits::ConstU64<10>;
    type SchedulingDepositPerHundredBytes = frame_support::traits::ConstU64<1>;
    type MaxPendingPerConsumer = ConstU32<16>;
    type MaxReplicasPerGroup = ConstU32<4>;
    type WeightInfo = ();
}

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    // ADR-046 §3 (issue #230): the deposit hold is Exact -- every test
    // account that signs a schedule_workload needs free balance for it.
    // The suite's accounts are small u64 ids (1, 7, 11, 22, 42, 43, 99,
    // ...); endowing 1..=100 covers all of them with room to spare.
    // Tests of the under-funded refusal mint their own low-balance
    // account explicitly.
    pallet_balances::GenesisConfig::<Test> {
        balances: (1..=100u64).map(|id| (id, 1_000_000)).collect(),
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    storage.into()
}

// --- The fake seams -----------------------------------------------------

#[derive(Default, Clone)]
struct FakeState {
    active: std::collections::HashSet<u64>,
    /// (zone, virtualization_capable, available cpu/ram/storage)
    candidates: std::collections::HashMap<u64, (Vec<u8>, bool, u32, u64, u64)>,
    /// Declared offer totals, for reserve's checked-add ceiling.
    offers: std::collections::HashMap<u64, (u32, u64, u64)>,
    committed: std::collections::HashMap<u64, (u32, u64, u64)>,
    reputation: std::collections::HashMap<u64, [u32; 5]>,
    /// ADR-045 §3's v2 eligibility fact: the providers that published an
    /// encryption key (the runtime bridge reads pallet-provider-registry's
    /// EncryptionKeys map; the fake is the same set-membership shape).
    encryption_keys: std::collections::HashSet<u64>,
    leases: std::collections::HashMap<u64, (u64, u64, [u8; 32])>,
    /// OQ6's gate input: the lease states the fake reports through the
    /// seam. create_lease inserts Created, mirroring the real
    /// pallet-lease (which creates every lease in Created); tests move
    /// states along pallet-lease's transition table to exercise the
    /// gate.
    lease_states: std::collections::HashMap<u64, pallet_openinfra_lease::LeaseState>,
    closed_leases: Vec<(u64, pallet_openinfra_lease::EndReason)>,
    cancelled_leases: Vec<u64>,
    given_up_leases: Vec<u64>,
    /// ADR-054: offered GPUs and the reserved ones.
    gpus: std::collections::HashMap<u64, u8>,
    committed_gpus: std::collections::HashMap<u64, u8>,
}

thread_local! {
    static STATE: std::cell::RefCell<FakeState> = std::cell::RefCell::new(FakeState::default());
}

fn reset_fakes() {
    STATE.with(|s| *s.borrow_mut() = FakeState::default());
}

pub struct FakeEligibility;
impl EligibilitySource<u64> for FakeEligibility {
    fn is_active(provider: &u64) -> bool {
        STATE.with(|s| s.borrow().active.contains(provider))
    }
}

/// ADR-045 §3's v2 eligibility fact: the set of providers that published
/// an encryption key. Mirrors the real runtime bridge (a storage
/// contains-check against pallet-provider-registry's EncryptionKeys map).
pub struct FakeEncryptionKey;
impl EncryptionKeySource<u64> for FakeEncryptionKey {
    fn has_encryption_key(provider: &u64) -> bool {
        STATE.with(|s| s.borrow().encryption_keys.contains(provider))
    }
}

pub struct FakeCandidate;
impl CandidateSource<u64> for FakeCandidate {
    fn candidate_info(provider: &u64) -> Option<(Vec<u8>, bool, u32, u64, u64)> {
        STATE.with(|s| {
            let st = s.borrow();
            let (zone, vm, avail_cpu, avail_ram, avail_storage) =
                st.candidates.get(provider).cloned()?;
            // Mirror the real runtime bridge: AVAILABLE = the declared
            // total minus the committed ledger, a checked subtraction
            // (underflow -> not a candidate, never a wrapped number). The
            // seeded available is the genesis available (committed = 0),
            // so it shrinks as schedule_workload reserves against it --
            // exactly what the real SchedulingCandidateBridge does with
            // Offers - Committed.
            let committed = st.committed.get(provider).copied().unwrap_or((0, 0, 0));
            Some((
                zone,
                vm,
                avail_cpu.checked_sub(committed.0)?,
                avail_ram.checked_sub(committed.1)?,
                avail_storage.checked_sub(committed.2)?,
            ))
        })
    }
    fn has_offer(provider: &u64) -> bool {
        STATE.with(|s| s.borrow().offers.contains_key(provider))
    }
    fn available_gpus(provider: &u64) -> u8 {
        STATE.with(|s| {
            let st = s.borrow();
            let offered = st.gpus.get(provider).copied().unwrap_or(0);
            offered.saturating_sub(st.committed_gpus.get(provider).copied().unwrap_or(0))
        })
    }
}

pub struct FakeLedger;
impl CapacityLedger<u64> for FakeLedger {
    fn reserve_gpus(provider: &u64, count: u8) -> DispatchResult {
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            let offered = st.gpus.get(provider).copied().unwrap_or(0);
            let entry = st.committed_gpus.entry(*provider).or_insert(0);
            *entry = entry
                .checked_add(count)
                .filter(|total| *total <= offered)
                .ok_or(DispatchError::Other("gpu capacity exceeded"))?;
            Ok(())
        })
    }
    fn release_gpus(provider: &u64, count: u8) {
        STATE.with(|s| {
            if let Some(entry) = s.borrow_mut().committed_gpus.get_mut(provider) {
                *entry = entry.saturating_sub(count);
            }
        });
    }
    fn reserve(provider: &u64, cpu: u32, ram: u64, storage: u64) -> DispatchResult {
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            let offer = st
                .offers
                .get(provider)
                .copied()
                .ok_or(DispatchError::Other("no offer"))?;
            let entry = st.committed.entry(*provider).or_insert((0, 0, 0));
            let new_cpu = entry
                .0
                .checked_add(cpu)
                .filter(|v| *v <= offer.0)
                .ok_or(DispatchError::Other("cpu capacity exceeded"))?;
            let new_ram = entry
                .1
                .checked_add(ram)
                .filter(|v| *v <= offer.1)
                .ok_or(DispatchError::Other("ram capacity exceeded"))?;
            let new_storage = entry
                .2
                .checked_add(storage)
                .filter(|v| *v <= offer.2)
                .ok_or(DispatchError::Other("storage capacity exceeded"))?;
            *entry = (new_cpu, new_ram, new_storage);
            Ok(())
        })
    }
    fn release(provider: &u64, cpu: u32, ram: u64, storage: u64) {
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            if let Some(entry) = st.committed.get_mut(provider) {
                entry.0 = entry.0.saturating_sub(cpu);
                entry.1 = entry.1.saturating_sub(ram);
                entry.2 = entry.2.saturating_sub(storage);
            }
        });
    }
}

pub struct FakeReputation;
impl ReputationSource<u64> for FakeReputation {
    fn reputation_vector(provider: &u64) -> Option<[u32; 5]> {
        STATE.with(|s| s.borrow().reputation.get(provider).copied())
    }
    fn max_score() -> u32 {
        1000
    }
    fn default_score() -> u32 {
        500
    }
}

pub struct FakeLease;
impl LeaseCreator<u64, u64> for FakeLease {
    fn create_lease(
        consumer: u64,
        lease_id: u64,
        provider: u64,
        resource_hash: [u8; 32],
        duration: u64,
    ) -> DispatchResult {
        // The real pallet-lease rejects zero duration (its ZeroDuration
        // error); mirror that as an Err -- not a panic -- so the failed
        // dispatch is observable by the caller.
        if duration == 0 {
            return Err(DispatchError::Other("zero duration"));
        }
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            assert!(
                !st.leases.contains_key(&lease_id),
                "the real pallet-lease rejects duplicate ids"
            );
            st.leases
                .insert(lease_id, (consumer, provider, resource_hash));
            // The real pallet-lease creates every lease in Created.
            st.lease_states
                .insert(lease_id, pallet_openinfra_lease::LeaseState::Created);
            Ok(())
        })
    }
    fn lease_exists(lease_id: u64) -> bool {
        STATE.with(|s| s.borrow().leases.contains_key(&lease_id))
    }
    fn lease_state(lease_id: u64) -> Option<pallet_openinfra_lease::LeaseState> {
        STATE.with(|s| s.borrow().lease_states.get(&lease_id).copied())
    }
    fn close_unstarted_lease(lease_id: u64, reason: pallet_openinfra_lease::EndReason) {
        STATE.with(|s| s.borrow_mut().closed_leases.push((lease_id, reason)));
    }
    fn close_started_lease(lease_id: u64) {
        STATE.with(|s| s.borrow_mut().given_up_leases.push(lease_id));
        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Completed);
    }
    fn lease_cancelled(lease_id: u64) {
        STATE.with(|s| s.borrow_mut().cancelled_leases.push(lease_id));
    }
}

/// How a placement ended, without the weight it used.
fn outcome(
    result: frame_support::dispatch::DispatchResultWithPostInfo,
) -> frame_support::dispatch::DispatchResult {
    result.map(|_| ()).map_err(|refused| refused.error)
}

fn zone(name: &[u8]) -> BoundedVec<u8, <Test as pallet_scheduling::Config>::MaxZoneLen> {
    BoundedVec::try_from(name.to_vec()).unwrap()
}

fn no_constraints_with_floor(floor: u16) -> BoundedConstraints<Test> {
    BoundedConstraints {
        required_zone: BoundedVec::default(),
        min_reputation_bps: floor,
        requires_vm: false,
    }
}

fn no_constraints() -> BoundedConstraints<Test> {
    BoundedConstraints {
        required_zone: BoundedVec::default(),
        min_reputation_bps: 0,
        requires_vm: false,
    }
}

fn req(cpu: u32, ram: u64, storage: u64) -> BoundedRequirements {
    BoundedRequirements {
        cpu_millicores: cpu,
        ram_mb: ram,
        storage_gb: storage,
        gpu_count: 0,
    }
}

/// Seeds an Active provider with an offer (declared totals) and available
/// capacity, optionally with zone/VM/reputation.
fn seed_provider(
    id: u64,
    offer: (u32, u64, u64),
    available: (u32, u64, u64),
    zone_bytes: &[u8],
    vm: bool,
    rep: Option<[u32; 5]>,
) {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.active.insert(id);
        st.offers.insert(id, offer);
        st.candidates.insert(
            id,
            (
                zone_bytes.to_vec(),
                vm,
                available.0,
                available.1,
                available.2,
            ),
        );
        if let Some(r) = rep {
            st.reputation.insert(id, r);
        }
    });
    assert_ok!(Scheduling::on_eligibility_changed(&id));
}

/// ADR-045 §3: marks `id` as having published an encryption key, making
/// it eligible for tenant-signed (v2) workloads. Providers seeded WITHOUT
/// this call stay v1-only -- the custodial path's shape.
fn seed_encryption_key(id: u64) {
    STATE.with(|s| s.borrow_mut().encryption_keys.insert(id));
}

fn enable_scheduling() {
    assert_ok!(Scheduling::set_on_chain_scheduling(
        RuntimeOrigin::root(),
        true
    ));
}

fn last_scheduled(workload_hash: &[u8; 32]) -> (u64, u64, u32) {
    // (lease_id, provider, total_bps) from the most recent matching event.
    System::events()
        .into_iter()
        .rev()
        .find_map(|e| match e.event {
            RuntimeEvent::Scheduling(pallet_scheduling::Event::WorkloadScheduled {
                lease_id,
                provider,
                total_bps,
                workload_id_hash,
                ..
            }) if &workload_id_hash == workload_hash => Some((lease_id, provider, total_bps)),
            _ => None,
        })
        .expect("a WorkloadScheduled event")
}

fn committed(provider: u64) -> (u32, u64, u64) {
    STATE.with(|s| *s.borrow().committed.get(&provider).unwrap_or(&(0, 0, 0)))
}

/// Every DeployConfirmed event in order, as (lease_id, at) -- the marker
/// both confirm writers (the root relayer and the scheduled provider,
/// ADR-044 §2) emit, so the tests assert on the shared shape.
fn deploy_confirmed_events() -> Vec<(u64, u64)> {
    System::events()
        .into_iter()
        .filter_map(|e| match e.event {
            RuntimeEvent::Scheduling(pallet_scheduling::Event::DeployConfirmed {
                lease_id,
                at,
            }) => Some((lease_id, at)),
            _ => None,
        })
        .collect()
}

// --- The tests -----------------------------------------------------------

#[test]
fn schedule_selects_the_highest_scorer_and_commits_atomically() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        // Both fit the requirements (fit clamps to 10_000), so reputation
        // decides: A is the strong provider, B the weak one. Hand-computed
        // (rank.go's formula, COMPUTE profile):
        //   A: weighted_rep = (5000*900+500*900+500*900+3000*900+1000*900)/1000 = 9000
        //      total = (10000*6000 + 9000*4000)/10000 = 9600
        //   B: weighted_rep = 1000 -> total = (10000*6000 + 1000*4000)/10000 = 6400
        seed_provider(
            1,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([900; 5]),
        );
        seed_provider(
            2,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([100; 5]),
        );

        let hash = [7u8; 32];
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));

        let (lease_id, provider, total_bps) = last_scheduled(&hash);
        assert_eq!(provider, 1, "the higher-reputation provider must win");
        assert_eq!(
            total_bps, 9600,
            "the score must match the hand-computed rank.go port"
        );
        assert!(
            lease_id >= LEASE_ID_SPACE_BASE,
            "lease ids come from the partitioned on-chain space"
        );
        assert_eq!(
            Scheduling::scheduled_workload(hash).map(|w| w.lease_id),
            Some(lease_id)
        );
        assert_eq!(
            committed(1),
            (1000, 100, 10),
            "the winner's capacity is committed"
        );
        assert_eq!(committed(2), (0, 0, 0), "the loser's capacity is untouched");
        assert!(FakeLease::lease_exists(lease_id));
    });
}

#[test]
fn tied_scores_break_lexicographically_on_the_account_encoding() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        // Identical everything -> identical scores -> the tie-break must
        // pick the lexicographically smallest SCALE-encoded AccountId,
        // regardless of mirror order. Seeded 2 THEN 1, so a first-seen
        // wins-by-accident implementation would pick 2 and fail here.
        // (The mock's AccountId is u64, whose SCALE encoding is
        // little-endian: encoded(1)=[1,0,..] sorts before encoded(2)=
        // [2,0,..]. Under the runtime's AccountId32 the same comparison
        // is its byte-wise Ord -- the contract is "lexicographic over
        // SCALE-encoded bytes" either way, ADR-038 §1.)
        seed_provider(2, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [8u8; 32];
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let (_, provider, _) = last_scheduled(&hash);
        assert_eq!(
            provider, 1,
            "equal scores must break deterministically on the encoded AccountId"
        );
    });
}

#[test]
fn replay_of_a_scheduled_workload_is_an_idempotent_noop() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [9u8; 32];
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let (lease_id, provider, _) = last_scheduled(&hash);
        // The SAME consumer replaying the same workload_id_hash gets Ok
        // and the SAME decision -- no second lease, no second reservation.
        // (A DIFFERENT consumer's replay is WorkloadIdTaken -- the test
        // below covers that half of the contract.)
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(
            Scheduling::scheduled_workload(hash).map(|w| w.lease_id),
            Some(lease_id)
        );
        assert_eq!(
            committed(provider),
            (100, 10, 1),
            "capacity reserved exactly once"
        );
        let events = System::events()
            .into_iter()
            .filter(|e| {
                matches!(
                    e.event,
                    RuntimeEvent::Scheduling(pallet_scheduling::Event::WorkloadScheduled { .. })
                )
            })
            .count();
        assert_eq!(events, 1, "the replay emits no second event");
    });
}

#[test]
fn a_different_consumer_cannot_replay_another_callers_workload_id() {
    // The idempotency key names one workload commitment exactly once
    // (ADR-038 §2): a DIFFERENT consumer resubmitting the hash is not
    // retrying its own submission -- it would be claiming a decision the
    // chain made for someone else. WorkloadIdTaken, not Ok. The SAME
    // consumer's retry stays an Ok no-op: nothing reserved twice, no
    // second event.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [95u8; 32];
        // A submits.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let (lease_id, provider, _) = last_scheduled(&hash);
        // B resubmits A's hash: refused -- and nothing changes for A.
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(99),
                hash,
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                no_constraints(),
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::WorkloadIdTaken
        );
        assert_eq!(
            Scheduling::scheduled_workload(hash).map(|w| w.lease_id),
            Some(lease_id),
            "B's rejected replay leaves A's decision untouched"
        );
        // A retries (lost response): Ok, same lease, reserved exactly
        // once, no second event.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(
            Scheduling::scheduled_workload(hash).map(|w| w.lease_id),
            Some(lease_id)
        );
        assert_eq!(committed(provider), (100, 10, 1), "reserved exactly once");
        let events = System::events()
            .into_iter()
            .filter(|e| {
                matches!(
                    e.event,
                    RuntimeEvent::Scheduling(pallet_scheduling::Event::WorkloadScheduled { .. })
                )
            })
            .count();
        assert_eq!(events, 1, "A's retry emits no second event");
    });
}

#[test]
fn capacity_exhaustion_fails_loudly_and_commits_nothing() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (500, 512, 64), (500, 512, 64), b"", false, None);
        let hash = [10u8; 32];
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                hash,
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 100, 10), // CPU exceeds the only offer
                no_constraints(),
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
        assert_eq!(committed(1), (0, 0, 0));
        assert!(Scheduling::scheduled_workload(hash).is_none());
        // And a satisfiable workload still schedules afterwards (the
        // failure is per-candidate availability, not a stuck pallet).
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [11u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(400, 100, 10),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
    });
}

#[test]
fn required_zone_excludes_undeclared_and_mismatched_providers() {
    // A matching-zone provider wins; an undeclared-zone provider is
    // excluded (never a neutral default), and so is one whose DECLARED
    // zone differs -- rank.go's ADR-026 §4 hard exclusion, ported.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(
            1,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"eu-west-1",
            false,
            Some([900; 5]),
        );
        seed_provider(
            2,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([100; 5]),
        );
        // Declared but DIFFERENT zone, with the strongest reputation of
        // the three: if a declared mismatch were not excluded, this
        // provider would win (9800 > 9600 under COMPUTE) -- so the test
        // is non-vacuous for the declared-different branch, not just the
        // undeclared one.
        seed_provider(
            3,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"us-east-1",
            false,
            Some([950; 5]),
        );
        let mut constraints = no_constraints();
        constraints.required_zone = zone(b"eu-west-1");
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [20u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            constraints,
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&[20u8; 32]).1, 1);
    });

    // The declared-mismatch exclusion is total: when the ONLY candidate
    // declared a different zone, nothing is eligible.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(
            4,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"us-east-1",
            false,
            Some([950; 5]),
        );
        let mut constraints = no_constraints();
        constraints.required_zone = zone(b"eu-west-1");
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [24u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                constraints,
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
    });
}

#[test]
fn requires_vm_excludes_every_incapable_candidate() {
    // ADR-033 §7's fail-closed gate: with no VM-capable candidate at all,
    // NoEligibleProvider -- the strong-reputation incapable provider is
    // excluded, never "unknown, try anyway".
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(
            1,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([900; 5]),
        );
        let mut vm_constraints = no_constraints();
        vm_constraints.requires_vm = true;
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [21u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                vm_constraints,
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
    });
}

#[test]
fn min_reputation_floor_excludes_below_and_passes_above() {
    // The floor is on the globalBps fold: a recordless provider (default
    // vector 500 -> globalBps 5000) fails a 6000 floor; a 900-vector
    // provider (globalBps 9000) passes it.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(
            1,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([900; 5]),
        );
        let mut floor = no_constraints();
        floor.min_reputation_bps = 6000;
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [22u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            floor.clone(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&[22u8; 32]).1, 1);
    });

    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(2, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let floor = no_constraints_with_floor(6000);
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [23u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                floor,
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
    });
}

#[test]
fn min_reputation_above_the_bps_ceiling_is_caller_error() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        let mut bad = no_constraints();
        bad.min_reputation_bps = 10_001;
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [30u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                bad,
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::InvalidMinReputationBps
        );
    });
}

#[test]
fn the_rollback_flag_gates_scheduling_and_root_controls_it() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        // Default OFF (ADR-038 §8: the off-chain scheduler stays operable).
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [40u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                no_constraints(),
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::OnChainSchedulingDisabled
        );
        // A non-root account cannot flip the flag.
        assert_noop!(
            Scheduling::set_on_chain_scheduling(RuntimeOrigin::signed(42), true),
            DispatchError::BadOrigin
        );
        // Root flips it on; scheduling works.
        enable_scheduling();
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [40u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        // And back off again.
        assert_ok!(Scheduling::set_on_chain_scheduling(
            RuntimeOrigin::root(),
            false
        ));
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [41u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                no_constraints(),
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::OnChainSchedulingDisabled
        );
    });
}

#[test]
fn any_signed_caller_gets_the_identical_decision() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(
            1,
            (4000, 4096, 512),
            (8000, 4096, 512),
            b"",
            false,
            Some([700; 5]),
        );
        // Two different callers, two different workloads, identical
        // requirements: the chain -- not the caller -- picks the provider.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(11),
            [50u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(22),
            [51u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&[50u8; 32]).1, 1);
        assert_eq!(last_scheduled(&[51u8; 32]).1, 1);
        // The caller is recorded as the lease's consumer, not the decider.
        assert_eq!(
            STATE
                .with(|s| s.borrow().leases[&last_scheduled(&[50u8; 32]).0])
                .0,
            11
        );
    });
}

#[test]
fn profile_weights_change_the_winner() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        // Provider 1: strong compute reputation, weak storage.
        // Provider 2: the inverse. Under the COMPUTE profile 1 wins; under
        // STORAGE 2 wins -- the profile selector (the extrinsic's u8) is
        // doing real work.
        seed_provider(
            1,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([900, 100, 500, 500, 500]),
        );
        seed_provider(
            2,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([100, 900, 500, 500, 500]),
        );
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [60u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&[60u8; 32]).1, 1);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [61u8; 32],
            PROFILE_STORAGE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&[61u8; 32]).1, 2);
        // An unknown profile value falls back (rank.go's convention), never
        // an error.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [62u8; 32],
            99,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
    });
}

#[test]
fn abandon_releases_capacity_only_after_timeout_and_unconfirmed() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [70u8; 32];
        System::set_block_number(5);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;
        assert_eq!(committed(1), (1000, 100, 10));

        // Before the timeout: refused.
        System::set_block_number(14); // 5 + DeploymentTimeout(10) = 15 is the first eligible block
        assert_noop!(
            Scheduling::abandon_unstarted_lease(RuntimeOrigin::signed(7), lease_id),
            pallet_scheduling::Error::<Test>::DeploymentTimeoutNotElapsed
        );

        // After the timeout, unconfirmed: permissionless abandon releases.
        System::set_block_number(15);
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(7),
            lease_id
        ));
        assert_eq!(committed(1), (0, 0, 0), "the reservation is released");
        assert!(Scheduling::scheduled_lease(lease_id).is_none());
        // One-shot: a second abandon finds no record.
        assert_noop!(
            Scheduling::abandon_unstarted_lease(RuntimeOrigin::signed(7), lease_id),
            pallet_scheduling::Error::<Test>::UnknownLease
        );
        // The forward idempotency index is permanent (scheduled exactly once).
        assert_eq!(
            Scheduling::scheduled_workload(hash).map(|w| w.lease_id),
            Some(lease_id)
        );
    });
}

/// A lease that ended without ever being confirmed already gave its capacity
/// back through pallet-lease's terminal hook. Abandoning it afterwards only
/// removes the record: the provider's other commitments stay.
#[test]
fn abandoning_an_ended_lease_does_not_release_its_capacity_again() {
    for ended in [
        pallet_openinfra_lease::LeaseState::Completed,
        pallet_openinfra_lease::LeaseState::Expired,
    ] {
        reset_fakes();
        new_test_ext().execute_with(|| {
            System::set_block_number(1);
            enable_scheduling();
            seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
            System::set_block_number(5);
            for hash in [[72u8; 32], [73u8; 32]] {
                assert_ok!(Scheduling::schedule_workload(
                    RuntimeOrigin::signed(42),
                    hash,
                    PROFILE_COMPUTE_INTENSIVE,
                    req(1000, 100, 10),
                    no_constraints(),
                    100,
                    SPEC_VERSION_V1,
                    BoundedDelivery::default(),
                ));
            }
            let lease_id = Scheduling::scheduled_workload([72u8; 32]).unwrap().lease_id;
            // What the terminal hook does with this lease's reservation.
            set_lease_state(lease_id, ended);
            FakeLedger::release(&1, 1000, 100, 10);
            assert_eq!(committed(1), (1000, 100, 10), "the other lease's");

            System::set_block_number(15);
            assert_ok!(Scheduling::abandon_unstarted_lease(
                RuntimeOrigin::signed(7),
                lease_id
            ));
            assert_eq!(committed(1), (1000, 100, 10), "nothing released twice");
            assert!(Scheduling::scheduled_lease(lease_id).is_none());
        });
    }
}

/// ADR-045 Amendment 13: a lease its provider started is the provider's to give
/// up, and it ends. A disputed one stays as it is.
#[test]
fn only_the_provider_gives_up_a_started_lease_and_it_ends() {
    use pallet_openinfra_lease::LeaseState;
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        System::set_block_number(5);
        for hash in [[74u8; 32], [75u8; 32]] {
            assert_ok!(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                hash,
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 100, 10),
                no_constraints(),
                100,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            ));
        }
        let started = Scheduling::scheduled_workload([74u8; 32]).unwrap().lease_id;
        let disputed = Scheduling::scheduled_workload([75u8; 32]).unwrap().lease_id;
        set_lease_state(started, LeaseState::Active);
        set_lease_state(disputed, LeaseState::Disputed);
        System::set_block_number(15);

        for other in [7, 42] {
            assert_noop!(
                Scheduling::abandon_unstarted_lease(RuntimeOrigin::signed(other), started),
                pallet_scheduling::Error::<Test>::NotTheScheduledProvider
            );
        }
        for anyone in [1, 7, 42] {
            assert_noop!(
                Scheduling::abandon_unstarted_lease(RuntimeOrigin::signed(anyone), disputed),
                pallet_scheduling::Error::<Test>::LeaseDisputed
            );
        }
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(1),
            started
        ));
        assert_eq!(
            STATE.with(|s| s.borrow().given_up_leases.clone()),
            vec![started]
        );
        assert!(Scheduling::scheduled_lease(started).is_none());
        assert!(Scheduling::scheduled_lease(disputed).is_some());
    });
}

/// ADR-038 Amendment 3: a provider keeps its place in the list while it is
/// active with an offer, even one smaller than what its leases hold. It is a
/// candidate again as soon as it has room.
#[test]
fn an_offer_below_what_is_reserved_keeps_the_place_in_the_list() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        FakeLedger::reserve(&1, 3000, 100, 10).unwrap();
        STATE.with(|s| s.borrow_mut().candidates.get_mut(&1).unwrap().2 = 2000);
        assert!(FakeCandidate::candidate_info(&1).is_none());
        assert_ok!(Scheduling::on_eligibility_changed(&1));
        assert_eq!(Scheduling::schedulable_providers().to_vec(), vec![1]);

        FakeLedger::release(&1, 3000, 100, 10);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [76u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(committed(1), (1000, 100, 10));

        STATE.with(|s| s.borrow_mut().offers.remove(&1));
        assert_ok!(Scheduling::on_eligibility_changed(&1));
        assert!(Scheduling::schedulable_providers().is_empty());
    });
}

#[test]
fn a_confirmed_deployment_is_never_abandonable() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [71u8; 32];
        System::set_block_number(5);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;

        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Active);

        // confirm_deployed is root-gated (a signed caller cannot fake it).
        assert_noop!(
            Scheduling::confirm_deployed(RuntimeOrigin::signed(42), lease_id),
            DispatchError::BadOrigin
        );
        // Unknown leases are rejected even for root.
        assert_noop!(
            Scheduling::confirm_deployed(RuntimeOrigin::root(), 999),
            pallet_scheduling::Error::<Test>::UnknownLease
        );
        assert_ok!(Scheduling::confirm_deployed(
            RuntimeOrigin::root(),
            lease_id
        ));
        // Idempotent re-confirm (same convention as the stacked ADR-044 §2
        // provider-signed path): an already-confirmed lease is an Ok no-op
        // -- the marker keeps the FIRST confirmation's block, no second
        // event. Re-confirming at a later block must not overwrite it.
        System::set_block_number(50);
        assert_ok!(Scheduling::confirm_deployed(
            RuntimeOrigin::root(),
            lease_id
        ));
        assert_eq!(
            Scheduling::deploy_confirmation(lease_id),
            5,
            "the marker keeps the FIRST confirmation's block (5), not the re-confirm's 50"
        );
        let confirm_events = System::events()
            .into_iter()
            .filter(|e| {
                matches!(
                    e.event,
                    RuntimeEvent::Scheduling(pallet_scheduling::Event::DeployConfirmed { .. })
                )
            })
            .count();
        assert_eq!(confirm_events, 1, "the re-confirm emits no second event");
        System::set_block_number(100);
        assert_noop!(
            Scheduling::abandon_unstarted_lease(RuntimeOrigin::signed(7), lease_id),
            pallet_scheduling::Error::<Test>::AlreadyDeployConfirmed
        );
        assert_eq!(committed(1), (1000, 100, 10), "capacity stays committed");
    });
}

#[test]
fn the_bounded_mirror_tracks_eligibility_and_fails_loudly_at_the_bound() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        // MaxSchedulableProviders = 4 in this mock.
        for id in 1..=4 {
            seed_provider(id, (1000, 1024, 64), (1000, 1024, 64), b"", false, None);
        }
        assert_eq!(Scheduling::schedulable_providers().len(), 4);
        // A fifth eligible provider cannot be admitted silently.
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            st.active.insert(5);
            st.offers.insert(5, (1000, 1024, 64));
            st.candidates.insert(5, (vec![], false, 1000, 1024, 64));
        });
        assert_noop!(
            Scheduling::on_eligibility_changed(&5),
            pallet_scheduling::Error::<Test>::TooManySchedulableProviders
        );
        assert_eq!(Scheduling::schedulable_providers().len(), 4);

        // Idempotent re-notification of an existing member.
        assert_ok!(Scheduling::on_eligibility_changed(&1));
        assert_eq!(Scheduling::schedulable_providers().len(), 4);

        // Losing eligibility (offer removed or status suspended) removes.
        STATE.with(|s| {
            s.borrow_mut().offers.remove(&2);
        });
        assert_ok!(Scheduling::on_eligibility_changed(&2));
        assert_eq!(Scheduling::schedulable_providers().len(), 3);
        assert!(!Scheduling::schedulable_providers().contains(&2));

        // A recordless provider (no reputation) is still schedulable --
        // the mirror tracks eligibility, not reputation.
        seed_provider(6, (1000, 1024, 64), (1000, 1024, 64), b"", false, None);
        assert!(Scheduling::schedulable_providers().contains(&6));
    });
}

#[test]
fn a_standing_offer_alone_never_makes_a_provider_schedulable() {
    // ADR-049 §2 (issue #337): no actor withdraws an offer automatically any
    // more, so the offer alone must carry no scheduling power. A provider that
    // loses Active status (suspended, slashed below its bond) keeps its
    // Offers entry and, until the mirror is recomputed, a stale
    // SchedulableProviders slot -- scoring re-checks Active status, so it is
    // never chosen, and the mirror drops it on the next eligibility change.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (1000, 1024, 64), (1000, 1024, 64), b"", false, None);
        // The provider stops being Active; its offer (and the stale mirror
        // entry) stay exactly as they were.
        STATE.with(|s| {
            s.borrow_mut().active.remove(&1);
        });
        assert!(Scheduling::schedulable_providers().contains(&1));
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [81u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 1024, 64),
                no_constraints(),
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
        // The status change's notification removes the slot.
        assert_ok!(Scheduling::on_eligibility_changed(&1));
        assert!(!Scheduling::schedulable_providers().contains(&1));
    });
}

#[test]
fn zero_requirements_are_always_satisfied_and_never_exclude() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (0, 0, 0), (0, 0, 0), b"", false, None);
        // rank.go: a zero requirement is satisfied by anything, scoring
        // full marks (fitBps's required<=0 path) -- resource fit 10_000,
        // and the recordless provider scores the DEFAULT vector (500 in
        // every dimension): COMPUTE profile weighted_rep =
        // (5000*500+500*500+500*500+3000*500+1000*500)/1000 = 5000;
        // total = (10000*6000 + 5000*4000)/10000 = 8000.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [80u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(0, 0, 0),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&[80u8; 32]).2, 8000);
    });
}

#[test]
fn an_unknown_profile_scores_with_the_fallback_row_which_can_flip_the_winner() {
    // The fallback (index 0) row must do real work, not merely "return
    // Ok": P2 (compute reputation) wins under COMPUTE; P1 (availability
    // reputation) wins under an unknown profile value, because the
    // fallback row weights availability more heavily. Hand-computed, both
    // providers fit (fit clamps to 10_000):
    //   COMPUTE:  P2 wr=5000 -> total 8000 ; P1 wr=3000 -> total 7200
    //   fallback: P1 wr=2500 -> total 6250 ; P2 wr=2000 -> total 6000
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(
            1,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([0, 0, 0, 1000, 0]),
        );
        seed_provider(
            2,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([1000, 0, 0, 0, 0]),
        );
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [93u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let (_, winner, total) = last_scheduled(&[93u8; 32]);
        assert_eq!(
            winner, 2,
            "COMPUTE profile favors the compute-reputation provider"
        );
        assert_eq!(total, 8000);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [94u8; 32],
            99, // unknown profile -> rank.go's fallbackWeights row
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let (_, winner, total) = last_scheduled(&[94u8; 32]);
        assert_eq!(
            winner, 1,
            "the fallback row flips the winner: availability-weighted, P1 outscores P2"
        );
        assert_eq!(total, 6250);
    });
}

#[test]
fn zero_duration_is_rejected_by_the_lease_seam_and_the_pallet_commits_nothing() {
    // pallet-lease rejects a zero-duration lease (its ZeroDuration
    // error); the failed dispatch must leave the pallet's own state
    // untouched -- the lease-seam Err propagates through schedule_workload's
    // `?` and the whole dispatch fails.
    //
    // Ordering note: reserve runs BEFORE create_lease, so the rejection
    // happens with the reservation already made. On the real runtime that
    // reservation lives in Committed storage and reverts with the failed
    // dispatch (verified in the runtime's E2E zero-duration step, where
    // Committed is real storage); this mock's ledger is thread-local state
    // that no storage overlay reverts, so this test pins the pallet-side
    // half of the atomicity guarantee: loud failure, no record, no event,
    // and the lease-id cursor unmoved.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [92u8; 32];
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                hash,
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                no_constraints(),
                0, // duration -> the lease seam rejects ZeroDuration
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            DispatchError::Other("zero duration")
        );
        assert!(Scheduling::scheduled_workload(hash).is_none());
        assert_eq!(Scheduling::next_lease_id(), 0, "the cursor did not move");
        let events = System::events()
            .into_iter()
            .filter(|e| {
                matches!(
                    e.event,
                    RuntimeEvent::Scheduling(pallet_scheduling::Event::WorkloadScheduled { .. })
                )
            })
            .count();
        assert_eq!(events, 0, "a failed dispatch emits no event");
    });
}

#[test]
fn a_release_is_verified_by_a_workload_that_only_fits_because_of_it() {
    // ADR-038 "Tests required" #5's exact form: the release is verified by
    // a subsequent schedule_workload for a workload that now fits ONLY if
    // the abandoned capacity was actually released -- not by reading the
    // ledger directly (the sibling abandon test does that).
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        // One provider, one offer; the first workload takes ALL of it.
        seed_provider(1, (1000, 100, 10), (1000, 100, 10), b"", false, None);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [90u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        // While it holds the reservation, an identical-demand workload has
        // no eligible provider.
        let blocked = [91u8; 32];
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                blocked,
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 100, 10),
                no_constraints(),
                100,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
        // The DEPLOYING dispatch fails every attempt; MarkFailed calls
        // abandon_unstarted_lease once the timeout window has elapsed.
        let lease_id = Scheduling::scheduled_workload([90u8; 32]).unwrap().lease_id;
        System::set_block_number(11); // scheduled at 1 + DeploymentTimeout(10)
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(7),
            lease_id
        ));
        // THE verification the ADR names: the same workload now schedules --
        // it fits only if the abandoned reservation was actually released.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            blocked,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(
            last_scheduled(&blocked).1,
            1,
            "the released provider is the only candidate"
        );
    });
}

// --- ADR-044 §2: the provider-signed confirmation path -------------------

/// Schedules one workload on the seeded provider-1 and returns its lease
/// id; shared setup for the confirm_deployed_by_provider tests below.
fn schedule_for_provider_1(hash: &[u8; 32]) -> u64 {
    enable_scheduling();
    System::set_block_number(5);
    assert_ok!(Scheduling::schedule_workload(
        RuntimeOrigin::signed(42),
        *hash,
        PROFILE_COMPUTE_INTENSIVE,
        req(1000, 100, 10),
        no_constraints(),
        100,
        SPEC_VERSION_V1,
        BoundedDelivery::default(),
    ));
    let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;
    // The provider has activated the lease, as it does before confirming.
    set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Active);
    lease_id
}

#[test]
fn the_scheduled_provider_can_confirm_its_own_deployment() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [90u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        assert_eq!(Scheduling::scheduled_lease(lease_id).unwrap().provider, 1);

        // The provider itself (account 1 won the decision) reports its
        // own deployment at block 7.
        System::set_block_number(7);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));

        // The SAME marker confirm_deployed writes, at this block...
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 7);
        // ...and the SAME event, exactly once.
        assert_eq!(deploy_confirmed_events(), vec![(lease_id, 7)]);
        // The scheduling record is untouched: confirmation is a marker,
        // not a transition of the record; capacity stays committed.
        let record = Scheduling::scheduled_lease(lease_id).expect("record intact");
        assert_eq!(record.provider, 1);
        assert_eq!(record.cpu, 1000);
        assert_eq!(committed(1), (1000, 100, 10));
    });
}

#[test]
fn only_the_scheduled_provider_may_confirm() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        // A second Active provider -- eligible, but not THIS lease's.
        seed_provider(2, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [91u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        assert_eq!(Scheduling::scheduled_lease(lease_id).unwrap().provider, 1);

        // The consumer, a random account, AND the other Active provider
        // are all refused with the dedicated error...
        for caller in [42u64, 7, 2] {
            assert_noop!(
                Scheduling::confirm_deployed_by_provider(RuntimeOrigin::signed(caller), lease_id),
                pallet_scheduling::Error::<Test>::NotTheScheduledProvider
            );
        }
        // ...and NOTHING is written on refusal: no marker, no event.
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 0);
        assert!(deploy_confirmed_events().is_empty());
    });
}

#[test]
fn a_repeated_provider_confirmation_is_an_idempotent_noop() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [92u8; 32];
        let lease_id = schedule_for_provider_1(&hash);

        System::set_block_number(7);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        // A retry at a later block (lost response, Agent restart): Ok,
        // no second event, and the marker keeps the FIRST confirmation's
        // block -- ADR-044 §2's idempotency, §6's restart safety.
        System::set_block_number(20);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 7);
        assert_eq!(deploy_confirmed_events(), vec![(lease_id, 7)]);
    });
}

#[test]
fn provider_confirmation_on_an_unknown_lease_is_rejected() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        assert_noop!(
            Scheduling::confirm_deployed_by_provider(RuntimeOrigin::signed(1), 999),
            pallet_scheduling::Error::<Test>::UnknownLease
        );
        assert_eq!(Scheduling::deploy_confirmation(999), 0);
        assert!(deploy_confirmed_events().is_empty());
    });
}

#[test]
fn the_root_relayer_path_still_works_alongside_the_provider_path() {
    // Non-regression (ADR-044 §2 keeps confirm_deployed for one release):
    // the root-gated writer is unchanged by the provider's addition.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [93u8; 32];
        let lease_id = schedule_for_provider_1(&hash);

        // Still root-gated: a signed caller cannot fake the relayer.
        assert_noop!(
            Scheduling::confirm_deployed(RuntimeOrigin::signed(1), lease_id),
            DispatchError::BadOrigin
        );
        System::set_block_number(9);
        assert_ok!(Scheduling::confirm_deployed(
            RuntimeOrigin::root(),
            lease_id
        ));
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 9);
        assert_eq!(deploy_confirmed_events(), vec![(lease_id, 9)]);

        // And the provider's idempotent no-op sees the root-written
        // marker: two writers, one marker, one event.
        System::set_block_number(12);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 9);
        assert_eq!(deploy_confirmed_events(), vec![(lease_id, 9)]);
    });
}

#[test]
fn a_provider_confirmed_deployment_is_never_abandonable() {
    // Non-regression: the provider-signed marker blocks abandonment
    // exactly like the relayer's does (ADR-038 §2's precondition).
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [94u8; 32];
        let lease_id = schedule_for_provider_1(&hash);

        System::set_block_number(6);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        // Past the abandon window (DeploymentTimeout = 10 from block 5):
        // still refused, capacity still committed.
        System::set_block_number(100);
        assert_noop!(
            Scheduling::abandon_unstarted_lease(RuntimeOrigin::signed(7), lease_id),
            pallet_scheduling::Error::<Test>::AlreadyDeployConfirmed
        );
        assert_eq!(committed(1), (1000, 100, 10), "capacity stays committed");
    });
}

// --- OQ6: the confirmation gate (issue #228 Phase A follow-up) -----------

/// Moves a scheduled lease's state in the fake -- the OQ6 gate's input.
fn set_lease_state(lease_id: u64, state: pallet_openinfra_lease::LeaseState) {
    STATE.with(|s| {
        s.borrow_mut().lease_states.insert(lease_id, state);
    });
}

#[test]
fn a_lease_that_never_started_is_refused_by_both_writers_and_stays_abandonable() {
    // Only a started lease is confirmable; an unstarted one keeps its
    // abandonment path.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [95u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Created);

        assert_noop!(
            Scheduling::confirm_deployed_by_provider(RuntimeOrigin::signed(1), lease_id),
            pallet_scheduling::Error::<Test>::LeaseNotStarted
        );
        assert_noop!(
            Scheduling::confirm_deployed(RuntimeOrigin::root(), lease_id),
            pallet_scheduling::Error::<Test>::LeaseNotStarted
        );
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 0);

        // Past the window it is released, and closed for activation.
        System::set_block_number(100);
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(7),
            lease_id
        ));
        assert_eq!(committed(1), (0, 0, 0));
        assert_eq!(
            STATE.with(|s| s.borrow().closed_leases.clone()),
            vec![(
                lease_id,
                pallet_openinfra_lease::EndReason::AbandonedBeforeStart
            )]
        );
    });
}

#[test]
fn a_disputed_lease_stays_confirmable() {
    // OQ6's decision, pinned: Disputed is NOT terminal -- pallet-lease's
    // only exit from it is Completed -- so a confirmation written during
    // a dispute still precedes the terminal block (ADR-047 §4's duration
    // stays well-defined), and Amendment 1's payment conditions -- not
    // the marker -- are what gate a disputed lease's settlement.
    // Refusing here would hand any LeaseOrigin holder a permanent
    // reward-denial vector (Error::LeaseTerminalOrExpired's doc).
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [96u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Disputed);

        System::set_block_number(7);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 7);
    });
}

#[test]
fn a_completed_lease_is_refused_by_both_writers() {
    // OQ6's core refusal, on BOTH marker writers: the gate guards the
    // write, and both writers share it.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [97u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Completed);

        assert_noop!(
            Scheduling::confirm_deployed_by_provider(RuntimeOrigin::signed(1), lease_id),
            pallet_scheduling::Error::<Test>::LeaseTerminalOrExpired
        );
        assert_noop!(
            Scheduling::confirm_deployed(RuntimeOrigin::root(), lease_id),
            pallet_scheduling::Error::<Test>::LeaseTerminalOrExpired
        );
        // Nothing written on refusal: no marker, no event.
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 0);
        assert!(deploy_confirmed_events().is_empty());
    });
}

#[test]
fn an_expired_lease_is_refused_by_both_writers() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [98u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Expired);

        assert_noop!(
            Scheduling::confirm_deployed_by_provider(RuntimeOrigin::signed(1), lease_id),
            pallet_scheduling::Error::<Test>::LeaseTerminalOrExpired
        );
        assert_noop!(
            Scheduling::confirm_deployed(RuntimeOrigin::root(), lease_id),
            pallet_scheduling::Error::<Test>::LeaseTerminalOrExpired
        );
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 0);
        assert!(deploy_confirmed_events().is_empty());
    });
}

#[test]
fn a_scheduling_record_without_a_lease_record_fails_closed() {
    // The gate's absence case: the seam reports None (no lease record),
    // which in production cannot arise (schedule_workload creates both
    // records atomically; pallet-lease never removes a lease) -- but a
    // corrupted state must not write the marker.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [99u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        // Corrupt the fake: drop the lease record entirely, keeping the
        // scheduling record -- the inconsistency the gate must refuse.
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            st.leases.remove(&lease_id);
            st.lease_states.remove(&lease_id);
        });

        assert_noop!(
            Scheduling::confirm_deployed_by_provider(RuntimeOrigin::signed(1), lease_id),
            pallet_scheduling::Error::<Test>::LeaseTerminalOrExpired
        );
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 0);
        assert!(deploy_confirmed_events().is_empty());
    });
}

#[test]
fn a_replay_after_terminalization_stays_an_idempotent_noop() {
    // The ordering pin: the idempotency check runs BEFORE the gate. A
    // retry that arrives after the lease terminalized (confirm landed,
    // response lost, lease expired in between) must still be Ok -- the
    // call writes nothing, so the gate (which guards the WRITE) must not
    // error. This is ADR-044 §6's restart safety and the same replay
    // convention #250 settled for confirm_deployed.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [100u8; 32];
        let lease_id = schedule_for_provider_1(&hash);

        System::set_block_number(7);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        // The lease terminalizes AFTER a valid confirmation...
        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Completed);
        // ...and the Agent's late retry is still the idempotent no-op.
        System::set_block_number(20);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        assert_ok!(Scheduling::confirm_deployed(
            RuntimeOrigin::root(),
            lease_id
        ));
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 7);
        assert_eq!(deploy_confirmed_events(), vec![(lease_id, 7)]);
    });
}

// --- ADR-047 §4: the terminal-block registration entry -------------------

#[test]
fn the_terminal_block_entry_writes_once_and_keeps_the_first_block() {
    // ADR-047 §4's "the lease records that block; a small storage
    // addition": record_terminal_lease_block is the registration seam
    // issue #252's hook (pallet-lease's update_lease_state) will call.
    // Idempotent, first-write-wins -- a hook re-fire after a partial
    // failure must not move the recorded block.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [101u8; 32];
        let lease_id = schedule_for_provider_1(&hash);

        assert!(Scheduling::terminal_lease_block(lease_id).is_none());
        assert_ok!(Scheduling::record_terminal_lease_block(lease_id, 42));
        assert_eq!(Scheduling::terminal_lease_block(lease_id), Some(42));
        // A re-fire (a different block) keeps the FIRST record...
        assert_ok!(Scheduling::record_terminal_lease_block(lease_id, 99));
        assert_eq!(Scheduling::terminal_lease_block(lease_id), Some(42));
        // ...and entries are per-lease.
        assert_ok!(Scheduling::record_terminal_lease_block(lease_id + 1, 7));
        assert_eq!(Scheduling::terminal_lease_block(lease_id + 1), Some(7));
        assert_eq!(Scheduling::terminal_lease_block(lease_id), Some(42));
    });
}

// --- ADR-045 §2/§3 (issue #229 slice 1): tenant-signed v2 path ------------

#[test]
fn a_v2_workload_is_refused_when_no_candidate_has_an_encryption_key() {
    // ADR-045 §3: "A provider without an encryption key is not eligible
    // for tenant-signed (v2) workloads; the custodial v1 path is
    // unaffected." Both halves, one setup: the SAME key-less provider
    // refuses a v2 request (NoEligibleProvider -- the scan excludes it,
    // nothing committed) and accepts a v1 one.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        // No seed_encryption_key(1): the provider is v1-only.

        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [110u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 100, 10),
                no_constraints(),
                100,
                SPEC_VERSION_V2,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
        // The refusal committed nothing (the scan found no candidate --
        // no reservation, no lease, no idempotency entry).
        assert!(Scheduling::scheduled_workload([110u8; 32]).is_none());

        // The custodial v1 path is unaffected by the missing key.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [111u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert!(Scheduling::scheduled_workload([111u8; 32]).is_some());
    });
}

#[test]
fn a_v2_workload_selects_the_provider_that_published_its_key() {
    // The key gate is a HARD exclusion, not a scoring preference: the
    // key-less provider wins on score (higher reputation) for v1, but a
    // v2 request skips it entirely and lands on the keyed provider --
    // even when that provider scores lower.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        // Provider 1: high reputation, NO key. Provider 2: default
        // reputation, key published.
        seed_provider(
            1,
            (4000, 4096, 512),
            (4000, 4096, 512),
            b"",
            false,
            Some([900; 5]),
        );
        seed_provider(2, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        seed_encryption_key(2);

        // v1 (custodial): the higher-reputation provider 1 wins.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [120u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(
            Scheduling::scheduled_lease(
                Scheduling::scheduled_workload([120u8; 32])
                    .unwrap()
                    .lease_id
            )
            .unwrap()
            .provider,
            1,
            "v1 scores purely: the key-less provider wins on reputation"
        );

        // v2 (tenant-signed): provider 1 is excluded (no key); the
        // decision lands on the keyed provider 2.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(43),
            [121u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V2,
            BoundedDelivery::default(),
        ));
        assert_eq!(
            Scheduling::scheduled_lease(
                Scheduling::scheduled_workload([121u8; 32])
                    .unwrap()
                    .lease_id
            )
            .unwrap()
            .provider,
            2,
            "v2 excludes the key-less provider regardless of score"
        );
    });
}

#[test]
fn an_unknown_spec_version_is_refused_fail_closed() {
    // The declared version selects the eligibility rule; an undeclared
    // one is caller error (InvalidSpecVersion), never a silently
    // downgraded path -- unlike the `profile` argument's rank.go
    // fallback row, eligibility is a safety property.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        seed_encryption_key(1);

        for bad in [0u8, 3, 255] {
            let mut hash = [0u8; 32];
            hash[0] = bad;
            assert_noop!(
                outcome(Scheduling::schedule_workload(
                    RuntimeOrigin::signed(42),
                    hash,
                    PROFILE_COMPUTE_INTENSIVE,
                    req(1000, 100, 10),
                    no_constraints(),
                    100,
                    bad,
                    BoundedDelivery::default(),
                )),
                pallet_scheduling::Error::<Test>::InvalidSpecVersion
            );
        }
        // The refusals committed nothing.
        assert!(Scheduling::schedulable_providers().contains(&1));
        // Both declared versions are accepted (the v2 one schedules).
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [140u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V2,
            BoundedDelivery::default(),
        ));
    });
}

// --- ADR-045 §4 (issue #229 slice 2): the bounded delivery argument --------
//
// schedule_workload's `delivery` argument: up to MAX_DELIVERY_LOCATORS
// mailbox locators of MAX_DELIVERY_LOCATOR_LEN bytes each, stored per
// lease in DeliveryLocators, absent for the empty (custodial v1) shape.
// The terminal-removal side (the #252 hook's third effect) is the
// runtime's end-to-end test's job -- these tests cover the scheduling
// side: the store, the bound, the event, the replay contract, and the
// abandonment removal + the idempotent clearing entry.

/// The delivery shape helper: one locator per seed byte, each filled
/// with the seed -- deterministic, distinct per locator, at the bound.
fn delivery(locator_seeds: &[u8]) -> BoundedDelivery {
    let mut locators: Vec<[u8; MAX_DELIVERY_LOCATOR_LEN]> = Vec::new();
    for seed in locator_seeds {
        locators.push([*seed; MAX_DELIVERY_LOCATOR_LEN]);
    }
    BoundedDelivery::try_from(locators).expect("within the ADR-045 §4 bound")
}

/// The WorkloadScheduled event's delivery field, for the hash given.
fn scheduled_delivery(workload_hash: &[u8; 32]) -> BoundedDelivery {
    System::events()
        .into_iter()
        .rev()
        .find_map(|e| match e.event {
            RuntimeEvent::Scheduling(pallet_scheduling::Event::WorkloadScheduled {
                workload_id_hash,
                delivery,
                ..
            }) if &workload_id_hash == workload_hash => Some(delivery),
            _ => None,
        })
        .expect("a WorkloadScheduled event")
}

#[test]
fn an_empty_delivery_is_the_v1_shape_and_writes_no_locator() {
    // The custodial v1 path has no mailbox: the EMPTY argument is the
    // "no delivery" value, and it writes NOTHING -- the v1 path's
    // storage footprint is byte-identical to before the argument
    // existed. The event still carries the (empty) delivery, so the
    // decision stays self-describing.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);

        let mut hash = [0u8; 32];
        hash[0] = 0xF1;
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;
        assert_eq!(
            Scheduling::delivery_locators(lease_id),
            None,
            "the empty argument stores no locator entry"
        );
        // The decision itself is untouched by the argument's emptiness.
        assert!(Scheduling::scheduled_lease(lease_id).is_some());
        assert_eq!(
            scheduled_delivery(&hash),
            BoundedDelivery::default(),
            "the event carries the empty delivery"
        );
    });
}

#[test]
fn delivery_locators_are_stored_per_lease_and_the_event_carries_them() {
    // One locator and two locators both store; each lease's entry is its
    // own (keyed by lease id), and the WorkloadScheduled event carries
    // the argument as submitted (bounded, public-endpoint-only --
    // ADR-012 §3's one-way rule keeps the CONTENT out of anyone's
    // personal-data class; the chain validates no content beyond the
    // bound).
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);

        let mut one = [0u8; 32];
        one[0] = 0xF2;
        let one_locator = delivery(&[0xA1]);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            one,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            one_locator.clone(),
        ));
        let lease_one = Scheduling::scheduled_workload(one).unwrap().lease_id;
        assert_eq!(
            Scheduling::delivery_locators(lease_one),
            Some(one_locator.clone()),
            "one locator stores as submitted"
        );
        assert_eq!(scheduled_delivery(&one), one_locator);

        let mut two = [0u8; 32];
        two[0] = 0xF3;
        let two_locators = delivery(&[0xA1, 0xB2]);
        // v2 + delivery: the argument is ORTHOGONAL to the commitment
        // version (ADR-045 §4 ties delivery to the mailbox channel, not
        // to the version) -- the v2 request carries the key gate as
        // usual, and the locators store like any other.
        seed_encryption_key(1);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            two,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V2,
            two_locators.clone(),
        ));
        let lease_two = Scheduling::scheduled_workload(two).unwrap().lease_id;
        assert_eq!(
            Scheduling::delivery_locators(lease_two),
            Some(two_locators.clone()),
            "two locators (the bound) store as submitted"
        );
        assert_ne!(lease_one, lease_two, "each lease keys its own entry");
        assert_eq!(
            Scheduling::delivery_locators(lease_one),
            Some(delivery(&[0xA1])),
            "the first lease's entry is untouched by the second"
        );
    });
}

#[test]
fn the_delivery_bound_is_enforced_at_construction_and_on_the_wire() {
    // ADR-045 §4's bound, both ends:
    //
    // - The locator COUNT (at most 2) is BoundedVec's: a third locator
    //   cannot be constructed (try_from fails) and a wire-level
    //   three-locator argument fails SCALE decoding BEFORE dispatch --
    //   so there is no dispatchable error for it, the same convention
    //   every bounded call argument in the repo uses.
    // - The locator LENGTH (128 bytes) is structural: the element is a
    //   fixed [u8; 128], so a locator longer than the bound is
    //   UNREPRESENTABLE -- a 129-byte buffer cannot become a locator at
    //   all (the slice-to-array conversion refuses it), and the chain
    //   never sees an over-length locator. Shorter locators are
    //   zero-padded by the CALLER (the documented convention: the wire
    //   element is exactly 128 bytes).
    use codec::{Decode, Encode};

    // Construction: three locators fail the bound.
    let three: Vec<[u8; MAX_DELIVERY_LOCATOR_LEN]> = vec![[1u8; MAX_DELIVERY_LOCATOR_LEN]; 3];
    assert!(
        BoundedDelivery::try_from(three).is_err(),
        "a third locator fails the construction bound"
    );
    // The bound itself is accepted at exactly two.
    assert!(BoundedDelivery::try_from(vec![
        [1u8; MAX_DELIVERY_LOCATOR_LEN],
        [2u8; MAX_DELIVERY_LOCATOR_LEN],
    ])
    .is_ok());

    // The wire: compact(3) ++ three 128-byte locators fails decoding.
    let mut over = vec![0x0Cu8]; // SCALE compact(3) -- single-byte mode
    for i in 1u8..=3 {
        over.extend_from_slice(&[i; MAX_DELIVERY_LOCATOR_LEN]);
    }
    assert!(
        BoundedDelivery::decode(&mut over.as_slice()).is_err(),
        "a three-locator argument fails SCALE decoding before dispatch"
    );

    // The wire round-trip at the bound: compact(2) ++ two 128-byte
    // locators decodes to exactly what was submitted (257 bytes on the
    // wire -- the shape the Agent's decoder and the Go bridge mirror).
    let at_bound = delivery(&[0xA1, 0xB2]);
    let encoded = at_bound.encode();
    assert_eq!(
        encoded.len(),
        1 + 2 * MAX_DELIVERY_LOCATOR_LEN,
        "compact length prefix + two fixed 128-byte locators"
    );
    assert_eq!(
        BoundedDelivery::decode(&mut encoded.as_slice()).unwrap(),
        at_bound,
        "the wire round-trip is exact"
    );

    // The structural length bound: a 129-byte buffer is not a locator.
    let too_long: Vec<u8> = vec![0u8; MAX_DELIVERY_LOCATOR_LEN + 1];
    assert!(
        <[u8; MAX_DELIVERY_LOCATOR_LEN]>::try_from(too_long).is_err(),
        "an over-length locator is unrepresentable"
    );
}

#[test]
fn a_replay_ignores_a_changed_delivery_argument() {
    // ADR-038 §2's idempotency contract covers the delivery argument
    // like every other argument: a replay by the SAME consumer returns
    // Ok with NO state change -- the FIRST submission's delivery is the
    // one on record, and a different delivery on the replay is ignored
    // (the replay check returns before any argument is read).
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);

        let mut hash = [0u8; 32];
        hash[0] = 0xF4;
        let first = delivery(&[0xA1, 0xB2]);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            first.clone(),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;

        // The replay: same consumer, DIFFERENT delivery (and different
        // everything else that could differ) -- Ok, no state change.
        let events_before = System::events().len();
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            delivery(&[0xC3]),
        ));
        assert_eq!(
            Scheduling::delivery_locators(lease_id),
            Some(first),
            "the first submission's delivery is the one on record"
        );
        assert_eq!(
            System::events().len(),
            events_before,
            "the replay emitted no event"
        );
    });
}

#[test]
fn abandonment_removes_the_delivery_locators_with_the_record() {
    // ADR-045 §4's "removed when the lease ends" covers the
    // scheduling-side end too: an abandoned lease stays Created forever
    // (pallet-lease's transition table has no terminal arm out of
    // Created), so the #252 hook can never fire for it -- abandonment
    // removes the locators together with the scheduling record, or they
    // would be orphaned permanently.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);

        let mut hash = [0u8; 32];
        hash[0] = 0xF5;
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            delivery(&[0xA1, 0xB2]),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;
        assert!(Scheduling::delivery_locators(lease_id).is_some());

        // Past the deployment window, unconfirmed: abandon.
        System::set_block_number(11); // scheduled at 1 + DeploymentTimeout(10)
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(42),
            lease_id
        ));
        assert!(Scheduling::scheduled_lease(lease_id).is_none());
        assert_eq!(
            Scheduling::delivery_locators(lease_id),
            None,
            "abandonment removed the delivery locators with the record"
        );
    });
}

#[test]
fn the_clear_entry_is_idempotent_and_inert_without_a_record() {
    // The hook-facing entry (the runtime bridge calls it at every
    // terminal transition): an unconditional idempotent removal. A lease
    // that never scheduled, one that scheduled without delivery (the v1
    // shape), and a re-fire after the removal are all no-ops -- never
    // errors, never panics.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);

        // Inert without a record.
        Scheduling::clear_delivery_locators(9999);

        // A lease scheduled WITHOUT delivery (the v1 shape): the entry
        // is inert for it -- and stays inert for the rest of the test.
        let mut v1_hash = [0u8; 32];
        v1_hash[0] = 0xF6;
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            v1_hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let v1_lease = Scheduling::scheduled_workload(v1_hash).unwrap().lease_id;
        Scheduling::clear_delivery_locators(v1_lease);
        assert!(Scheduling::scheduled_lease(v1_lease).is_some());

        // A lease WITH locators: removes them, and the re-fire is inert.
        let mut hash = [0u8; 32];
        hash[0] = 0xF7;
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            delivery(&[0xA1]),
        ));
        let with_locators = Scheduling::scheduled_workload(hash).unwrap().lease_id;
        assert!(Scheduling::delivery_locators(with_locators).is_some());
        Scheduling::clear_delivery_locators(with_locators);
        assert_eq!(Scheduling::delivery_locators(with_locators), None);
        Scheduling::clear_delivery_locators(with_locators); // re-fire: inert
        assert_eq!(Scheduling::delivery_locators(with_locators), None);
    });
}

// --- ADR-045 §2: the spec_hash v2 cross-language golden vectors ------------
//
// The commitment formula is:
//
//   spec_hash = sha256("openinfra-spec-v2\0" || spec_bytes)
//
// where spec_bytes is the EXACT encoded WorkloadSpec the tenant produced
// (no canonical encoding needed -- whoever verifies hashes the bytes it
// received). The chain never computes it: the tenant passes the 32-byte
// result as schedule_workload's workload_id_hash and it flows unchanged
// into the lease's resource_hash. This test pins the FORMULA on the Rust
// side against the committed vectors file, the Go side's
// spec_hash_test.go pins the same bytes against the same file, and the
// v1-domain rows pin the domain separation (a v1 hash can never verify
// as v2, or the reverse).
//
// PROVENANCE / regeneration: the vectors file is GENERATED BY THIS TEST
// (the runtime-side implementation of the formula) and committed; both
// suites independently verify against it. After an intentional change:
//
//   OPENINFRA_REGENERATE_SPEC_HASH_VECTORS=1 cargo test -p pallet-scheduling spec_hash_v2
//
// rewrites the committed file; review the diff and commit it together
// with the Go-side update. CI never sets the variable -- the default mode
// is pure comparison. (Same mechanism as the runtime's golden_fixtures.)
//
// The spec bytes are hand-crafted placeholders until slice 2's
// WorkloadSpec proto lands (protocol/proto is out of this slice's
// surface): the formula-level parity is what slice 1 pins; when
// WorkloadSpec exists, regenerate with real proto-encoded specs -- the
// file format does not change.

/// ADR-045 §2's v2 domain prefix and worker.go's v1 prefix, with their
/// NUL separators -- the exact bytes both languages hash.
const SPEC_V2_DOMAIN: &[u8] = b"openinfra-spec-v2\0";
const RESOURCE_V1_DOMAIN: &[u8] = b"openinfra-resource-v1\0";

/// The vector definitions: (name, spec_bytes). Deterministic,
/// hand-crafted; see the section doc for the WorkloadSpec follow-up.
fn spec_hash_vectors() -> Vec<(&'static str, Vec<u8>)> {
    let mut salted = vec![0xA5u8; 32]; // ADR-045 §2's 32-byte random salt
    salted.extend_from_slice(&[0x0A, 0x1E]); // proto field 1, len 30:
    salted.extend_from_slice(b"docker.io/library/nginx:latest");
    let mut larger = Vec::new();
    for i in 0u16..512 {
        larger.extend_from_slice(&i.to_le_bytes());
    }
    vec![
        ("empty-spec", Vec::new()),
        ("minimal-image-only", {
            let mut b = vec![0x0A, 0x1E];
            b.extend_from_slice(b"docker.io/library/nginx:latest");
            b
        }),
        ("spec-with-32-byte-salt", salted),
        ("larger-spec-1024-bytes", larger),
    ]
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(SPEC_V2_DOMAIN.len() + data.len());
    prefixed.extend_from_slice(SPEC_V2_DOMAIN);
    prefixed.extend_from_slice(data);
    sp_io::hashing::sha2_256(&prefixed)
}

fn sha256_v1(data: &[u8]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(RESOURCE_V1_DOMAIN.len() + data.len());
    prefixed.extend_from_slice(RESOURCE_V1_DOMAIN);
    prefixed.extend_from_slice(data);
    sp_io::hashing::sha2_256(&prefixed)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "odd-length hex in the vectors file"
    );
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("valid hex byte"))
        .collect()
}

/// The committed vectors file: the Go bridge's testdata directory (the
/// cross-tree fixture idiom -- the same shape control-plane's drift test
/// uses to read the runtime source, and the runtime's golden_fixtures to
/// write the Agent's testdata).
fn spec_hash_vectors_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../control-plane/internal/blockchainbridge/testdata/spec-hash-v2.json")
}

#[test]
fn spec_hash_v2_cross_language_vectors() {
    let path = spec_hash_vectors_path();
    let regenerate = std::env::var("OPENINFRA_REGENERATE_SPEC_HASH_VECTORS").is_ok();

    if regenerate {
        // Generation mode: rebuild the file from the definitions above,
        // computing every hash with THIS side's implementation of the
        // formula. The Go test verifies the same bytes independently.
        let mut vectors = Vec::new();
        for (name, spec_bytes) in spec_hash_vectors() {
            vectors.push(serde_json::json!({
                "name": name,
                "spec_bytes_hex": hex_encode(&spec_bytes),
                "spec_hash_v2_hex": hex_encode(&sha256(&spec_bytes)),
                "resource_hash_v1_same_bytes_hex": hex_encode(&sha256_v1(&spec_bytes)),
            }));
        }
        let document = serde_json::json!({
            "description": "ADR-045 §2's spec_hash v2 cross-language golden vectors (issue #229 slice 1). spec_hash = sha256(\"openinfra-spec-v2\\0\" || spec_bytes); spec_bytes is the exact encoded WorkloadSpec the tenant produced. The v1 column hashes the SAME bytes under the v1 domain prefix (worker.go's openinfra-resource-v1 commitment) and exists to pin the domain separation: a v1 hash can never verify as v2, or the reverse. The spec bytes are hand-crafted placeholders until slice 2's WorkloadSpec proto lands -- regenerate with real proto-encoded specs then; the file format does not change. GENERATED BY: OPENINFRA_REGENERATE_SPEC_HASH_VECTORS=1 cargo test -p pallet-scheduling spec_hash_v2 (blockchain/pallets/scheduling/src/tests.rs); verified independently by control-plane/internal/blockchainbridge/spec_hash_test.go.",
            "v2_formula": "sha256(\"openinfra-spec-v2\" || 0x00 || spec_bytes)",
            "v1_formula_cross_check": "sha256(\"openinfra-resource-v1\" || 0x00 || same_bytes)",
            "vectors": vectors,
        });
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&document).expect("serde_json serialization is infallible"),
        )
        .unwrap_or_else(|e| panic!("could not write {}: {e}", path.display()));
        return;
    }

    // Comparison mode (the default; what CI runs): every committed
    // vector must equal THIS side's computation, and the v1 cross-check
    // column must differ from the v2 hash on every row (the domain
    // separation, pinned).
    let contents = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "could not read the committed vectors file {} ({e}) -- it is a committed \
         contract file (generated by this test in regeneration mode); if it is missing, \
         run: OPENINFRA_REGENERATE_SPEC_HASH_VECTORS=1 cargo test -p pallet-scheduling \
         spec_hash_v2 (from blockchain/) and commit the result",
            path.display()
        )
    });
    let document: serde_json::Value =
        serde_json::from_str(&contents).expect("the vectors file is valid JSON");
    let vectors = document["vectors"]
        .as_array()
        .expect("the vectors array is present");
    assert!(
        !vectors.is_empty(),
        "the vectors file must not be empty -- an empty contract verifies nothing"
    );

    // The committed file's vector SET must match the definitions (a
    // definition added without regeneration fails here, loudly).
    let definitions = spec_hash_vectors();
    assert_eq!(
        vectors.len(),
        definitions.len(),
        "the committed vectors file and the test's definitions disagree on \
         the vector count -- regenerate (OPENINFRA_REGENERATE_SPEC_HASH_VECTORS=1)"
    );
    for (entry, (name, spec_bytes)) in vectors.iter().zip(definitions.iter()) {
        assert_eq!(entry["name"].as_str().expect("name"), *name);
        assert_eq!(
            hex_decode(entry["spec_bytes_hex"].as_str().expect("spec_bytes_hex")),
            *spec_bytes,
            "vector {name}: the committed spec bytes differ from the definition"
        );
        let v2 = sha256(spec_bytes);
        assert_eq!(
            hex_encode(&v2),
            entry["spec_hash_v2_hex"]
                .as_str()
                .expect("spec_hash_v2_hex"),
            "vector {name}: the committed v2 hash does not match this side's \
             computation -- the formula drifted on one side"
        );
        let v1 = sha256_v1(spec_bytes);
        assert_eq!(
            hex_encode(&v1),
            entry["resource_hash_v1_same_bytes_hex"]
                .as_str()
                .expect("resource_hash_v1_same_bytes_hex"),
            "vector {name}: the committed v1 cross-check does not match"
        );
        assert_ne!(
            v2, v1,
            "vector {name}: the v1 and v2 domains must never produce the same \
             commitment for the same bytes"
        );
    }
}

// --- ADR-038 §7: the scoring-parity cross-language vectors -------------------
//
// rank.go (the Control Plane's off-chain fallback scheduler) and this
// pallet's score_candidate are two implementations of ONE formula. The
// committed vectors file -- control-plane/internal/scheduler/testdata/
// scoring-parity.json -- is read by BOTH suites: the Go side
// (parity_test.go, TestScoringParityWithTheRuntime) re-runs rank.go over
// the committed inputs and requires the committed outputs; this test
// re-runs the RUNTIME over the same inputs and requires the same outputs.
// A drift in either implementation (a weight, a rounding direction, an
// exclusion rule, the tie-break order) fails one of the two suites.
//
// PROVENANCE / regeneration: the inputs are authored in parity_test.go and
// the file is generated by the Go side (rank.go's outputs):
//
//   OPENINFRA_REGENERATE_SCORING_PARITY=1 go test ./internal/scheduler -run TestScoringParity
//
// (from control-plane/). This side is comparison-only -- by design, so the
// runtime is verified against a file it did not write.
//
// The runtime exposes one decision per call (the winner and its score), so
// the full ranking is reconstructed by DRAINING: schedule, record the
// winner, make the winner ineligible, repeat until NoEligibleProvider.
// The drained order must equal the vectors' ranked list, and the
// candidates never selected must equal its excluded set.

fn scoring_parity_vectors_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../control-plane/internal/scheduler/testdata/scoring-parity.json")
}

#[test]
fn scoring_parity_cross_language_vectors() {
    let path = scoring_parity_vectors_path();
    let contents = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "could not read the committed vectors file {} ({e}) -- it is a committed \
             contract file generated by the Go side: from control-plane/, run \
             OPENINFRA_REGENERATE_SCORING_PARITY=1 go test ./internal/scheduler \
             -run TestScoringParity and commit the result",
            path.display()
        )
    });
    let document: serde_json::Value =
        serde_json::from_str(&contents).expect("the vectors file is valid JSON");

    // The fakes' reputation pair must be the pair the vectors were
    // authored under (the runtime's MaxReputation/DefaultReputation).
    assert_eq!(
        document["max_reputation"].as_u64(),
        Some(u64::from(FakeReputation::max_score())),
        "the vectors' max reputation differs from the runtime pair"
    );
    assert_eq!(
        document["default_reputation"].as_u64(),
        Some(u64::from(FakeReputation::default_score())),
        "the vectors' default reputation differs from the runtime pair"
    );

    let cases = document["cases"].as_array().expect("the cases array");
    assert!(
        cases.len() >= 10,
        "the vectors file must carry a real case set -- an empty contract verifies nothing"
    );

    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let profile = case["profile"].as_u64().expect("profile") as u8;
        let r = &case["requirements"];
        let mut requirements = req(
            r["cpu_millicores"].as_u64().expect("cpu_millicores") as u32,
            r["ram_mb"].as_u64().expect("ram_mb"),
            r["storage_gb"].as_u64().expect("storage_gb"),
        );
        requirements.gpu_count = r["gpu_count"].as_u64().unwrap_or(0) as u8;
        let c = &case["constraints"];
        let constraints = BoundedConstraints::<Test> {
            required_zone: zone(
                c["required_zone"]
                    .as_str()
                    .expect("required_zone")
                    .as_bytes(),
            ),
            min_reputation_bps: c["min_reputation_bps"].as_u64().expect("min bps") as u16,
            requires_vm: c["requires_vm"].as_bool().expect("requires_vm"),
        };
        let candidates = case["candidates"].as_array().expect("candidates");
        assert!(
            candidates.len() <= 4,
            "{name}: the mock's MaxSchedulableProviders is 4"
        );

        reset_fakes();
        new_test_ext().execute_with(|| {
            System::set_block_number(1);
            enable_scheduling();
            let mut ids: Vec<u64> = Vec::new();
            for p in candidates {
                let id = p["id"].as_u64().expect("candidate id");
                assert!(
                    id < 256,
                    "{name}: ids stay below 256 so byte order == numeric order"
                );
                let avail = (
                    p["avail_cpu_millicores"].as_u64().expect("cpu") as u32,
                    p["avail_ram_mb"].as_u64().expect("ram"),
                    p["avail_storage_gb"].as_u64().expect("storage"),
                );
                let reputation = if p["reputation"].is_null() {
                    None
                } else {
                    let v = p["reputation"].as_array().expect("reputation array");
                    assert_eq!(v.len(), 5, "{name}: a reputation vector has 5 dimensions");
                    let mut out = [0u32; 5];
                    for (slot, value) in out.iter_mut().zip(v) {
                        *slot = value.as_u64().expect("reputation dimension") as u32;
                    }
                    Some(out)
                };
                seed_provider(
                    id,
                    avail,
                    avail,
                    p["zone"].as_str().expect("zone").as_bytes(),
                    p["virtualization_capable"].as_bool().expect("vm"),
                    reputation,
                );
                let gpus = p["avail_gpus"].as_u64().unwrap_or(0) as u8;
                STATE.with(|s| s.borrow_mut().gpus.insert(id, gpus));
                ids.push(id);
            }

            // Drain: schedule, record the winner, retire it, repeat.
            let mut ranked: Vec<(u64, u64)> = Vec::new();
            for round in 0..candidates.len() {
                let mut hash = [0u8; 32];
                hash[0] = round as u8 + 1;
                let result = outcome(Scheduling::schedule_workload(
                    RuntimeOrigin::signed(42),
                    hash,
                    profile,
                    requirements,
                    constraints.clone(),
                    100,
                    SPEC_VERSION_V1,
                    BoundedDelivery::default(),
                ));
                match result {
                    Ok(_) => {
                        let (_, winner, total_bps) = last_scheduled(&hash);
                        ranked.push((winner, u64::from(total_bps)));
                        STATE.with(|s| s.borrow_mut().active.remove(&winner));
                        assert_ok!(Scheduling::on_eligibility_changed(&winner));
                    }
                    Err(e) => {
                        assert_eq!(
                            e,
                            pallet_scheduling::Error::<Test>::NoEligibleProvider.into(),
                            "{name}: the only refusal a drain may hit is NoEligibleProvider"
                        );
                        break;
                    }
                }
            }

            let expected_ranked: Vec<(u64, u64)> = case["expected"]["ranked"]
                .as_array()
                .expect("expected.ranked")
                .iter()
                .map(|e| {
                    (
                        e["id"].as_u64().expect("ranked id"),
                        e["total_bps"].as_u64().expect("ranked total_bps"),
                    )
                })
                .collect();
            assert_eq!(
                ranked, expected_ranked,
                "{name}: the runtime's ranking (provider, score) differs from rank.go's -- \
                 the two scoring implementations drifted"
            );

            let mut never_selected: Vec<u64> = ids
                .iter()
                .copied()
                .filter(|id| !ranked.iter().any(|(winner, _)| winner == id))
                .collect();
            never_selected.sort_unstable();
            let expected_excluded: Vec<u64> = case["expected"]["excluded"]
                .as_array()
                .expect("expected.excluded")
                .iter()
                .map(|v| v.as_u64().expect("excluded id"))
                .collect();
            assert_eq!(
                never_selected, expected_excluded,
                "{name}: the runtime's excluded set differs from rank.go's"
            );
        });
    }
}

// --- Issue #50 (ADR-038, acceptance list items 2, 3 and 5) -------------
// The three cases the earlier tests did not name one by one: a censoring
// primary relayer, a stale decision replayed after its lease was abandoned,
// and a provider that stops answering between decision and deployment.

#[test]
fn a_censoring_primary_relayer_cannot_stop_a_second_relayer_or_the_provider() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [120u8; 32];
        // The primary relayer (the Control Plane) never submits this workload.
        // A second relayer with no privileged origin does.
        System::set_block_number(5);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(77),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;
        assert_eq!(Scheduling::scheduled_lease(lease_id).unwrap().provider, 1);
        set_lease_state(lease_id, pallet_openinfra_lease::LeaseState::Active);
        // The provider confirms its deployment with no root call and no Control Plane.
        System::set_block_number(7);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 7);
        // Once confirmed, no one can abandon the lease and free its capacity.
        System::set_block_number(200);
        assert_noop!(
            Scheduling::abandon_unstarted_lease(RuntimeOrigin::signed(9), lease_id),
            pallet_scheduling::Error::<Test>::AlreadyDeployConfirmed
        );
        assert_eq!(committed(1), (1000, 100, 10));
    });
}

#[test]
fn a_stale_decision_replayed_after_abandonment_reserves_nothing_again() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [121u8; 32];
        System::set_block_number(5);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;
        System::set_block_number(15);
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(7),
            lease_id
        ));
        assert_eq!(committed(1), (0, 0, 0));
        let scheduled_events = || {
            System::events()
                .into_iter()
                .filter(|e| {
                    matches!(
                        e.event,
                        RuntimeEvent::Scheduling(
                            pallet_scheduling::Event::WorkloadScheduled { .. }
                        )
                    )
                })
                .count()
        };
        let events_before = scheduled_events();
        // A relayer that lost its response replays the old decision, late.
        System::set_block_number(40);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(
            committed(1),
            (0, 0, 0),
            "an abandoned decision is not reserved again"
        );
        assert!(Scheduling::scheduled_lease(lease_id).is_none());
        assert_eq!(
            scheduled_events(),
            events_before,
            "the replay emits no event"
        );
    });
}

#[test]
fn an_unresponsive_provider_releases_its_capacity_for_the_next_workload() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        // The provider is still eligible, but its Agent never confirms.
        seed_provider(1, (4000, 4096, 512), (1000, 100, 10), b"", false, None);
        let first = [122u8; 32];
        System::set_block_number(5);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            first,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let lease_id = Scheduling::scheduled_workload(first).unwrap().lease_id;
        // The capacity is full, so a second workload of the same size is refused.
        let second = [123u8; 32];
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(43),
                second,
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 100, 10),
                no_constraints(),
                100,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
        // After the deployment timeout, the unconfirmed lease is abandoned...
        System::set_block_number(15);
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(7),
            lease_id
        ));
        // ...and the freed capacity lets the second workload land on the same provider.
        System::set_block_number(16);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(43),
            second,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&second).1, 1);
        assert_eq!(committed(1), (1000, 100, 10));
    });
}

#[test]
fn a_provider_removed_from_the_schedulable_set_still_honours_its_scheduled_lease() {
    // ADR-038 §2/§7: the eligibility set only gates NEW decisions. A decision
    // already finalized is honoured: the confirmation is gated by the lease's
    // state, not by the provider's current status, so a provider suspended
    // or removed after the decision can still confirm the deployment it runs.
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [124u8; 32];
        let lease_id = schedule_for_provider_1(&hash);
        // The provider leaves the active set between decision and deployment.
        STATE.with(|s| s.borrow_mut().active.remove(&1));
        assert_ok!(Scheduling::on_eligibility_changed(&1));
        // A new decision no longer picks it.
        System::set_block_number(6);
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(43),
                [125u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                no_constraints(),
                10,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::NoEligibleProvider
        );
        // The scheduled lease is honoured: its provider can confirm and it stays committed.
        System::set_block_number(7);
        assert_ok!(Scheduling::confirm_deployed_by_provider(
            RuntimeOrigin::signed(1),
            lease_id
        ));
        assert_eq!(Scheduling::deploy_confirmation(lease_id), 7);
        assert_eq!(committed(1), (1000, 100, 10));
    });
}

// --- Issue #230 (ADR-046 §3, §4 and tests 5 and 6) -----------------------
// The scheduling deposit and the per-consumer pending bound are in the pallet;
// these tests pin them. Fees (ADR-046 §1) are not wired in the runtime, so
// they are not covered here.

#[test]
fn an_unfunded_caller_cannot_schedule_and_commits_nothing() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [130u8; 32];
        // Account 200 is not endowed by the suite, so it cannot hold the deposit.
        assert!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(200),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        )
        .is_err());
        assert!(Scheduling::scheduled_workload(hash).is_none());
        // Capacity is reserved before the deposit is held, so the refusal's
        // rollback of that reservation is the dispatch storage layer's job. The
        // test ledger is a plain thread-local fake with no rollback, so the
        // capacity is not asserted here (see the proof notes for #230).
        assert!(PendingLeases::<Test>::get(200).is_empty());
    });
}

#[test]
fn the_scheduling_deposit_is_held_while_the_lease_is_pending_and_released_on_abandonment() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let hash = [131u8; 32];
        System::set_block_number(5);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap().lease_id;
        let deposit = SchedulingDeposits::<Test>::get(lease_id).expect("a deposit is recorded");
        assert!(
            deposit >= 10,
            "the fixed part of the deposit is at least the configured 10"
        );
        assert_eq!(Balances::total_balance_on_hold(&42), deposit);
        System::set_block_number(15);
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(7),
            lease_id
        ));
        assert!(SchedulingDeposits::<Test>::get(lease_id).is_none());
        assert_eq!(
            Balances::total_balance_on_hold(&42),
            0,
            "the deposit is released"
        );
    });
}

#[test]
fn the_pending_bound_refuses_one_account_past_the_cap_and_leaves_others_unaffected() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        // The mock sets MaxPendingPerConsumer to 16.
        for i in 0..16u8 {
            assert_ok!(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [140u8.wrapping_add(i); 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(1, 1, 1),
                no_constraints(),
                100,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            ));
        }
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [200u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(1, 1, 1),
                no_constraints(),
                100,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::TooManyPendingLeases
        );
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(43),
            [201u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1, 1, 1),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
    });
}

// --- Issue #230 (ADR-046 §7): a tenant under spam from many funded accounts ---
// Pallet-level only: block inclusion and priority are runtime and tx-pool
// properties, covered by the runtime's fee tests. This pins the per-account
// bound that makes the tenant's request reachable under spam.

#[test]
fn a_tenant_still_schedules_while_many_funded_accounts_fill_their_own_bounds() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (4000, 4096, 4096), (4000, 4096, 4096), b"", false, None);
        // Fifty spam accounts, each at its own pending bound of 16.
        for spammer in 2..=51u64 {
            for i in 0..16u8 {
                assert_ok!(Scheduling::schedule_workload(
                    RuntimeOrigin::signed(spammer),
                    [
                        spammer as u8,
                        i,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1
                    ],
                    PROFILE_COMPUTE_INTENSIVE,
                    req(1, 1, 1),
                    no_constraints(),
                    100,
                    SPEC_VERSION_V1,
                    BoundedDelivery::default(),
                ));
            }
        }
        // Each spammer is refused past its own bound...
        assert_noop!(
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(2),
                [0xEE; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(1, 1, 1),
                no_constraints(),
                100,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            )),
            pallet_scheduling::Error::<Test>::TooManyPendingLeases
        );
        // ...and the tenant's own request is still accepted and placed.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(52),
            [0x77; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(1, 1, 1),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        assert_eq!(last_scheduled(&[0x77; 32]).1, 1);
    });
}

/// Schedules one lease for account 42 at block 5 with `delivery`.
fn schedule_at_block_5(hash: [u8; 32], delivery: BoundedDelivery) -> u64 {
    System::set_block_number(1);
    enable_scheduling();
    seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
    System::set_block_number(5);
    assert_ok!(Scheduling::schedule_workload(
        RuntimeOrigin::signed(42),
        hash,
        PROFILE_COMPUTE_INTENSIVE,
        req(1000, 100, 10),
        no_constraints(),
        100,
        SPEC_VERSION_V1,
        delivery,
    ));
    Scheduling::scheduled_workload(hash).unwrap().lease_id
}

/// ADR-045 Amendment 7. `CancelFeeWindow` is 5 here: scheduled at block 5,
/// blocks 5..10 are early and block 10 is the first that costs nothing.
#[test]
fn cancel_burns_the_base_deposit_only_inside_the_window() {
    for (at, burned) in [(5, 10), (9, 10), (10, 0), (40, 0)] {
        reset_fakes();
        new_test_ext().execute_with(|| {
            let lease_id = schedule_at_block_5([81u8; 32], BoundedDelivery::default());
            let issuance = Balances::total_issuance();
            assert_eq!(Balances::free_balance(42), 999_990, "the deposit is held");

            System::set_block_number(at);
            assert_ok!(Scheduling::cancel_unstarted_lease(
                RuntimeOrigin::signed(42),
                lease_id
            ));

            assert_eq!(Balances::free_balance(42), 1_000_000 - burned, "at {at}");
            assert_eq!(Balances::total_issuance(), issuance - burned, "at {at}");
            assert_eq!(Balances::reserved_balance(42), 0, "at {at}");
            assert!(pallet_scheduling::SchedulingDeposits::<Test>::get(lease_id).is_none());
            assert_eq!(committed(1), (0, 0, 0), "the reservation is released");
            assert!(Scheduling::scheduled_lease(lease_id).is_none());
            assert!(pallet_scheduling::PendingLeases::<Test>::get(42).is_empty());
            assert_eq!(
                STATE.with(|s| s.borrow().closed_leases.clone()),
                vec![(
                    lease_id,
                    pallet_openinfra_lease::EndReason::CancelledBeforeStart
                )]
            );
            assert_eq!(
                STATE.with(|s| s.borrow().cancelled_leases.clone()),
                vec![lease_id]
            );
            System::assert_last_event(
                pallet_scheduling::Event::LeaseCancelled {
                    lease_id,
                    consumer: 42,
                    provider: 1,
                    deposit_burned: burned,
                }
                .into(),
            );
            assert_noop!(
                Scheduling::cancel_unstarted_lease(RuntimeOrigin::signed(42), lease_id),
                pallet_scheduling::Error::<Test>::UnknownLease
            );
        });
    }
}

#[test]
fn an_early_cancel_returns_the_per_byte_part_of_the_deposit() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        let delivery = BoundedDelivery::try_from(vec![[7u8; 128].to_vec().try_into().unwrap()])
            .expect("one locator");
        let lease_id = schedule_at_block_5([82u8; 32], delivery);
        let held = pallet_scheduling::SchedulingDeposits::<Test>::get(lease_id).unwrap();
        assert!(held > 10, "the locators add to the base deposit: {held}");

        assert_ok!(Scheduling::cancel_unstarted_lease(
            RuntimeOrigin::signed(42),
            lease_id
        ));

        assert_eq!(Balances::free_balance(42), 1_000_000 - 10);
        assert_eq!(Balances::reserved_balance(42), 0);
        assert!(pallet_scheduling::DeliveryLocators::<Test>::get(lease_id).is_none());
    });
}

#[test]
fn only_the_consumer_cancels_and_only_an_unstarted_lease() {
    use pallet_openinfra_lease::LeaseState;
    reset_fakes();
    new_test_ext().execute_with(|| {
        let lease_id = schedule_at_block_5([83u8; 32], BoundedDelivery::default());
        for other in [1, 7] {
            assert_noop!(
                Scheduling::cancel_unstarted_lease(RuntimeOrigin::signed(other), lease_id),
                pallet_scheduling::Error::<Test>::NotTheLeaseConsumer
            );
        }
        assert_noop!(
            Scheduling::cancel_unstarted_lease(RuntimeOrigin::signed(42), lease_id + 1),
            pallet_scheduling::Error::<Test>::UnknownLease
        );
        for state in [
            LeaseState::Active,
            LeaseState::Completed,
            LeaseState::Expired,
            LeaseState::Disputed,
        ] {
            set_lease_state(lease_id, state);
            assert_noop!(
                Scheduling::cancel_unstarted_lease(RuntimeOrigin::signed(42), lease_id),
                pallet_scheduling::Error::<Test>::LeaseNotCancellable
            );
        }
        set_lease_state(lease_id, LeaseState::Created);
        pallet_scheduling::DeployConfirmations::<Test>::insert(lease_id, 6);
        assert_noop!(
            Scheduling::cancel_unstarted_lease(RuntimeOrigin::signed(42), lease_id),
            pallet_scheduling::Error::<Test>::AlreadyDeployConfirmed
        );
    });
}

// --- ADR-038 Amendment 1: replica-group placement ----------------------

type GroupHashes = BoundedVec<[u8; 32], <Test as pallet_scheduling::Config>::MaxReplicasPerGroup>;
type GroupDeliveries =
    BoundedVec<BoundedDelivery, <Test as pallet_scheduling::Config>::MaxReplicasPerGroup>;

fn group_hashes(hashes: &[[u8; 32]]) -> GroupHashes {
    GroupHashes::try_from(hashes.to_vec()).expect("within MaxReplicasPerGroup")
}

fn schedule_group(
    caller: u64,
    commitment: [u8; 32],
    hashes: &[[u8; 32]],
    spec_version: u8,
) -> frame_support::dispatch::DispatchResult {
    outcome(Scheduling::schedule_replica_group(
        RuntimeOrigin::signed(caller),
        commitment,
        group_hashes(hashes),
        GroupDeliveries::default(),
        PROFILE_COMPUTE_INTENSIVE,
        req(1000, 100, 10),
        no_constraints(),
        100,
        spec_version,
    ))
}

fn seed_three_providers() {
    for id in 1..=3u64 {
        seed_provider(id, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
    }
}

#[test]
fn a_replica_group_places_each_replica_on_a_distinct_provider() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_three_providers();
        let commitment = [0xC1u8; 32];
        let hashes = [[1u8; 32], [2u8; 32], [3u8; 32]];
        assert_ok!(schedule_group(42, commitment, &hashes, SPEC_VERSION_V1));

        let record = ScheduledGroups::<Test>::get(42, commitment).expect("group record");
        assert_eq!(record.lease_ids.len(), 3);

        let providers: std::collections::BTreeSet<u64> = hashes
            .iter()
            .map(|h| {
                let (_, provider, _) = last_scheduled(h);
                provider
            })
            .collect();
        assert_eq!(
            providers.len(),
            3,
            "every replica must sit on its own provider"
        );

        for (index, hash) in hashes.iter().enumerate() {
            let (lease_id, _, _) = last_scheduled(hash);
            assert_eq!(
                record.lease_ids[index], lease_id,
                "lease ids are in replica-index order"
            );
        }
        assert!(System::events().into_iter().any(|e| matches!(
            e.event,
            RuntimeEvent::Scheduling(pallet_scheduling::Event::ReplicaGroupScheduled { .. })
        )));
    });
}

#[test]
fn a_group_with_fewer_distinct_providers_than_replicas_is_refused_whole() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        // Only two providers can take a replica, but three are asked for.
        seed_provider(1, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        seed_provider(2, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
        let commitment = [0xC2u8; 32];
        let hashes = [[4u8; 32], [5u8; 32], [6u8; 32]];
        assert_noop!(
            schedule_group(42, commitment, &hashes, SPEC_VERSION_V1),
            pallet_scheduling::Error::<Test>::InsufficientDistinctProviders
        );
        assert!(ScheduledGroups::<Test>::get(42, commitment).is_none());
        for hash in hashes.iter() {
            assert!(Scheduling::scheduled_workload(*hash).is_none());
        }
        assert_eq!(
            committed(1),
            (0, 0, 0),
            "no capacity is reserved on a refusal"
        );
        assert_eq!(committed(2), (0, 0, 0));
    });
}

#[test]
fn a_replayed_group_is_an_idempotent_noop_and_reserves_nothing_twice() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_three_providers();
        let commitment = [0xC3u8; 32];
        let hashes = [[7u8; 32], [8u8; 32]];
        assert_ok!(schedule_group(42, commitment, &hashes, SPEC_VERSION_V1));
        let before = ScheduledGroups::<Test>::get(42, commitment).map(|r| r.lease_ids.to_vec());
        let next_before = NextLeaseId::<Test>::get();

        assert_ok!(schedule_group(42, commitment, &hashes, SPEC_VERSION_V1));
        assert_eq!(
            ScheduledGroups::<Test>::get(42, commitment).map(|r| r.lease_ids.to_vec()),
            before
        );
        assert_eq!(
            NextLeaseId::<Test>::get(),
            next_before,
            "no new lease ids on a replay"
        );
    });
}

#[test]
fn a_commitment_reused_by_its_consumer_with_any_other_argument_is_refused() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        for id in 1..=3u64 {
            seed_provider(id, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
            seed_encryption_key(id);
        }
        let commitment = [0xC4u8; 32];
        let hashes = [[9u8; 32], [10u8; 32]];
        let deliveries = vec![delivery(&[1]), delivery(&[2])];
        let call = |hashes: &[[u8; 32]],
                    deliveries: Vec<BoundedDelivery>,
                    profile: u8,
                    requirements: BoundedRequirements,
                    constraints: BoundedConstraints<Test>,
                    duration: u64,
                    spec_version: u8| {
            outcome(Scheduling::schedule_replica_group(
                RuntimeOrigin::signed(42),
                commitment,
                group_hashes(hashes),
                GroupDeliveries::try_from(deliveries).expect("within MaxReplicasPerGroup"),
                profile,
                requirements,
                constraints,
                duration,
                spec_version,
            ))
        };
        let same = || {
            call(
                &hashes,
                deliveries.clone(),
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 100, 10),
                no_constraints(),
                100,
                SPEC_VERSION_V2,
            )
        };
        assert_ok!(same());

        let p = PROFILE_COMPUTE_INTENSIVE;
        let v2 = SPEC_VERSION_V2;
        let d = || deliveries.clone();
        let r = || req(1000, 100, 10);
        let c = no_constraints;
        let other_constraints = BoundedConstraints::<Test> {
            min_reputation_bps: 1,
            ..no_constraints()
        };
        let taken = || pallet_scheduling::Error::<Test>::GroupCommitmentTaken;
        assert_noop!(
            call(&[hashes[0], [11u8; 32]], d(), p, r(), c(), 100, v2),
            taken()
        );
        assert_noop!(
            call(&[hashes[1], hashes[0]], d(), p, r(), c(), 100, v2),
            taken()
        );
        assert_noop!(
            call(
                &hashes,
                vec![delivery(&[9]), delivery(&[2])],
                p,
                r(),
                c(),
                100,
                v2
            ),
            taken()
        );
        assert_noop!(call(&hashes, d(), p + 1, r(), c(), 100, v2), taken());
        assert_noop!(
            call(&hashes, d(), p, req(1001, 100, 10), c(), 100, v2),
            taken()
        );
        assert_noop!(
            call(&hashes, d(), p, r(), other_constraints, 100, v2),
            taken()
        );
        assert_noop!(call(&hashes, d(), p, r(), c(), 101, v2), taken());
        assert_noop!(
            call(&hashes, vec![], p, r(), c(), 100, SPEC_VERSION_V1),
            taken()
        );
        assert_ok!(same());
    });
}

/// The Go client recomputes the request hash from the bytes of its own call, so
/// the hash must be that of the encoded call after the commitment.
#[test]
fn the_request_hash_is_the_hash_of_the_encoded_call_after_the_commitment() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        for id in 1..=2u64 {
            seed_provider(id, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
            seed_encryption_key(id);
        }
        let group_commitment = [0xCCu8; 32];
        let call =
            RuntimeCall::Scheduling(pallet_scheduling::Call::<Test>::schedule_replica_group {
                group_commitment,
                workload_id_hashes: group_hashes(&[[61u8; 32], [62u8; 32]]),
                deliveries: GroupDeliveries::try_from(vec![delivery(&[1]), delivery(&[2])])
                    .expect("within MaxReplicasPerGroup"),
                profile: PROFILE_COMPUTE_INTENSIVE,
                requirements: req(1000, 100, 10),
                constraints: no_constraints(),
                duration: 100,
                spec_version: SPEC_VERSION_V2,
            });
        let encoded = call.encode();
        assert_ok!(call.dispatch(RuntimeOrigin::signed(42)));
        assert_eq!(
            ScheduledGroups::<Test>::get(42, group_commitment)
                .expect("group record")
                .request_hash,
            sp_io::hashing::blake2_256(&encoded[2 + 32..])
        );
    });
}

/// The commitment is the consumer's own key: another account that submits it
/// first does not use it up. The workload hashes stay unique across accounts.
#[test]
fn another_consumer_cannot_use_up_a_commitment() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_three_providers();
        let commitment = [0xCBu8; 32];
        assert_ok!(schedule_group(
            43,
            commitment,
            &[[51u8; 32], [52u8; 32]],
            SPEC_VERSION_V1
        ));
        assert_ok!(schedule_group(
            42,
            commitment,
            &[[53u8; 32], [54u8; 32]],
            SPEC_VERSION_V1
        ));
        let leases = |who| {
            ScheduledGroups::<Test>::get(who, commitment)
                .expect("group record")
                .lease_ids
        };
        assert_ne!(leases(42u64), leases(43u64));
        assert_noop!(
            schedule_group(44, commitment, &[[51u8; 32], [52u8; 32]], SPEC_VERSION_V1),
            pallet_scheduling::Error::<Test>::WorkloadIdTaken
        );
    });
}

#[test]
fn malformed_groups_are_refused_before_any_scan() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_three_providers();
        assert_noop!(
            schedule_group(42, [0xC5u8; 32], &[], SPEC_VERSION_V1),
            pallet_scheduling::Error::<Test>::EmptyReplicaGroup
        );
        assert_noop!(
            schedule_group(42, [0xC6u8; 32], &[[12u8; 32], [12u8; 32]], SPEC_VERSION_V1),
            pallet_scheduling::Error::<Test>::DuplicateReplicaHash
        );
        assert_noop!(
            schedule_group(42, [0xC7u8; 32], &[[13u8; 32]], 9),
            pallet_scheduling::Error::<Test>::InvalidSpecVersion
        );
    });
}

#[test]
fn a_replica_hash_already_scheduled_blocks_the_whole_group() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_three_providers();
        let taken = [14u8; 32];
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            taken,
            PROFILE_COMPUTE_INTENSIVE,
            req(1000, 100, 10),
            no_constraints(),
            100,
            SPEC_VERSION_V1,
            BoundedDelivery::default(),
        ));
        let commitment = [0xC8u8; 32];
        assert_noop!(
            schedule_group(42, commitment, &[[15u8; 32], taken], SPEC_VERSION_V1),
            pallet_scheduling::Error::<Test>::WorkloadIdTaken
        );
        assert!(ScheduledGroups::<Test>::get(42, commitment).is_none());
    });
}

// --- ADR-038 Amendment 2: tenant-signed replica groups -----------------

fn schedule_group_with_deliveries(
    caller: u64,
    commitment: [u8; 32],
    hashes: &[[u8; 32]],
    deliveries: Vec<BoundedDelivery>,
    spec_version: u8,
) -> frame_support::dispatch::DispatchResult {
    outcome(Scheduling::schedule_replica_group(
        RuntimeOrigin::signed(caller),
        commitment,
        group_hashes(hashes),
        GroupDeliveries::try_from(deliveries).expect("within MaxReplicasPerGroup"),
        PROFILE_COMPUTE_INTENSIVE,
        req(1000, 100, 10),
        no_constraints(),
        100,
        spec_version,
    ))
}

#[test]
fn a_v2_group_stores_each_replicas_own_delivery_under_its_own_lease() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        for id in 1..=3u64 {
            seed_provider(id, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
            seed_encryption_key(id);
        }
        let commitment = [0xD1u8; 32];
        let hashes = [[21u8; 32], [22u8; 32], [23u8; 32]];
        let deliveries = vec![delivery(&[1]), delivery(&[2]), delivery(&[3])];
        assert_ok!(schedule_group_with_deliveries(
            42,
            commitment,
            &hashes,
            deliveries.clone(),
            SPEC_VERSION_V2
        ));
        for (index, hash) in hashes.iter().enumerate() {
            assert_eq!(
                scheduled_delivery(hash),
                deliveries[index],
                "replica {index} keeps its own delivery"
            );
        }
    });
}

#[test]
fn a_v2_group_refuses_a_mismatched_or_misplaced_delivery_vector_with_nothing_written() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        for id in 1..=3u64 {
            seed_provider(id, (4000, 4096, 512), (4000, 4096, 512), b"", false, None);
            seed_encryption_key(id);
        }
        let hashes = [[31u8; 32], [32u8; 32], [33u8; 32]];
        assert_noop!(
            schedule_group_with_deliveries(
                42,
                [0xD2u8; 32],
                &hashes,
                vec![delivery(&[1]), delivery(&[2])],
                SPEC_VERSION_V2
            ),
            pallet_scheduling::Error::<Test>::DeliveriesLengthMismatch
        );
        assert_noop!(
            schedule_group(42, [0xD5u8; 32], &hashes, SPEC_VERSION_V2),
            pallet_scheduling::Error::<Test>::DeliveriesLengthMismatch
        );
        assert_noop!(
            schedule_group_with_deliveries(
                42,
                [0xD6u8; 32],
                &hashes,
                vec![delivery(&[1]), BoundedDelivery::default(), delivery(&[3])],
                SPEC_VERSION_V2
            ),
            pallet_scheduling::Error::<Test>::EmptyReplicaDelivery
        );
        assert_noop!(
            schedule_group_with_deliveries(
                42,
                [0xD3u8; 32],
                &hashes,
                vec![delivery(&[1]), delivery(&[2]), delivery(&[3])],
                SPEC_VERSION_V1
            ),
            pallet_scheduling::Error::<Test>::CustodialGroupTakesNoDelivery
        );
        assert!(ScheduledGroups::<Test>::get(42, [0xD2u8; 32]).is_none());
        assert!(Scheduling::scheduled_workload(hashes[0]).is_none());
    });
}

/// ADR-045 Amendment 7 on a group: each replica is an ordinary lease, so the
/// tenant can cancel one alone. The others keep their place, and a replay of
/// the group stays a no-op rather than placing the cancelled replica again.
#[test]
fn one_replica_of_a_group_can_be_cancelled_alone_and_a_replay_does_not_replace_it() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(5);
        enable_scheduling();
        seed_three_providers();
        let commitment = [0xC9u8; 32];
        let hashes = [[41u8; 32], [42u8; 32], [43u8; 32]];
        assert_ok!(schedule_group(42, commitment, &hashes, SPEC_VERSION_V1));
        assert_eq!(Balances::free_balance(42), 999_970, "one deposit each");
        let leases = ScheduledGroups::<Test>::get(42, commitment)
            .expect("group record")
            .lease_ids;
        let (_, provider, _) = last_scheduled(&hashes[1]);

        assert_ok!(Scheduling::cancel_unstarted_lease(
            RuntimeOrigin::signed(42),
            leases[1]
        ));

        assert_eq!(committed(provider), (0, 0, 0), "its capacity is released");
        assert!(Scheduling::scheduled_lease(leases[1]).is_none());
        for kept in [leases[0], leases[2]] {
            assert!(Scheduling::scheduled_lease(kept).is_some());
        }
        assert_eq!(
            pallet_scheduling::PendingLeases::<Test>::get(42).to_vec(),
            vec![leases[0], leases[2]]
        );

        let next = NextLeaseId::<Test>::get();
        assert_ok!(schedule_group(42, commitment, &hashes, SPEC_VERSION_V1));
        assert_eq!(NextLeaseId::<Test>::get(), next, "nothing is placed again");
        assert_eq!(committed(provider), (0, 0, 0));
    });
}

/// ADR-054: a GPU request only lands on a provider with enough free GPUs,
/// the reservation shrinks what is free, and abandonment gives it back.
#[test]
fn gpu_requests_are_placed_reserved_and_released() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        let capacity = (8_000, 16_000, 100);
        seed_provider(1, capacity, capacity, b"", false, None);
        seed_provider(2, capacity, capacity, b"", false, None);
        STATE.with(|s| s.borrow_mut().gpus.insert(2, 1));
        let mut request = req(1_000, 1_024, 10);
        request.gpu_count = 1;
        let schedule = |hash: u8, request: BoundedRequirements| {
            outcome(Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [hash; 32],
                1,
                request,
                BoundedConstraints::<Test> {
                    required_zone: zone(b""),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                SPEC_VERSION_V1,
                BoundedDelivery::default(),
            ))
        };

        let mut too_many = request;
        too_many.gpu_count = 2;
        assert_eq!(
            schedule(1, too_many),
            Err(pallet_scheduling::Error::<Test>::NoEligibleProvider.into())
        );

        assert_ok!(schedule(2, request));
        let (lease_id, winner, _) = last_scheduled(&[2u8; 32]);
        assert_eq!(winner, 2);
        assert_eq!(pallet_scheduling::ScheduledGpus::<Test>::get(lease_id), 1);
        assert_eq!(
            schedule(3, request),
            Err(pallet_scheduling::Error::<Test>::NoEligibleProvider.into())
        );

        System::set_block_number(1_000_000);
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(42),
            lease_id
        ));
        assert_eq!(pallet_scheduling::ScheduledGpus::<Test>::get(lease_id), 0);
        assert_ok!(schedule(4, request));
    });
}

/// ADR-038 Amendment 1 with ADR-054: every replica of a GPU group reserves a
/// GPU on its own provider, and a group that needs more GPU providers than
/// exist is refused whole.
#[test]
fn a_gpu_replica_group_reserves_one_gpu_on_each_provider() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_three_providers();
        STATE.with(|s| {
            let gpus = &mut s.borrow_mut().gpus;
            gpus.insert(1, 1);
            gpus.insert(2, 1);
        });
        let mut request = req(1000, 100, 10);
        request.gpu_count = 1;
        let schedule = |commitment: u8, hashes: &[[u8; 32]]| {
            outcome(Scheduling::schedule_replica_group(
                RuntimeOrigin::signed(42),
                [commitment; 32],
                group_hashes(hashes),
                GroupDeliveries::default(),
                PROFILE_COMPUTE_INTENSIVE,
                request,
                no_constraints(),
                100,
                SPEC_VERSION_V1,
            ))
        };

        assert_noop!(
            schedule(0xD1, &[[11u8; 32], [12u8; 32], [13u8; 32]]),
            pallet_scheduling::Error::<Test>::InsufficientDistinctProviders
        );

        assert_ok!(schedule(0xD2, &[[14u8; 32], [15u8; 32]]));
        let mut providers = std::collections::BTreeSet::new();
        for hash in [[14u8; 32], [15u8; 32]] {
            let (lease_id, provider, _) = last_scheduled(&hash);
            assert_eq!(pallet_scheduling::ScheduledGpus::<Test>::get(lease_id), 1);
            providers.insert(provider);
        }
        assert_eq!(providers, [1u64, 2].into_iter().collect());

        let (lease_id, _, _) = last_scheduled(&[14u8; 32]);
        System::set_block_number(1_000_000);
        assert_ok!(Scheduling::abandon_unstarted_lease(
            RuntimeOrigin::signed(42),
            lease_id
        ));
        assert_eq!(pallet_scheduling::ScheduledGpus::<Test>::get(lease_id), 0);
    });
}
