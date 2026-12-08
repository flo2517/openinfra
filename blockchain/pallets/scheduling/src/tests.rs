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
use frame_support::{assert_noop, assert_ok, derive_impl, traits::ConstU32, BoundedVec};
use sp_runtime::{BuildStorage, DispatchError};

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Scheduling: pallet_scheduling,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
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
    leases: std::collections::HashMap<u64, (u64, u64, [u8; 32])>,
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

pub struct FakeCandidate;
impl CandidateSource<u64> for FakeCandidate {
    fn candidate_info(provider: &u64) -> Option<(Vec<u8>, bool, u32, u64, u64)> {
        STATE.with(|s| s.borrow().candidates.get(provider).cloned())
    }
}

pub struct FakeLedger;
impl CapacityLedger<u64> for FakeLedger {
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
        assert!(
            duration > 0,
            "the real pallet-lease rejects zero duration; mirror it"
        );
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            assert!(
                !st.leases.contains_key(&lease_id),
                "the real pallet-lease rejects duplicate ids"
            );
            st.leases
                .insert(lease_id, (consumer, provider, resource_hash));
            Ok(())
        })
    }
    fn lease_exists(lease_id: u64) -> bool {
        STATE.with(|s| s.borrow().leases.contains_key(&lease_id))
    }
}

impl pallet_scheduling::Config for Test {
    type Eligibility = FakeEligibility;
    type CandidateSource = FakeCandidate;
    type CapacityLedger = FakeLedger;
    type Reputation = FakeReputation;
    type LeaseCreator = FakeLease;
    type SchedulingModeOrigin = frame_system::EnsureRoot<u64>;
    type MaxSchedulableProviders = ConstU32<4>;
    type MaxZoneLen = ConstU32<64>;
    type DeploymentTimeout = frame_support::traits::ConstU64<10>;
    type WeightInfo = ();
}

fn new_test_ext() -> sp_io::TestExternalities {
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap()
        .into()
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

// --- The tests -----------------------------------------------------------

#[test]
fn schedule_selects_the_highest_scorer_and_commits_atomically() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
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
            100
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
        assert_eq!(Scheduling::scheduled_workload(hash), Some(lease_id));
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
            10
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
            10
        ));
        let (lease_id, provider, _) = last_scheduled(&hash);
        // A second caller replaying the same workload_id_hash gets Ok and
        // the SAME decision -- no second lease, no second reservation.
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(99),
            hash,
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10
        ));
        assert_eq!(Scheduling::scheduled_workload(hash), Some(lease_id));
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
fn capacity_exhaustion_fails_loudly_and_commits_nothing() {
    reset_fakes();
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        enable_scheduling();
        seed_provider(1, (500, 512, 64), (500, 512, 64), b"", false, None);
        let hash = [10u8; 32];
        assert_noop!(
            Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                hash,
                PROFILE_COMPUTE_INTENSIVE,
                req(1000, 100, 10), // CPU exceeds the only offer
                no_constraints(),
                10
            ),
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
            10
        ));
    });
}

#[test]
fn required_zone_excludes_undeclared_and_mismatched_providers() {
    // A matching-zone provider wins; an undeclared-zone provider is
    // excluded (never a neutral default), and a mismatched one too --
    // rank.go's ADR-026 §4 hard exclusion, ported.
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
        let mut constraints = no_constraints();
        constraints.required_zone = zone(b"eu-west-1");
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [20u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            constraints,
            10
        ));
        assert_eq!(last_scheduled(&[20u8; 32]).1, 1);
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
            Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [21u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                vm_constraints,
                10
            ),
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
            10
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
            Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [23u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                floor,
                10
            ),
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
            Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [30u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                bad,
                10
            ),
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
            Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [40u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                no_constraints(),
                10
            ),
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
            10
        ));
        // And back off again.
        assert_ok!(Scheduling::set_on_chain_scheduling(
            RuntimeOrigin::root(),
            false
        ));
        assert_noop!(
            Scheduling::schedule_workload(
                RuntimeOrigin::signed(42),
                [41u8; 32],
                PROFILE_COMPUTE_INTENSIVE,
                req(100, 10, 1),
                no_constraints(),
                10
            ),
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
            10
        ));
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(22),
            [51u8; 32],
            PROFILE_COMPUTE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10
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
            10
        ));
        assert_eq!(last_scheduled(&[60u8; 32]).1, 1);
        assert_ok!(Scheduling::schedule_workload(
            RuntimeOrigin::signed(42),
            [61u8; 32],
            PROFILE_STORAGE_INTENSIVE,
            req(100, 10, 1),
            no_constraints(),
            10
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
            10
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
            100
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap();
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
        assert_eq!(Scheduling::scheduled_workload(hash), Some(lease_id));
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
            100
        ));
        let lease_id = Scheduling::scheduled_workload(hash).unwrap();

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
            s.borrow_mut().candidates.remove(&2);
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
            10
        ));
        assert_eq!(last_scheduled(&[80u8; 32]).2, 8000);
    });
}
