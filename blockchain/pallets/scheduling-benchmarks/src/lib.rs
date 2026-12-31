//! frame_benchmarking suite for `pallet-scheduling` (issue #253,
//! ADR-038 §3's "weights are benchmarked, not stubbed" hard requirement)
//! plus `pallet-lease`'s terminal path (`expire_lease`) (PR #272's
//! review O-2).
//!
//! # Why this is a separate crate, not a `benchmarks.rs` inside
//! `pallet-scheduling`
//!
//! ADR-038 §3 asks for the suite "checked into the crate". The dependency
//! graph forbids it: `schedule_workload`'s O(N) scan reads four facts per
//! candidate through the runtime's bridges -- provider-registry's
//! `Providers`, resource-market's `Offers`/`Committed`, reputation's
//! `ReputationVectors` -- and seeding them honestly requires writing that
//! storage, but BOTH notifying pallets already depend on `pallet-scheduling`
//! (the `SchedulableMirror` seam), so a `pallet-scheduling` -> them
//! dependency would be a cycle. Mirroring their storage shapes inside
//! `pallet-scheduling` is the manual-copy pattern AGENTS.md prohibits. The
//! SDK's answer to this exact structure is a separate benchmarking crate --
//! `pallet-session-benchmarking`'s own header comment: "This is separated
//! into its own crate due to cyclic dependency issues" -- and this crate
//! follows it. The runtime's `define_benchmarks!` still registers the suite
//! under the real pallet's name, so the CLI surface is unchanged:
//! `openinfra-node benchmark pallet --pallet=pallet_scheduling`.
//!
//! # What the measurements mean
//!
//! Every benchmark here is generic over [`Config`], the superset of the
//! five pallets' configs. The runtime instantiates it at `T = Runtime`
//! (its `impl frame_benchmarking::Benchmark<Block> for Runtime`), so at
//! benchmark-run time every seam -- including pallet-lease's
//! `OnLeaseTerminal`, whose real bridge releases capacity through
//! resource-market and records the terminal block in scheduling -- resolves
//! to the PRODUCTION wiring. Nothing is mocked: the setup writes real
//! storage through the real pallets' types, and the measured read/write
//! sets are the ones a real dispatch pays.
//!
//! # The O(N) shape
//!
//! `schedule_workload` is benchmarked with a `Linear<1, MAX_CANDIDATES>`
//! component: the CLI runs it across the candidate-count range and fits the
//! ADR §3 formula `base_weight + N * per_candidate_weight` from the
//! measurements -- the real scan, not the derivation that preceded it.
//! `MAX_CANDIDATES` must track the runtime's `MaxSchedulableProviders`
//! (currently 1024 in `blockchain/runtime/src/lib.rs`): seeding beyond the
//! runtime's bound fails loudly (the bounded mirror rejects it), and the
//! fitted range is only valid up to `MAX_CANDIDATES` -- if the bound ever
//! grows, re-run the suite with the higher ceiling (the runtime's guard
//! test names this coupling).
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use frame_support::traits::Get;

/// The candidate-count ceiling the suite measures up to. Must equal the
/// runtime's `MaxSchedulableProviders` (see the crate docs' coupling note).
pub const MAX_CANDIDATES: u32 = 1024;

/// The replica-count ceiling the group extrinsic is measured up to. Must
/// equal the runtime's `MaxReplicasPerGroup` (ADR-038 Amendment 1; the
/// runtime's value is a placeholder of 8 pending the owner's decision).
pub const MAX_REPLICAS: u32 = 8;

/// The superset config the suite is generic over. The runtime implements
/// it for `Runtime` (the body endows benchmark accounts -- see
/// `endow_account`); at `T = Runtime` the extrinsics dispatch through the
/// real pallets with the real runtime wiring.
pub trait Config:
    pallet_authorities::Config
    + pallet_availability::Config
    + pallet_escrow::Config
    + pallet_governance::Config
    + pallet_keys::Config
    + pallet_mesh::Config
    + pallet_network_validator::Config
    + pallet_openinfra_lease::Config
    + pallet_openinfra_rewards::Config
    + pallet_provider_slashing::Config
    + pallet_provider_registry::Config
    + pallet_reputation::Config
    + pallet_resource_market::Config
    + pallet_scheduling::Config
    + pallet_timestamp::Config
    + pallet_gateway::Config
    + pallet_storage::Config
    + pallet_epoch::Config
    + pallet_queue_registry::Config
{
    /// ADR-046 §3 (issue #230): endows `who` with `amount` of the
    /// runtime's balance. The deposit holds are Exact -- a benchmark
    /// caller without free balance fails the measured dispatch at the
    /// hold, so every setup that schedules a workload or publishes an
    /// encryption key endows its account first. The trait cannot express
    /// "mint" generically (pallet-scheduling's Currency bound is
    /// MutateHold-only), so the runtime implements this over its own
    /// Currency wiring (pallet-balances' mint).
    fn endow_account(who: &Self::AccountId, amount: u64);

    /// ADR-049 stage A (issue #333): makes exactly `validators` the
    /// runtime's active bonded validator set (the governance body), through
    /// the real `pallet-network-validator` storage -- the runtime
    /// implements it (this crate does not depend on that pallet).
    fn seed_active_validators(validators: &[Self::AccountId]);

    /// A governance proposal call of `len` remark bytes, as the runtime's
    /// call type (the SCALE-encoded size is what the suite varies).
    fn remark_proposal(len: u32) -> <Self as pallet_governance::Config>::Proposal;

    /// The origin of an executed governance proposal. Not `try_successful_origin`:
    /// that needs frame-support's `runtime-benchmarks`, which this crate does
    /// not enable.
    fn governance_origin() -> <Self as frame_system::Config>::RuntimeOrigin;

    /// The smallest call `act_as` can dispatch, as the runtime's call type.
    fn keys_remark() -> <Self as pallet_keys::Config>::RuntimeCall;
}

/// ADR-046 §3 (issue #230): the benchmark endowment -- far above the
/// heaviest deposit (10 fixed + 3 per-byte at the max-shape delivery) so
/// the funding level never becomes the measured constraint; the balance
/// does not change the measured read/write set.
pub const BENCH_ENDOWMENT: u64 = 1_000_000;

/// The `#[benchmarks]`-generated `Benchmarking` impl target for the
/// scheduling suite (imported as `Pallet` inside the benchmark module).
pub struct SchedulingBench<T: Config>(pallet_scheduling::Pallet<T>);

/// The `#[benchmarks]`-generated `Benchmarking` impl target for the lease
/// terminal-path suite (O-2 of PR #272's review).
pub struct LeaseBench<T: Config>(pallet_openinfra_lease::Pallet<T>);

/// The `#[benchmarks]`-generated `Benchmarking` impl target for the
/// provider-registry suite (issue #229 slice 1, ADR-045 §3):
/// `set_encryption_key`'s measured weight. Same separate-crate structure
/// and same registration mechanism as the other two suites -- the
/// runtime's `define_benchmarks!` registers it under
/// `pallet_provider_registry`, so the CLI surface reads
/// `benchmark pallet --pallet=pallet_provider_registry`. NOTE: the
/// Benchmarks CI job's `--pallet` list names only `pallet_scheduling`
/// and `pallet_openinfra_lease` today; measuring this suite needs that
/// one-line list extension (named follow-up in issue #229's PR -- the
/// .github surface is out of that slice's authorized scope).
pub struct ProviderRegistryBench<T: Config>(pallet_provider_registry::Pallet<T>);

/// The `#[benchmarks]`-generated `Benchmarking` impl target for the
/// governance suite (ADR-049 §1 / §8 stage A, issue #333): the four
/// `pallet-governance` extrinsics. Registered by the runtime under the
/// pallet's own name (`pallet_governance`).
pub struct GovernanceBench<T: Config>(pallet_governance::Pallet<T>);

/// The `#[benchmarks]`-generated `Benchmarking` impl target for the storage
/// suite (ADR-074): `set_manifest` and `remove_bucket`.
pub struct StorageBench<T: Config>(pallet_storage::Pallet<T>);

/// The workload requirements every benchmark asks for (1 core / 100 MB /
/// 10 GB -- the same figures `pallet-lease`'s hook tests seed), against an
/// offer with generous headroom so available capacity never becomes the
/// binding constraint: the scan's cost is the scoring path.
pub const REQ_CPU: u32 = 1_000;
pub const REQ_RAM: u64 = 100;
pub const REQ_STORAGE: u64 = 10;
const OFFER_CPU: u32 = 1_000_000;
const OFFER_RAM: u64 = 100_000;
const OFFER_STORAGE: u64 = 10_000;

/// ADR-045 §4's max-shape `delivery` argument (issue #229 slice 2): two
/// mailbox locators at the full 128-byte bound -- the heaviest
/// `schedule_workload` path (the DeliveryLocators insert), and the shape
/// the measured run carries so the fitted weight prices it. Deterministic
/// content: the chain stores opaque bounded bytes.
pub fn delivery() -> pallet_scheduling::BoundedDelivery {
    pallet_scheduling::BoundedDelivery::try_from(alloc::vec![
        [0x42u8; pallet_scheduling::MAX_DELIVERY_LOCATOR_LEN],
        [0x43u8; pallet_scheduling::MAX_DELIVERY_LOCATOR_LEN],
    ])
    .expect("two locators at the bound")
}

/// The empty (custodial v1) `delivery` argument (ADR-045 §4, issue #229
/// slice 2): no mailbox, no DeliveryLocators write -- the setup shape for
/// the benchmarks whose measured dispatch does not touch delivery.
pub fn no_delivery() -> pallet_scheduling::BoundedDelivery {
    pallet_scheduling::BoundedDelivery::default()
}

/// Funds an escrow on `lease_id`, scheduled by `consumer`.
pub fn fund_scheduled_escrow<T: Config>(consumer: &T::AccountId, lease_id: u64) {
    let record = pallet_scheduling::ScheduledLeases::<T>::get(lease_id).expect("setup recorded");
    let limits = pallet_escrow::UsageLimits {
        cpu_millicores: record.cpu,
        ram_mb: record.ram,
        storage_gb: record.storage,
        network_mb_per_second: 1,
    };
    fund_lease_escrow::<T>(consumer, lease_id, record.provider, limits);
}

/// Funds an escrow of the smallest amount on `consumer`'s lease.
pub fn fund_lease_escrow<T: Config>(
    consumer: &T::AccountId,
    lease_id: u64,
    provider: T::AccountId,
    limits: pallet_escrow::UsageLimits,
) {
    frame_support::assert_ok!(pallet_escrow::Pallet::<T>::fund_escrow(
        frame_system::RawOrigin::Signed(consumer.clone()).into(),
        lease_id,
        provider,
        <T as pallet_escrow::Config>::MinEscrowAmount::get(),
        pallet_escrow::PriceSchedule {
            cpu_core_second: 1,
            ram_mb_second: 0,
            storage_gb_second: 0,
            network_mb: 0,
        },
        1,
        limits,
    ));
}

/// A bounded byte string at its bound.
fn filled<S: Get<u32>>(byte: u8) -> frame_support::BoundedVec<u8, S> {
    alloc::vec![byte; S::get() as usize]
        .try_into()
        .expect("exactly the bound")
}

/// The mesh network every suite joins.
pub const MESH_TAG: [u8; 32] = [7; 32];

/// Fills `consumer`'s network with other members, each with its key, to one
/// short of `MaxNetworkMembers`, so the free-slot scan, the slot vector and the
/// search for a repeated key are at their largest.
pub fn fill_network<T: Config>(consumer: &T::AccountId) {
    let others = <T as pallet_mesh::Config>::MaxNetworkMembers::get() - 1;
    let slots: Vec<Option<u64>> = (0..others)
        .map(|i| {
            let lease_id = u64::MAX - u64::from(i);
            pallet_mesh::Memberships::<T>::insert(
                lease_id,
                pallet_mesh::Membership::<T> {
                    consumer: consumer.clone(),
                    network_tag: MESH_TAG,
                    slot: i as u8,
                    wg_public_key: Some([100 + i as u8; 32]),
                    deposit: <T as pallet_mesh::Config>::MembershipDeposit::get(),
                },
            );
            Some(lease_id)
        })
        .collect();
    let slots: frame_support::BoundedVec<
        Option<u64>,
        <T as pallet_mesh::Config>::MaxNetworkMembers,
    > = slots.try_into().expect("within the network bound");
    pallet_mesh::Networks::<T>::insert(consumer, MESH_TAG, slots);
}

/// Makes the lease the last member of a full network, so that ending it also
/// takes it out of the mesh.
pub fn join_full_network<T: Config>(consumer: &T::AccountId, lease_id: u64) {
    T::endow_account(consumer, BENCH_ENDOWMENT);
    fill_network::<T>(consumer);
    frame_support::assert_ok!(pallet_mesh::Pallet::<T>::join_network(
        frame_system::RawOrigin::Signed(consumer.clone()).into(),
        lease_id,
        MESH_TAG,
    ));
}

/// A real scheduled lease, still `Created`, with the max-shape delivery.
/// Returns (consumer, provider, lease id).
pub fn scheduled_lease_with_delivery<T: Config>() -> (T::AccountId, T::AccountId, u64) {
    setup_candidates::<T>(1);
    let consumer: T::AccountId = frame_benchmarking::account("tenant", 0, 0);
    T::endow_account(&consumer, BENCH_ENDOWMENT);
    let hash = workload_id_hash(9);
    frame_support::assert_ok!(pallet_scheduling::Pallet::<T>::schedule_workload(
        frame_system::RawOrigin::Signed(consumer.clone()).into(),
        hash,
        pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
        requirements(),
        constraints::<T>(),
        <T as pallet_openinfra_lease::Config>::MaxDuration::get(),
        pallet_scheduling::SPEC_VERSION_V1,
        delivery(),
    ));
    let lease_id = pallet_scheduling::ScheduledWorkloads::<T>::get(hash)
        .expect("setup scheduled")
        .lease_id;
    let provider = pallet_scheduling::ScheduledLeases::<T>::get(lease_id)
        .expect("setup recorded")
        .provider;
    (consumer, provider, lease_id)
}

/// Seeds `provider` with all candidate facts (registry status, offer,
/// committed ledger, reputation vector, and -- issue #229 slice 1 --
/// ADR-045 §3's encryption key) through the real pallets' storage, so
/// every read `score_candidate` performs per scanned mirror entry
/// (ADR-038 §3's reads + the v2 encryption-key read) resolves to a HIT
/// -- the measured per-candidate cost is the production worst case, not
/// an eligibility-miss shortcut. The measured `schedule_workload` run is
/// the v2 path (SPEC_VERSION_V2), which consults the key per candidate;
/// v1-path setup calls never read it, so seeding it everywhere is
/// harmless and keeps one seed helper for all suites.
pub fn seed_candidate<T: Config>(provider: &T::AccountId) {
    pallet_provider_registry::Providers::<T>::insert(
        provider,
        pallet_provider_registry::Provider {
            owner: provider.clone(),
            public_key: [0u8; 32],
            status: pallet_provider_registry::ProviderStatus::Active,
        },
    );
    // ADR-045 §3's hybrid X-Wing key (ENCRYPTION_KEY_LEN = 1216 bytes,
    // opaque on-chain -- any non-zero value is a valid seed for the
    // read-set measurement).
    pallet_provider_registry::EncryptionKeys::<T>::insert(
        provider,
        [0x07u8; pallet_provider_registry::ENCRYPTION_KEY_LEN],
    );
    pallet_resource_market::Offers::<T>::insert(
        provider,
        pallet_resource_market::ResourceOffer {
            cpu: OFFER_CPU,
            ram: OFFER_RAM,
            storage: OFFER_STORAGE,
            // The largest offer record: every bounded field at its bound.
            capabilities: filled(b'c'),
            zone: filled(b'z'),
            virtualization_capable: true,
            gpu_count: <T as pallet_resource_market::Config>::MaxGpusPerOffer::get(),
            gpu_class: filled(b'g'),
        },
    );
    // ADR-054: the committed-GPU read is a hit, like the ledger's below.
    pallet_resource_market::CommittedGpus::<T>::insert(provider, 1);
    // ValueQuery ledger: seeded explicitly so the scan's committed-ledger
    // read is a hit like production's, not a default-valued miss.
    pallet_resource_market::Committed::<T>::insert(
        provider,
        pallet_resource_market::CapacityCommitment {
            cpu: 0,
            ram: 0,
            storage: 0,
        },
    );
    pallet_reputation::ReputationVectors::<T>::insert(
        provider,
        pallet_reputation::ReputationVector {
            compute: 500,
            storage: 500,
            network: 500,
            availability: 500,
            reliability: 500,
            global: 500,
        },
    );
}

/// The requirements argument every benchmark passes.
pub fn requirements() -> pallet_scheduling::BoundedRequirements {
    pallet_scheduling::BoundedRequirements {
        cpu_millicores: REQ_CPU,
        ram_mb: REQ_RAM,
        storage_gb: REQ_STORAGE,
        // ADR-054: a GPU request takes the extra read per candidate and the
        // two extra writes, so it is the path the weight is measured on.
        gpu_count: 1,
    }
}

/// A full-length zone, a reputation floor and a VM requirement, so every
/// filter runs: the constraint set every seeded candidate satisfies.
pub fn constraints<T: Config>() -> pallet_scheduling::BoundedConstraints<T> {
    pallet_scheduling::BoundedConstraints {
        required_zone: filled(b'z'),
        min_reputation_bps: 1,
        requires_vm: true,
    }
}

/// A deterministic, distinct workload id hash per call site index -- the
/// idempotency key is per-instance state (the framework wipes between
/// repeats), so a fixed per-benchmark hash is correct and reproducible.
pub fn workload_id_hash(seed: u8) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash[0] = seed;
    hash
}

/// The full `schedule_workload` setup: ADR-038 §8's flag on + `n`
/// fully-fact candidates in the bounded mirror.
pub fn setup_candidates<T: Config>(n: u32) {
    pallet_scheduling::OnChainSchedulingEnabled::<T>::put(true);
    let providers: Vec<T::AccountId> = (0..n)
        .map(|i| frame_benchmarking::account("provider", i, 0))
        .collect();
    for provider in &providers {
        seed_candidate::<T>(provider);
    }
    let set: frame_support::BoundedVec<T::AccountId, T::MaxSchedulableProviders> = providers
        .try_into()
        .expect("n <= MAX_CANDIDATES == the runtime's MaxSchedulableProviders");
    pallet_scheduling::SchedulableProviders::<T>::put(set);
}

/// The scheduling mirror one short of its bound, plus `member` as its last
/// entry: with no `member`, the list a provider joins in the last free slot.
pub fn fill_mirror<T: Config>(member: Option<&T::AccountId>) {
    let others = MAX_CANDIDATES - 1;
    let set: Vec<T::AccountId> = (0..others)
        .map(|i| frame_benchmarking::account("mirror", i, 0))
        .chain(member.cloned())
        .collect();
    let set: frame_support::BoundedVec<T::AccountId, T::MaxSchedulableProviders> = set
        .try_into()
        .expect("at most MAX_CANDIDATES, the runtime's MaxSchedulableProviders");
    pallet_scheduling::SchedulableProviders::<T>::put(set);
}

pub mod authorities;
pub mod availability;
pub mod benchmarks;
pub mod epoch;
pub mod escrow;
pub mod gateway;
pub mod keys;
pub mod market;
pub mod mesh;
pub mod queue_registry;
pub mod ratings;
pub mod rewards;
pub mod slashing;
