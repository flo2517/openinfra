//! The suite itself. Three `#[benchmarks]` modules: the five
//! `pallet-scheduling` extrinsics (ADR-038 §3's hard requirement), the
//! `pallet-lease` terminal path (PR #272 review O-2, issue #253 item 2)
//! with `request_completion` (ADR-045 §5, issue #229 slice 1), and
//! `pallet-provider-registry::set_encryption_key` (ADR-045 §3, issue
//! #229 slice 1).
//!
//! Every measured dispatch runs at `T = Runtime` (the runtime's
//! `Benchmark` impl), so the seams resolve to the production wiring:
//! `schedule_workload`'s candidate reads go through the runtime's real
//! bridges into provider-registry/resource-market/reputation, and the
//! lease terminal transition fires the runtime's real `OnLeaseTerminal`
//! bridge (capacity release + terminal-block record). The setup writes
//! real storage through the real pallets' types -- no mock stands in for
//! any measured path.

// The `#[benchmarks]` attribute macro (and the v2 suite idioms) must be in
// scope at the module DECLARATIONS below -- the attribute is resolved
// where the `mod` item stands, not inside it.
use frame_benchmarking::v2::*;

/// The five `pallet-scheduling` extrinsics. Registered by the runtime
/// under the pallet's own name (`define_benchmarks!` entry
/// `[pallet_scheduling, SchedulingBench::<Runtime>]`), so the CLI surface
/// is `benchmark pallet --pallet=pallet_scheduling`.
#[benchmarks]
mod scheduling {
    use crate::{
        constraints, delivery, no_delivery, requirements, setup_candidates, workload_id_hash,
        Config, SchedulingBench as Pallet, BENCH_ENDOWMENT, MAX_CANDIDATES, MAX_REPLICAS, REQ_CPU,
        REQ_RAM, REQ_STORAGE,
    };
    use alloc::vec::Vec;
    use frame_benchmarking::v2::*;
    use frame_support::{assert_ok, traits::Get};
    use frame_system::RawOrigin;
    use pallet_scheduling::Call;
    use sp_runtime::traits::Saturating;

    /// ADR-038 §3's O(N) decision extrinsic, benchmarked in the shape the
    /// ADR names: `base_weight + N * per_candidate_weight`. The `n`
    /// component drives the bounded mirror's fill level; every candidate
    /// carries all candidate facts (see `seed_candidate`), so the fitted
    /// per-candidate term is the production worst case -- the full scan +
    /// scoring path -- not an eligibility-miss shortcut.
    ///
    /// Issue #229 slice 1 (ADR-045 §3): the measured run is the V2 path
    /// (`SPEC_VERSION_V2`), the heavier of the two -- its per-candidate
    /// read set includes the encryption-key lookup that excludes key-less
    /// providers from tenant-signed requests (5 reads/candidate vs v1's
    /// 4). One weight covers both versions (FRAME charges one weight per
    /// call), so v1 carries the upper bound -- the conservative direction.
    ///
    /// Issue #229 slice 2 (ADR-045 §4): the measured run carries the
    /// max-shape `delivery` argument (two 128-byte locators) -- the
    /// heaviest argument shape, so the DeliveryLocators insert is inside
    /// the measured write set (an empty argument -- the custodial v1
    /// shape -- saves the write; the fitted weight stays the upper bound).
    #[benchmark]
    fn schedule_workload(n: Linear<1, MAX_CANDIDATES>) {
        setup_candidates::<T>(n);
        let caller = whitelisted_caller::<T::AccountId>();
        // ADR-046 §3 (issue #230): the deposit hold is Exact -- the
        // measured dispatch needs the caller's free balance.
        T::endow_account(&caller, BENCH_ENDOWMENT);
        let hash = workload_id_hash(1);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(caller.clone()),
            hash,
            pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
            requirements(),
            constraints::<T>(),
            // The lease seam's duration bound (the runtime's
            // MaxLeaseDuration): non-zero, in range, and its value does
            // not change the measured read/write set.
            <T as pallet_openinfra_lease::Config>::MaxDuration::get(),
            // ADR-045 §3: the v2 path -- the heavier per-candidate read
            // set (the encryption-key lookup), measured per candidate.
            pallet_scheduling::SPEC_VERSION_V2,
            // ADR-045 §4: the max-shape delivery -- the DeliveryLocators
            // insert is measured (see the doc above).
            delivery(),
        );

        // The decision, the reverse index, the delivery locators, and the
        // winner's reservation all committed in the one dispatch.
        let scheduled =
            pallet_scheduling::ScheduledWorkloads::<T>::get(hash).expect("decision committed");
        let record = pallet_scheduling::ScheduledLeases::<T>::get(scheduled.lease_id)
            .expect("reverse index committed");
        assert_eq!(
            pallet_scheduling::DeliveryLocators::<T>::get(scheduled.lease_id),
            Some(delivery()),
            "the max-shape delivery was stored per lease"
        );
        assert_eq!(
            pallet_resource_market::Committed::<T>::get(&record.provider),
            pallet_resource_market::CapacityCommitment {
                cpu: REQ_CPU,
                ram: REQ_RAM,
                storage: REQ_STORAGE,
            },
            "the winner's capacity was reserved exactly once"
        );
    }

    /// ADR-038 §2's capacity-release path: a real scheduled lease (the
    /// full `schedule_workload` decision, unmeasured), the block number
    /// advanced past `DeploymentTimeout`, then the measured abandon. The
    /// setup carries the max-shape delivery (ADR-045 §4, issue #229
    /// slice 2) so the measured abandon includes the DeliveryLocators
    /// removal with a PRESENT key -- the worst case of the unconditional
    /// kill -- and the assertion pins it. The lease was started, so its provider
    /// abandons it and it ends too, through the terminal hook (ADR-045
    /// Amendment 13): the heavier of the two arms.
    #[benchmark]
    fn abandon_unstarted_lease() {
        setup_candidates::<T>(1);
        let caller = whitelisted_caller::<T::AccountId>();
        // ADR-046 §3 (issue #230): the setup's schedule_workload holds
        // the deposit from the caller (Exact).
        T::endow_account(&caller, BENCH_ENDOWMENT);
        let hash = workload_id_hash(2);
        assert_ok!(pallet_scheduling::Pallet::<T>::schedule_workload(
            RawOrigin::Signed(caller.clone()).into(),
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
        crate::join_full_network::<T>(&caller, lease_id);
        assert_ok!(pallet_openinfra_lease::Pallet::<T>::activate_lease(
            RawOrigin::Signed(provider.clone()).into(),
            lease_id
        ));
        // Past the extrinsic's own window (its saturating check).
        let now = frame_system::Pallet::<T>::block_number();
        frame_system::Pallet::<T>::set_block_number(
            now.saturating_add(T::DeploymentTimeout::get()),
        );

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()), lease_id);

        assert!(
            pallet_scheduling::ScheduledLeases::<T>::get(lease_id).is_none(),
            "the reverse index entry was removed"
        );
        assert_eq!(
            pallet_scheduling::DeliveryLocators::<T>::get(lease_id),
            None,
            "the delivery locators were removed with the record (ADR-045 §4)"
        );
        assert_eq!(
            pallet_resource_market::Committed::<T>::get(&provider),
            pallet_resource_market::CapacityCommitment::default(),
            "the reservation was released"
        );
    }

    /// ADR-045 Amendment 7: the tenant cancels inside the fee window -- the
    /// abandon setup plus a funded escrow, so the deposit burn, the escrow
    /// refund and the mesh removal are all on the measured path.
    #[benchmark]
    fn cancel_unstarted_lease() {
        setup_candidates::<T>(1);
        let caller = whitelisted_caller::<T::AccountId>();
        T::endow_account(&caller, BENCH_ENDOWMENT);
        let hash = workload_id_hash(2);
        assert_ok!(pallet_scheduling::Pallet::<T>::schedule_workload(
            RawOrigin::Signed(caller.clone()).into(),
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
        crate::join_full_network::<T>(&caller, lease_id);
        crate::fund_scheduled_escrow::<T>(&caller, lease_id);

        #[extrinsic_call]
        _(RawOrigin::Signed(caller), lease_id);

        assert!(
            pallet_scheduling::ScheduledLeases::<T>::get(lease_id).is_none(),
            "the reverse index entry was removed"
        );
        assert_eq!(
            pallet_resource_market::Committed::<T>::get(&provider),
            pallet_resource_market::CapacityCommitment::default(),
            "the reservation was released"
        );
        assert_eq!(
            pallet_escrow::Escrows::<T>::get(lease_id)
                .expect("the escrow stays on record")
                .state,
            pallet_escrow::EscrowState::Refunded,
            "the escrow was refunded"
        );
    }

    /// The trusted-relayer confirmation writer: a real scheduled and
    /// activated lease (OQ6's gate passes), then the measured
    /// governance-gated confirmation.
    #[benchmark]
    fn confirm_deployed() {
        setup_candidates::<T>(1);
        let lease_id = scheduled_lease::<T>(workload_id_hash(3));

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            lease_id,
        );

        // The marker records THIS dispatch's block (the benchmark does not
        // advance blocks inside a dispatch).
        assert_eq!(
            pallet_scheduling::DeployConfirmations::<T>::get(lease_id),
            frame_system::Pallet::<T>::block_number(),
            "the marker was written"
        );
    }

    /// ADR-044 §2's provider-signed confirmation: same setup, but the
    /// signer IS the scheduled provider (the extrinsic's own gate).
    #[benchmark]
    fn confirm_deployed_by_provider() {
        setup_candidates::<T>(1);
        let lease_id = scheduled_lease::<T>(workload_id_hash(4));
        let provider = pallet_scheduling::ScheduledLeases::<T>::get(lease_id)
            .expect("setup recorded")
            .provider;

        #[extrinsic_call]
        _(RawOrigin::Signed(provider), lease_id);

        assert_eq!(
            pallet_scheduling::DeployConfirmations::<T>::get(lease_id),
            frame_system::Pallet::<T>::block_number(),
            "the marker was written"
        );
    }

    /// ADR-038 §8's rollback flag: starts OFF in the setup so the measured
    /// call performs the real write, not a no-op rewrite.
    #[benchmark]
    fn set_on_chain_scheduling() {
        pallet_scheduling::OnChainSchedulingEnabled::<T>::put(false);

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(origin as <T as frame_system::Config>::RuntimeOrigin, true);

        assert!(
            pallet_scheduling::OnChainSchedulingEnabled::<T>::get(),
            "the flag was written"
        );
    }

    /// ADR-038 Amendments 1 and 2: the replica-group extrinsic, measured at N
    /// replicas over C candidates, which every replica scans, each carrying the max-shape delivery (two
    /// locators). The group's own writes (N leases, N reverse-index entries,
    /// N delivery entries, the group record) are inside the measured
    /// dispatch. Tenant-signed (v2): the heavier read set and the delivery
    /// writes.
    #[benchmark]
    fn schedule_replica_group(n: Linear<1, MAX_REPLICAS>, c: Linear<MAX_REPLICAS, MAX_CANDIDATES>) {
        setup_candidates::<T>(c);
        let caller = whitelisted_caller::<T::AccountId>();
        T::endow_account(&caller, BENCH_ENDOWMENT);
        let hashes: Vec<[u8; 32]> = (1..=n).map(|seed| workload_id_hash(seed as u8)).collect();
        let bounded: frame_support::BoundedVec<
            [u8; 32],
            <T as pallet_scheduling::Config>::MaxReplicasPerGroup,
        > = hashes.clone().try_into().expect("n <= MaxReplicasPerGroup");
        let deliveries: frame_support::BoundedVec<
            pallet_scheduling::BoundedDelivery,
            <T as pallet_scheduling::Config>::MaxReplicasPerGroup,
        > = (0..n)
            .map(|_| delivery())
            .collect::<Vec<_>>()
            .try_into()
            .expect("n <= MaxReplicasPerGroup");
        let commitment = [0xC0u8; 32];

        #[extrinsic_call]
        _(
            RawOrigin::Signed(caller.clone()),
            commitment,
            bounded,
            deliveries,
            pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
            requirements(),
            constraints::<T>(),
            <T as pallet_openinfra_lease::Config>::MaxDuration::get(),
            pallet_scheduling::SPEC_VERSION_V2,
        );

        let group = pallet_scheduling::ScheduledGroups::<T>::get(&caller, commitment)
            .expect("group committed");
        assert_eq!(group.lease_ids.len() as u32, n, "one lease per replica");
        for lease_id in group.lease_ids.iter() {
            assert!(
                pallet_scheduling::DeliveryLocators::<T>::get(lease_id).is_some(),
                "each replica's delivery is stored under its own lease"
            );
        }
    }

    /// Shared setup for the confirmation benchmarks: one candidate + a
    /// real `schedule_workload` decision; returns the lease id. The
    /// delivery argument is the empty v1 shape -- the measured
    /// confirmation dispatches do not touch delivery.
    fn scheduled_lease<T: Config>(hash: [u8; 32]) -> u64 {
        let caller = whitelisted_caller::<T::AccountId>();
        // ADR-046 §3 (issue #230): the setup's schedule_workload holds
        // the deposit from the caller (Exact).
        T::endow_account(&caller, BENCH_ENDOWMENT);
        assert_ok!(pallet_scheduling::Pallet::<T>::schedule_workload(
            RawOrigin::Signed(caller).into(),
            hash,
            pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
            requirements(),
            constraints::<T>(),
            <T as pallet_openinfra_lease::Config>::MaxDuration::get(),
            // Unmeasured setup call: the v1 (custodial) path -- the
            // measured run above is the v2 one.
            pallet_scheduling::SPEC_VERSION_V1,
            no_delivery(),
        ));
        let lease_id = pallet_scheduling::ScheduledWorkloads::<T>::get(hash)
            .expect("setup scheduled")
            .lease_id;
        // OQ6's gate: only a started lease is confirmable, so the winner
        // activates it first (unmeasured).
        let provider = pallet_scheduling::ScheduledLeases::<T>::get(lease_id)
            .expect("setup recorded")
            .provider;
        assert_ok!(pallet_openinfra_lease::Pallet::<T>::activate_lease(
            RawOrigin::Signed(provider).into(),
            lease_id
        ));
        lease_id
    }
}

/// `pallet-lease`'s TERMINAL path (PR #272 review O-2, issue #253 item 2;
/// `expire_lease` since ADR-045 Amendment 2 removed `update_lease_state`):
/// the Active -> Expired transition with a real
/// scheduling record behind it, so the measured dispatch carries the hook's
/// full work -- `scheduled_reservation` (the ScheduledLeases read),
/// `release_capacity` (the Committed read + write), `record_terminal_block`
/// (the TerminalLeaseBlocks read + write), `clear_delivery` (the
/// DeliveryLocators removal, ADR-045 §4 / issue #229 slice 2 -- the setup
/// seeds the max-shape delivery so the removal runs against a PRESENT key),
/// and `release_scheduling` (ADR-046 §3/§4, issue #230 -- the scheduling
/// deposit release + pending-slot removal; the setup's schedule_workload
/// holds the deposit, so the measured terminal dispatch releases it)
/// -- through the runtime's REAL `OnLeaseTerminal` bridge (T = Runtime: no
/// mirror, no mock).
///
/// The other terminal arms (Active -> Completed through
/// `request_completion`, Disputed -> Completed through
/// `resolve_lease_dispute`) fire the identical hook keyed on the new state;
/// their measured cost is this one's.
#[benchmarks]
mod lease {
    use crate::{
        constraints, delivery, requirements, setup_candidates, workload_id_hash, Config,
        LeaseBench as Pallet, BENCH_ENDOWMENT,
    };
    use frame_benchmarking::v2::*;
    use frame_support::{assert_ok, traits::Get};
    use frame_system::RawOrigin;
    use pallet_openinfra_lease::{Call, LeaseState};

    /// A lease taken directly from an active provider.
    #[benchmark]
    fn create_lease() {
        let provider: T::AccountId = account("provider", 0, 0);
        crate::seed_candidate::<T>(&provider);
        let caller = whitelisted_caller::<T::AccountId>();

        #[extrinsic_call]
        _(
            RawOrigin::Signed(caller),
            1,
            provider,
            [1; 32],
            <T as pallet_openinfra_lease::Config>::MaxDuration::get(),
        );

        assert!(pallet_openinfra_lease::Leases::<T>::contains_key(1));
    }

    /// ADR-045 Amendment 2's provider-signed start: `Created -> Active`.
    /// The lighter arm (no terminal hook), measured so the runtime's
    /// derived weight can be re-fit from a real run.
    #[benchmark]
    fn activate_lease() {
        setup_candidates::<T>(1);
        let hash = workload_id_hash(4);
        let caller = whitelisted_caller::<T::AccountId>();
        T::endow_account(&caller, BENCH_ENDOWMENT);
        assert_ok!(pallet_scheduling::Pallet::<T>::schedule_workload(
            RawOrigin::Signed(caller).into(),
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

        #[extrinsic_call]
        _(RawOrigin::Signed(provider), lease_id);

        assert_eq!(
            pallet_openinfra_lease::Leases::<T>::get(lease_id)
                .expect("lease exists")
                .state,
            LeaseState::Active,
            "the provider's activation committed"
        );
    }

    /// ADR-045 Amendment 2's permissionless expiry: `Active -> Expired`
    /// after the deadline, the TERMINAL arm (the hook fires), signed by an
    /// unrelated account.
    #[benchmark]
    fn expire_lease() {
        // A real scheduled lease: the full schedule_workload decision
        // (record + committed capacity + the max-shape ADR-045 §4
        // delivery locators, so the measured terminal dispatch carries
        // the hook's locator removal with a PRESENT key -- the worst
        // case), moved to Active so the measured transition is the
        // terminal Active -> Expired arm.
        setup_candidates::<T>(1);
        let hash = workload_id_hash(5);
        let caller = whitelisted_caller::<T::AccountId>();
        // ADR-046 §3 (issue #230): the setup's schedule_workload holds
        // the deposit from the caller (Exact); the measured terminal
        // dispatch's release_scheduling effect releases it.
        T::endow_account(&caller, BENCH_ENDOWMENT);
        assert_ok!(pallet_scheduling::Pallet::<T>::schedule_workload(
            RawOrigin::Signed(caller.clone()).into(),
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
        crate::join_full_network::<T>(&caller, lease_id);
        assert_ok!(pallet_openinfra_lease::Pallet::<T>::activate_lease(
            RawOrigin::Signed(provider.clone()).into(),
            lease_id
        ));

        let end = pallet_openinfra_lease::Leases::<T>::get(lease_id)
            .expect("lease exists")
            .end;
        frame_system::Pallet::<T>::set_block_number(end);
        let anyone: T::AccountId = account("anyone", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(anyone), lease_id);

        // The hook's real effects, on the real ledgers: the lease is
        // terminal, the record's committed amounts are released, the
        // transition's block is recorded, and the ADR-045 §4 delivery
        // locators are removed.
        assert_eq!(
            pallet_openinfra_lease::Leases::<T>::get(lease_id)
                .expect("lease exists")
                .state,
            LeaseState::Expired,
            "the transition committed"
        );
        assert_eq!(
            pallet_resource_market::Committed::<T>::get(&provider),
            pallet_resource_market::CapacityCommitment::default(),
            "the hook released the record's committed amounts"
        );
        assert_eq!(
            pallet_scheduling::TerminalLeaseBlocks::<T>::get(lease_id),
            Some(frame_system::Pallet::<T>::block_number()),
            "the hook recorded the terminal block"
        );
        assert_eq!(
            pallet_scheduling::DeliveryLocators::<T>::get(lease_id),
            None,
            "the hook removed the delivery locators (ADR-045 §4)"
        );
    }

    /// ADR-045 §5's consumer-signed stop (issue #229 slice 1): the
    /// measured dispatch is the lease's own `consumer` completing its
    /// `Active` lease -- the same terminal arm `expire_lease` runs
    /// (the #252 hook fires: capacity released, terminal block recorded,
    /// ADR-045 §4 delivery locators removed -- the setup seeds the
    /// max-shape delivery), so the measured read/write set is the
    /// terminal path's, through the runtime's REAL `OnLeaseTerminal`
    /// bridge at T = Runtime.
    #[benchmark]
    fn request_completion() {
        setup_candidates::<T>(1);
        let hash = workload_id_hash(6);
        let caller = whitelisted_caller::<T::AccountId>();
        // ADR-046 §3 (issue #230): the setup's schedule_workload holds
        // the deposit from the caller (Exact); the measured stop's
        // release_scheduling effect releases it.
        T::endow_account(&caller, BENCH_ENDOWMENT);
        assert_ok!(pallet_scheduling::Pallet::<T>::schedule_workload(
            RawOrigin::Signed(caller.clone()).into(),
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
        crate::join_full_network::<T>(&caller, lease_id);
        assert_ok!(pallet_openinfra_lease::Pallet::<T>::activate_lease(
            RawOrigin::Signed(provider.clone()).into(),
            lease_id
        ));

        #[extrinsic_call]
        _(RawOrigin::Signed(caller), lease_id);

        // The consumer's stop committed the terminal transition, and the
        // hook's effects ran on the real ledgers exactly as the root
        // path's.
        assert_eq!(
            pallet_openinfra_lease::Leases::<T>::get(lease_id)
                .expect("lease exists")
                .state,
            LeaseState::Completed,
            "the consumer's stop committed"
        );
        assert_eq!(
            pallet_resource_market::Committed::<T>::get(&provider),
            pallet_resource_market::CapacityCommitment::default(),
            "the hook released the record's committed amounts"
        );
        assert_eq!(
            pallet_scheduling::TerminalLeaseBlocks::<T>::get(lease_id),
            Some(frame_system::Pallet::<T>::block_number()),
            "the hook recorded the terminal block"
        );
        assert_eq!(
            pallet_scheduling::DeliveryLocators::<T>::get(lease_id),
            None,
            "the hook removed the delivery locators (ADR-045 §4)"
        );
    }

    /// ADR-045 Amendment 11: a lease of `create_lease` with a funded escrow,
    /// closed by another account once it is old enough.
    #[benchmark]
    fn close_unstarted_lease() {
        setup_candidates::<T>(1);
        let provider = pallet_scheduling::SchedulableProviders::<T>::get()[0].clone();
        let caller = whitelisted_caller::<T::AccountId>();
        let consumer: T::AccountId = account("consumer", 0, 0);
        T::endow_account(&consumer, BENCH_ENDOWMENT);
        let lease_id = 1;
        assert_ok!(pallet_openinfra_lease::Pallet::<T>::create_lease(
            RawOrigin::Signed(consumer.clone()).into(),
            lease_id,
            provider.clone(),
            [1; 32],
            <T as pallet_openinfra_lease::Config>::MaxDuration::get(),
        ));
        let limits = pallet_escrow::UsageLimits {
            cpu_millicores: 1_000,
            ram_mb: 1_024,
            storage_gb: 1,
            network_mb_per_second: 1,
        };
        crate::fund_lease_escrow::<T>(&consumer, lease_id, provider, limits);
        frame_system::Pallet::<T>::set_block_number(
            frame_system::Pallet::<T>::block_number()
                + <T as pallet_openinfra_lease::Config>::UnstartedTimeout::get(),
        );

        #[extrinsic_call]
        _(RawOrigin::Signed(caller), lease_id);

        assert_eq!(
            pallet_escrow::Escrows::<T>::get(lease_id)
                .expect("the escrow stays on record")
                .state,
            pallet_escrow::EscrowState::Refunded
        );
    }

    /// An `Active` scheduled lease that is also a mesh member, so that a
    /// terminal transition removes the delivery locators, releases the
    /// capacity and leaves the network. Returns (consumer, lease id).
    fn active_member<T: Config>() -> (T::AccountId, u64) {
        let (consumer, provider, lease_id) = crate::scheduled_lease_with_delivery::<T>();
        crate::join_full_network::<T>(&consumer, lease_id);
        assert_ok!(pallet_openinfra_lease::Pallet::<T>::activate_lease(
            RawOrigin::Signed(provider).into(),
            lease_id
        ));
        (consumer, lease_id)
    }

    #[benchmark]
    fn dispute_lease() {
        let (consumer, lease_id) = active_member::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(consumer), lease_id, [1; 32]);

        assert_eq!(
            pallet_openinfra_lease::Leases::<T>::get(lease_id).map(|l| l.state),
            Some(LeaseState::Disputed)
        );
    }

    #[benchmark]
    fn resolve_lease_dispute() {
        let (consumer, lease_id) = active_member::<T>();
        assert_ok!(pallet_openinfra_lease::Pallet::<T>::dispute_lease(
            RawOrigin::Signed(consumer).into(),
            lease_id,
            [1; 32],
        ));
        let origin = <T as Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            lease_id,
        );

        assert!(!pallet_mesh::Memberships::<T>::contains_key(lease_id));
    }
}

/// `pallet-provider-registry::set_encryption_key` (ADR-045 §3, issue
/// #229 slice 1): ADR-045 §3's dedicated hybrid encryption key is a NEW
/// permissionless extrinsic, so per the #253/ADR-038 §3 discipline it is
/// benchmarked, not stubbed. Registered by the runtime under the pallet's
/// own name (`define_benchmarks!` entry
/// `[pallet_provider_registry, ProviderRegistryBench::<Runtime>]`), so
/// the CLI surface is `benchmark pallet --pallet=pallet_provider_registry`
/// -- the Benchmarks CI job's `--pallet` list must gain that name for the
/// job to measure it (named follow-up in the PR; .github is out of this
/// slice's authorized surface).
///
/// The measured dispatch is the FIRST publish (no prior key): the
/// Providers registration read (the call's own gate) + ADR-046 §3's
/// deposit hold (issue #230 -- the Exact hold from the provider's free
/// balance, hence the endowed setup account) + the EncryptionKeys insert
/// + the events. Rotation (overwrite) is STRICTLY cheaper -- the
/// idempotency check skips the hold -- so one weight (the first-set
/// worst case) covers both, the repo's upper-bound convention.
#[benchmarks]
mod provider_registry {
    use crate::{Config, ProviderRegistryBench as Pallet, BENCH_ENDOWMENT};
    use frame_system::RawOrigin;
    use pallet_provider_registry::Call;

    /// A provider of `status`, bonded at the minimum with the funds reserved.
    fn bonded<T: Config>(
        status: pallet_provider_registry::ProviderStatus,
        bond: pallet_provider_registry::BondStatus<frame_system::pallet_prelude::BlockNumberFor<T>>,
    ) -> T::AccountId {
        use frame_support::traits::{Get, ReservableCurrency};
        let provider: T::AccountId = frame_benchmarking::account("provider", 0, 0);
        crate::seed_candidate::<T>(&provider);
        pallet_provider_registry::Providers::<T>::mutate(&provider, |record| {
            record.as_mut().expect("seeded").status = status;
        });
        T::endow_account(&provider, BENCH_ENDOWMENT);
        let stake = <T as pallet_provider_registry::Config>::MinStake::get();
        <T as pallet_provider_registry::Config>::Currency::reserve(&provider, stake)
            .expect("endowed");
        pallet_provider_registry::ProviderBonds::<T>::insert(
            &provider,
            pallet_provider_registry::BondRecord {
                stake,
                status: bond,
            },
        );
        provider
    }

    fn status_of<T: Config>(provider: &T::AccountId) -> pallet_provider_registry::ProviderStatus {
        pallet_provider_registry::Providers::<T>::get(provider)
            .expect("registered")
            .status
    }

    #[benchmark]
    fn register_provider() {
        let provider: T::AccountId = frame_benchmarking::account("provider", 0, 0);
        let public_key: [u8; 32] = frame_support::pallet_prelude::Encode::encode(&provider)
            .try_into()
            .expect("32 bytes");

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()), public_key);

        assert!(pallet_provider_registry::Providers::<T>::contains_key(
            &provider
        ));
    }

    /// Reinstatement: the bond is read and the provider joins the mirror, in
    /// its last free slot.
    #[benchmark]
    fn set_status() {
        use pallet_provider_registry::{BondStatus, ProviderStatus};
        let provider = bonded::<T>(ProviderStatus::Suspended, BondStatus::Active);
        crate::fill_mirror::<T>(None);

        #[extrinsic_call]
        _(
            T::governance_origin() as <T as frame_system::Config>::RuntimeOrigin,
            provider.clone(),
            ProviderStatus::Active,
        );

        assert_eq!(status_of::<T>(&provider), ProviderStatus::Active);
    }

    #[benchmark]
    fn bond_stake() {
        use frame_support::traits::Get;
        let provider: T::AccountId = frame_benchmarking::account("provider", 0, 0);
        crate::seed_candidate::<T>(&provider);
        T::endow_account(&provider, BENCH_ENDOWMENT);
        let amount = <T as pallet_provider_registry::Config>::MinStake::get();

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()), amount);

        assert!(pallet_provider_registry::ProviderBonds::<T>::contains_key(
            &provider
        ));
    }

    /// The mirror's last member leaves it.
    #[benchmark]
    fn request_unbond() {
        use pallet_provider_registry::{BondStatus, ProviderStatus};
        let provider = bonded::<T>(ProviderStatus::Active, BondStatus::Active);
        crate::fill_mirror::<T>(Some(&provider));

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()));

        assert_eq!(status_of::<T>(&provider), ProviderStatus::Verified);
        assert!(!pallet_scheduling::SchedulableProviders::<T>::get().contains(&provider));
    }

    #[benchmark]
    fn withdraw_unbonded() {
        use pallet_provider_registry::{BondStatus, ProviderStatus};
        let provider = bonded::<T>(
            ProviderStatus::Verified,
            BondStatus::Exiting {
                available_at: 0u32.into(),
            },
        );

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()));

        assert!(!pallet_provider_registry::ProviderBonds::<T>::contains_key(
            &provider
        ));
    }

    #[benchmark]
    fn set_encryption_key() {
        // A registered provider: the call's only gate before the write.
        // The explicit type: `frame_benchmarking::account`'s generic does
        // not infer from the storage writes below (E0282 otherwise); the
        // AccountId resolves through T's frame_system bound (the crate's
        // Config superset trait declares no AccountId of its own).
        let provider: T::AccountId = frame_benchmarking::account("provider", 0, 0);
        // ADR-046 §3 (issue #230): the FIRST publish holds the
        // encryption-key deposit (Exact) -- the measured dispatch is the
        // first-set worst case.
        T::endow_account(&provider, BENCH_ENDOWMENT);
        pallet_provider_registry::Providers::<T>::insert(
            &provider,
            pallet_provider_registry::Provider {
                owner: provider.clone(),
                public_key: [0u8; 32],
                status: pallet_provider_registry::ProviderStatus::Registered,
            },
        );

        #[extrinsic_call]
        _(
            RawOrigin::Signed(provider.clone()),
            alloc::boxed::Box::new([0x07u8; pallet_provider_registry::ENCRYPTION_KEY_LEN]),
        );

        // The key committed: readable back, exactly as published.
        assert_eq!(
            pallet_provider_registry::EncryptionKeys::<T>::get(&provider)
                .expect("the key was stored"),
            [0x07u8; pallet_provider_registry::ENCRYPTION_KEY_LEN],
            "the published key is the one stored"
        );
    }

    /// ADR-049 §3 (stage C, issue #335): the provider's self-service,
    /// bond-gated `Verified -> Active`: the provider has an offer and joins
    /// the mirror, in its last free slot.
    #[benchmark]
    fn activate() {
        use pallet_provider_registry::{BondStatus, ProviderStatus};
        let provider = bonded::<T>(ProviderStatus::Verified, BondStatus::Active);
        crate::fill_mirror::<T>(None);

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()));

        assert_eq!(
            pallet_provider_registry::Providers::<T>::get(&provider)
                .expect("registered")
                .status,
            pallet_provider_registry::ProviderStatus::Active,
            "the provider activated itself"
        );
        assert!(pallet_scheduling::SchedulableProviders::<T>::get().contains(&provider));
    }
}

/// `pallet-governance`'s extrinsics (ADR-049 §1 / §8 stage A, issue
/// #333). Registered by the runtime under the pallet's own name
/// (`define_benchmarks!` entry `[pallet_governance, GovernanceBench::<Runtime>]`),
/// so the CLI surface is `benchmark pallet --pallet=pallet_governance`.
///
/// Every setup runs against the PRODUCTION shape: the full
/// `MaxValidators` (256) bonded set through the real
/// `pallet-network-validator` storage, and a stored call at the full
/// `MaxCallSize` -- the worst cases the declared weights must cover. `vote`
/// and `execute` measure the full-tally path: the proposal holds
/// `ceil(2n/3) - 1` approvals plus the rejections that fill the vote list
/// to `n - 1`, so the measured vote is the last one and the tally pays one
/// `is_active` read per approval.
#[benchmarks]
mod governance {
    use crate::{Config, GovernanceBench as Pallet};
    use alloc::vec::Vec;
    use frame_support::{pallet_prelude::Encode, traits::Get, BoundedVec};
    use frame_system::RawOrigin;
    use pallet_governance::{Call, Proposal, ProposalStatus};
    use sp_runtime::traits::Hash;

    use frame_benchmarking::v2::*;

    /// The validator accounts of the full bonded set.
    fn validators<T: Config>() -> Vec<T::AccountId> {
        let n = <T as pallet_governance::Config>::MaxVotes::get();
        (0..n).map(|i| account("validator", i, 0)).collect()
    }

    /// Seeds the full set and returns it.
    fn seed_validators<T: Config>() -> Vec<T::AccountId> {
        let set = validators::<T>();
        T::seed_active_validators(&set);
        set
    }

    /// A max-size call: its SCALE encoding is exactly `MaxCallSize` bytes.
    fn max_call<T: Config>() -> <T as pallet_governance::Config>::Proposal {
        // runtime-call pallet index (1) + call index (1) + compact length
        // prefix (2 bytes at this size) of `frame_system::remark`.
        let max = <T as pallet_governance::Config>::MaxCallSize::get();
        let call = T::remark_proposal(max - 4);
        assert_eq!(
            call.encode().len() as u32,
            max,
            "the benchmark call fills MaxCallSize exactly"
        );
        call
    }

    /// Stores a proposal by `proposer` holding the given votes, directly
    /// through the pallet's own storage types.
    fn store_proposal<T: Config>(
        proposer: &T::AccountId,
        status: ProposalStatus<frame_system::pallet_prelude::BlockNumberFor<T>>,
        votes: Vec<(T::AccountId, bool)>,
    ) -> u32 {
        let encoded: BoundedVec<u8, <T as pallet_governance::Config>::MaxCallSize> =
            max_call::<T>()
                .encode()
                .try_into()
                .expect("the benchmark call fits MaxCallSize");
        let call_hash = <T as frame_system::Config>::Hashing::hash(&encoded);
        let id = pallet_governance::NextProposalId::<T>::get();
        pallet_governance::NextProposalId::<T>::put(id + 1);
        pallet_governance::ActiveProposals::<T>::insert(proposer, 1u32);
        pallet_governance::Proposals::<T>::insert(
            id,
            Proposal {
                proposer: proposer.clone(),
                call: encoded,
                call_hash,
                created_at: frame_system::Pallet::<T>::block_number(),
                status,
                votes: votes.try_into().expect("within MaxVotes"),
            },
        );
        id
    }

    /// `ceil(2n / 3)`: the approvals a full tally needs.
    fn needed(n: u32) -> u32 {
        (2 * n).div_ceil(3)
    }

    /// Votes for the worst-case tally: `needed - 1` approvals then rejections
    /// up to `n - 1` entries, so the next approving vote crosses the
    /// threshold with a full vote list.
    fn near_threshold_votes<T: Config>(set: &[T::AccountId]) -> Vec<(T::AccountId, bool)> {
        let n = set.len() as u32;
        let approvals = needed(n) - 1;
        set.iter()
            .take((n - 1) as usize)
            .enumerate()
            .map(|(i, who)| (who.clone(), (i as u32) < approvals))
            .collect()
    }

    #[benchmark]
    fn admit_validator() {
        // The full active set, all admitted but the one being admitted.
        let set = seed_validators::<T>();
        let joining = set[set.len() - 1].clone();
        pallet_governance::Members::<T>::remove(&joining);
        let origin = T::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            joining.clone(),
        );

        assert!(pallet_governance::Members::<T>::contains_key(&joining));
    }

    #[benchmark]
    fn remove_member() {
        // A full membership: all but one active, plus the suspended member
        // being removed. The floor check walks the whole set.
        let mut set = validators::<T>();
        set.pop();
        T::seed_active_validators(&set);
        let leaving: T::AccountId = account("suspended", 0, 0);
        pallet_governance::Members::<T>::insert(&leaving, 0);
        let origin = T::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            leaving.clone(),
        );

        assert!(!pallet_governance::Members::<T>::contains_key(&leaving));
    }

    #[benchmark]
    fn propose() {
        let set = seed_validators::<T>();
        let proposer = set[0].clone();
        let call = max_call::<T>();

        #[extrinsic_call]
        _(
            RawOrigin::Signed(proposer.clone()),
            alloc::boxed::Box::new(call),
        );

        assert_eq!(pallet_governance::ActiveProposals::<T>::get(&proposer), 1);
        assert!(pallet_governance::Proposals::<T>::contains_key(0));
    }

    #[benchmark]
    fn vote() {
        let set = seed_validators::<T>();
        let id = store_proposal::<T>(
            &set[0],
            ProposalStatus::Voting,
            near_threshold_votes::<T>(&set),
        );
        // The last validator casts the approving vote: full tally, the
        // approval event, the status write.
        let voter = set[set.len() - 1].clone();

        #[extrinsic_call]
        _(RawOrigin::Signed(voter), id, true);

        assert!(matches!(
            pallet_governance::Proposals::<T>::get(id)
                .expect("still live")
                .status,
            ProposalStatus::Approved { .. }
        ));
    }

    #[benchmark]
    fn execute() {
        let set = seed_validators::<T>();
        let n = set.len() as u32;
        let votes: Vec<(T::AccountId, bool)> = set
            .iter()
            .take(needed(n) as usize)
            .map(|who| (who.clone(), true))
            .collect();
        let executable_at = frame_system::Pallet::<T>::block_number();
        let id = store_proposal::<T>(
            &set[0],
            ProposalStatus::Approved {
                executable_at,
                expires_at: executable_at
                    + <T as pallet_governance::Config>::ExecutionWindow::get(),
            },
            votes,
        );
        pallet_governance::EndedProposalCount::<T>::insert(true, 1);
        let caller: T::AccountId = account("caller", 0, 0);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(caller),
            id,
            frame_support::weights::Weight::MAX,
        );

        assert!(pallet_governance::Proposals::<T>::get(id).is_none());
        assert_eq!(pallet_governance::ActiveProposals::<T>::get(&set[0]), 0);
        assert_eq!(pallet_governance::EndedProposalCount::<T>::get(true), 2);
    }

    #[benchmark]
    fn expire() {
        let set = seed_validators::<T>();
        let id = store_proposal::<T>(
            &set[0],
            ProposalStatus::Voting,
            near_threshold_votes::<T>(&set),
        );
        pallet_governance::EndedProposalCount::<T>::insert(false, 1);
        frame_system::Pallet::<T>::set_block_number(
            frame_system::Pallet::<T>::block_number()
                + <T as pallet_governance::Config>::VotingPeriod::get(),
        );
        let caller: T::AccountId = account("caller", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(caller), id);

        assert!(pallet_governance::Proposals::<T>::get(id).is_none());
        assert_eq!(pallet_governance::EndedProposalCount::<T>::get(false), 2);
    }
}

/// `pallet-storage`'s extrinsics (ADR-074, ADR-080). `set_manifest` is measured on
/// its worst path: a first publication (the deposit hold) naming three
/// holders (three registry reads).
#[benchmarks]
mod storage {
    use crate::{Config, StorageBench as Pallet, BENCH_ENDOWMENT};
    use alloc::vec::Vec;
    use frame_support::traits::Get;
    use frame_support::BoundedVec;
    use frame_system::RawOrigin;
    use pallet_storage::Call;
    use sp_runtime::traits::SaturatedConversion;

    use frame_benchmarking::v2::*;

    fn holders<T: Config>(
    ) -> BoundedVec<T::AccountId, frame_support::traits::ConstU32<{ pallet_storage::MAX_HOLDERS }>>
    {
        let holders: Vec<T::AccountId> = (0..pallet_storage::MAX_HOLDERS)
            .map(|i| {
                let holder: T::AccountId = account("holder", i, 0);
                pallet_provider_registry::Providers::<T>::insert(
                    &holder,
                    pallet_provider_registry::pallet::Provider {
                        owner: holder.clone(),
                        public_key: [i as u8; 32],
                        status: pallet_provider_registry::pallet::ProviderStatus::Active,
                    },
                );
                holder
            })
            .collect();
        holders.try_into().expect("MAX_HOLDERS fits")
    }

    #[benchmark]
    fn set_manifest() {
        let tenant = whitelisted_caller::<T::AccountId>();
        T::endow_account(&tenant, BENCH_ENDOWMENT);
        let holders = holders::<T>();

        #[extrinsic_call]
        _(
            RawOrigin::Signed(tenant.clone()),
            [1; 32],
            1,
            [2; 16],
            [3; 32],
            holders,
        );

        assert!(pallet_storage::Buckets::<T>::get(&tenant, [1; 32]).is_some());
    }

    #[benchmark]
    fn remove_bucket() {
        let tenant = whitelisted_caller::<T::AccountId>();
        T::endow_account(&tenant, BENCH_ENDOWMENT);
        pallet_storage::Pallet::<T>::set_manifest(
            RawOrigin::Signed(tenant.clone()).into(),
            [1; 32],
            1,
            [2; 16],
            [3; 32],
            holders::<T>(),
        )
        .expect("the setup publishes");

        #[extrinsic_call]
        _(RawOrigin::Signed(tenant.clone()), [1; 32]);

        assert!(pallet_storage::Buckets::<T>::get(&tenant, [1; 32]).is_none());
    }

    const TENANT_ROOT: [u8; 32] = [4; 32];

    /// A node in good standing, and a tenant with funds.
    fn pair<T: Config>() -> (T::AccountId, T::AccountId) {
        let node = holders::<T>()[0].clone();
        let tenant: T::AccountId = account("tenant", 0, 0);
        T::endow_account(&tenant, BENCH_ENDOWMENT);
        (node, tenant)
    }

    /// Every new sequence brings another number of leaves.
    fn leaves(sequence: u64) -> u64 {
        u64::MAX - sequence
    }

    fn propose<T: Config>(node: &T::AccountId, tenant: &T::AccountId, sequence: u64) {
        pallet_storage::Pallet::<T>::propose_commitment(
            RawOrigin::Signed(tenant.clone()).into(),
            node.clone(),
            sequence,
            TENANT_ROOT,
            leaves(sequence),
        )
        .expect("the setup proposes");
    }

    fn accept<T: Config>(node: &T::AccountId, tenant: &T::AccountId, sequence: u64) {
        propose::<T>(node, tenant, sequence);
        pallet_storage::Pallet::<T>::accept_commitment(
            RawOrigin::Signed(node.clone()).into(),
            tenant.clone(),
            sequence,
            TENANT_ROOT,
            leaves(sequence),
        )
        .expect("the setup accepts");
    }

    fn go_to_window<T: Config>(window: u64) {
        let round = pallet_storage::commitments::first_round(window);
        let block = round * <T as pallet_network_validator::Config>::RoundLength::get();
        frame_system::Pallet::<T>::set_block_number(block.saturated_into());
    }

    /// No proposal is pending, so it holds a deposit.
    #[benchmark]
    fn propose_commitment() {
        let (node, tenant) = pair::<T>();
        accept::<T>(&node, &tenant, 1);
        go_to_window::<T>(2);
        accept::<T>(&node, &tenant, 2);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(tenant.clone()),
            node.clone(),
            3,
            TENANT_ROOT,
            leaves(3),
        );

        assert!(pallet_storage::Proposals::<T>::contains_key(&node, &tenant));
    }

    #[benchmark]
    fn withdraw_proposal() {
        let (node, tenant) = pair::<T>();
        propose::<T>(&node, &tenant, 1);

        #[extrinsic_call]
        _(RawOrigin::Signed(tenant.clone()), node.clone());

        assert!(!pallet_storage::Proposals::<T>::contains_key(
            &node, &tenant
        ));
    }

    /// Replaces terms in force, which the record then keeps next to the new.
    #[benchmark]
    fn accept_commitment() {
        let (node, tenant) = pair::<T>();
        accept::<T>(&node, &tenant, 1);
        go_to_window::<T>(2);
        accept::<T>(&node, &tenant, 2);
        go_to_window::<T>(4);
        propose::<T>(&node, &tenant, 3);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(node.clone()),
            tenant.clone(),
            3,
            TENANT_ROOT,
            leaves(3),
        );

        let commitment = pallet_storage::Commitments::<T>::get(&node, &tenant).expect("accepted");
        assert!(commitment.previous.is_some());
    }

    #[benchmark]
    fn end_commitment() {
        let (node, tenant) = pair::<T>();
        accept::<T>(&node, &tenant, 1);
        go_to_window::<T>(2);
        accept::<T>(&node, &tenant, 2);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(tenant.clone()),
            node.clone(),
            tenant.clone(),
        );

        let commitment = pallet_storage::Commitments::<T>::get(&node, &tenant).expect("kept");
        assert!(commitment.ending.is_some());
    }

    /// No proposal is pending, so the deposit goes back to the tenant.
    #[benchmark]
    fn clear_commitment() {
        let (node, tenant) = pair::<T>();
        accept::<T>(&node, &tenant, 1);
        go_to_window::<T>(2);
        accept::<T>(&node, &tenant, 2);
        pallet_storage::Pallet::<T>::end_commitment(
            RawOrigin::Signed(node.clone()).into(),
            node.clone(),
            tenant.clone(),
        )
        .expect("the setup ends it");
        go_to_window::<T>(3);
        let anyone = whitelisted_caller::<T::AccountId>();

        #[extrinsic_call]
        _(RawOrigin::Signed(anyone), node.clone(), tenant.clone());

        assert!(!pallet_storage::Commitments::<T>::contains_key(
            &node, &tenant
        ));
    }

    /// Every span but the last, which is in force.
    #[benchmark]
    fn prune_spans(n: Linear<1, { pallet_storage::MAX_PRUNED_SPANS }>) {
        let (node, tenant) = pair::<T>();
        for sequence in 1..=u64::from(n) + 1 {
            go_to_window::<T>(sequence);
            accept::<T>(&node, &tenant, sequence);
        }
        go_to_window::<T>(1_000_000);
        let anyone = whitelisted_caller::<T::AccountId>();

        #[extrinsic_call]
        _(RawOrigin::Signed(anyone), node.clone(), tenant.clone());

        assert_eq!(
            pallet_storage::SpanRanges::<T>::get(&node, &tenant).map(|range| range.first),
            Some(n)
        );
    }

    #[benchmark]
    fn remove_day() {
        let (node, _) = pair::<T>();
        pallet_storage::Days::<T>::insert(&node, 0, pallet_storage::DayRecord::default());
        go_to_window::<T>(1_000_000);
        let anyone = whitelisted_caller::<T::AccountId>();

        #[extrinsic_call]
        _(RawOrigin::Signed(anyone), node.clone(), 0);

        assert!(!pallet_storage::Days::<T>::contains_key(&node, 0));
    }
}
