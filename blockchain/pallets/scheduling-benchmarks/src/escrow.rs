//! `pallet-escrow`'s extrinsics (ADR-029 Amendment 1), each on its heaviest
//! path. An escrow holds at most two payout tranches, so the most one call can
//! pay out is both of them, with a protocol fee to a treasury. Statements carry
//! a real signature over the longest workload id.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct EscrowBench<T: crate::Config>(pallet_escrow::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{
        requirements, scheduled_lease_with_delivery, seed_candidate, Config, BENCH_ENDOWMENT,
        REQ_CPU, REQ_RAM, REQ_STORAGE,
    };
    use frame_benchmarking::v2::*;
    use frame_support::{
        traits::{fungible::hold::Mutate as MutateHold, Get, ReservableCurrency},
        BoundedVec,
    };
    use frame_system::{pallet_prelude::BlockNumberFor, RawOrigin};
    use pallet_escrow::{
        BillingTerms, Call, DisputeOutcome, EscrowRecord, EscrowState, HoldReason, MeteringSummary,
        OpenDispute, PayoutHold, PriceSchedule, QuarantinedEscrow, Tranche, UsageLimits,
        MAX_QUARANTINED_RAW_LEN,
    };
    use sp_runtime::{traits::Saturating, KeyTypeId};

    use super::EscrowBench as Pallet;

    type BalanceOf<T> = pallet_escrow::BalanceOf<T>;

    const LEASE: u64 = 1;
    const KEY: KeyTypeId = KeyTypeId(*b"escr");
    const PRICE: PriceSchedule = PriceSchedule {
        cpu_core_second: 1,
        ram_mb_second: 1,
        storage_gb_second: 1,
        network_mb: 1,
    };
    /// The escrow's cap, and each of its two held tranches.
    const CAP: u32 = 20_000;
    const TRANCHE: u32 = 5_000;

    struct Parties<T: Config> {
        payer: T::AccountId,
        provider: T::AccountId,
        /// The provider's signing key.
        key: sp_core::ed25519::Public,
    }

    /// Payer, registered provider with a signing key, and a treasury taking a
    /// fee, all with an account.
    fn parties<T: Config>() -> Parties<T> {
        let payer: T::AccountId = account("payer", 0, 0);
        let provider: T::AccountId = account("provider", 7, 0);
        let treasury: T::AccountId = account("treasury", 0, 0);
        for who in [&payer, &provider, &treasury] {
            T::endow_account(who, BENCH_ENDOWMENT);
        }
        seed_candidate::<T>(&provider);
        let key = sp_io::crypto::ed25519_generate(KEY, None);
        pallet_provider_registry::Providers::<T>::mutate(&provider, |record| {
            record.as_mut().expect("seeded").public_key = key.0;
        });
        pallet_escrow::FeeBasisPoints::<T>::put(500);
        pallet_escrow::TreasuryAccount::<T>::put(&treasury);
        Parties {
            payer,
            provider,
            key,
        }
    }

    /// A funded escrow with `charged` already billed and `reserve` still
    /// reserved from the payer.
    fn escrow<T: Config>(who: &Parties<T>, charged: u32, reserve: u32) -> EscrowRecord<T> {
        <T as pallet_escrow::Config>::Currency::reserve(&who.payer, reserve.into())
            .expect("the payer is endowed");
        pallet_escrow::PayerOpenEscrowCount::<T>::insert(&who.payer, 1);
        let zero: BlockNumberFor<T> = 0u32.into();
        EscrowRecord {
            payer: who.payer.clone(),
            provider: who.provider.clone(),
            lease_id: LEASE,
            max_charge: CAP.into(),
            price: PRICE,
            metering_schema_version: 1,
            last_evidence_sequence: 0,
            state: EscrowState::Funded,
            funded_at: zero,
            settled_at: None,
            disputed_once: false,
            cumulative_charged: charged.into(),
            last_period_end: 0,
            last_period_end_block: Some(zero),
            last_streamed_at: Some(zero),
        }
    }

    /// Two tranches, both past their release date once the block moves on.
    fn matured_holds<T: Config>(lease_id: u64) {
        let release_at: BlockNumberFor<T> = 1u32.into();
        pallet_escrow::PayoutHolds::<T>::insert(
            lease_id,
            PayoutHold::<BalanceOf<T>, _> {
                older: Tranche {
                    amount: TRANCHE.into(),
                    release_at,
                },
                newer: Some(Tranche {
                    amount: TRANCHE.into(),
                    release_at,
                }),
            },
        );
        frame_system::Pallet::<T>::set_block_number(10u32.into());
    }

    /// A real scheduled lease with its delivery, started: what the statement
    /// calls read, and what an accepted closing completes.
    fn active_lease<T: Config>() -> u64 {
        let (_, provider, lease_id) = scheduled_lease_with_delivery::<T>();
        frame_support::assert_ok!(pallet_openinfra_lease::Pallet::<T>::activate_lease(
            RawOrigin::Signed(provider).into(),
            lease_id,
        ));
        lease_id
    }

    /// `opener` holds the deposit of an open dispute raised now from `from`.
    fn open_dispute<T: Config>(lease_id: u64, opener: &T::AccountId, from: EscrowState) {
        let deposit = <T as pallet_escrow::Config>::DisputeDeposit::get();
        <<T as pallet_escrow::Config>::DepositHolds as MutateHold<T::AccountId>>::hold(
            &HoldReason::DisputeDeposit.into(),
            opener,
            deposit,
        )
        .expect("the opener is endowed");
        pallet_escrow::Disputes::<T>::insert(
            lease_id,
            OpenDispute {
                opener: opener.clone(),
                since: frame_system::Pallet::<T>::block_number(),
                from,
                deposit,
            },
        );
    }

    /// Far enough past the lapse of a dispute opened now that the call both
    /// applies it and pays the tranches held since before.
    fn pass_lapse<T: Config>() {
        let block = frame_system::Pallet::<T>::block_number()
            .saturating_add(<T as pallet_escrow::Config>::DisputeLapse::get())
            .saturating_add(<T as pallet_escrow::Config>::DisputeWindow::get())
            .saturating_add(1u32.into());
        frame_system::Pallet::<T>::set_block_number(block);
    }

    fn terms<T: Config>(lease_id: u64) {
        pallet_escrow::EscrowTerms::<T>::insert(
            lease_id,
            BillingTerms {
                limits: UsageLimits {
                    cpu_millicores: u32::MAX,
                    ram_mb: u64::MAX,
                    storage_gb: u64::MAX,
                    network_mb_per_second: u64::MAX,
                },
                funded_at_secs: 0,
            },
        );
        // The chain clock at 10_000 s, so the statement's hour is billable.
        pallet_timestamp::Now::<T>::put(<T as pallet_timestamp::Config>::Moment::from(
            10_000_000u32,
        ));
    }

    fn statement<T: Config>(
        who: &Parties<T>,
        lease_id: u64,
        final_statement: bool,
    ) -> MeteringSummary {
        let mut statement = MeteringSummary {
            workload_id: alloc::vec![b'w'; 64].try_into().expect("at the bound"),
            lease_id,
            sequence: 1,
            period_start: 0,
            period_end: 3_600,
            metering_schema_version: 1,
            cpu_core_seconds: 100,
            ram_mb_seconds: 100,
            storage_gb_seconds: 100,
            network_egress_mb: 50,
            network_ingress_mb: 50,
            gpu_seconds: u64::MAX,
            final_statement,
            signature: [0; 64],
        };
        let payload = pallet_escrow::Pallet::<T>::metering_signing_payload(&statement);
        statement.signature = sp_io::crypto::ed25519_sign(KEY, &who.key, &payload)
            .expect("the key is in the keystore")
            .0;
        statement
    }

    fn state<T: Config>() -> Option<EscrowState> {
        state_of::<T>(LEASE)
    }

    fn state_of<T: Config>(lease_id: u64) -> Option<EscrowState> {
        pallet_escrow::Escrows::<T>::get(lease_id).map(|escrow| escrow.state)
    }

    /// An escrow on a scheduled lease, so the parties and the resources are
    /// read from both the lease and its schedule.
    #[benchmark]
    fn fund_escrow() {
        let (payer, provider, lease_id) = scheduled_lease_with_delivery::<T>();
        debug_assert_eq!(requirements().cpu_millicores, REQ_CPU);
        let limits = UsageLimits {
            cpu_millicores: REQ_CPU,
            ram_mb: REQ_RAM,
            storage_gb: REQ_STORAGE,
            network_mb_per_second: u64::MAX,
        };
        let cap: BalanceOf<T> = <T as pallet_escrow::Config>::MinEscrowAmount::get();

        #[extrinsic_call]
        _(
            RawOrigin::Signed(payer),
            lease_id,
            provider,
            cap,
            PRICE,
            1,
            limits,
        );

        assert!(pallet_escrow::Escrows::<T>::contains_key(lease_id));
    }

    /// A statement over the remaining cap, after a lapsed dispute: the lapse
    /// applied, both held tranches paid, the new charge held, and the escrow
    /// degraded.
    #[benchmark]
    fn stream_settle() {
        let who = parties::<T>();
        let lease_id = active_lease::<T>();
        let mut record = escrow::<T>(&who, CAP - 10, 2 * TRANCHE + 10);
        record.state = EscrowState::Disputed;
        pallet_escrow::Escrows::<T>::insert(lease_id, record);
        matured_holds::<T>(lease_id);
        open_dispute::<T>(lease_id, &who.payer, EscrowState::Funded);
        pass_lapse::<T>();
        // The lease is still in its term.
        pallet_openinfra_lease::Leases::<T>::mutate_extant(lease_id, |lease| {
            lease.end = frame_system::Pallet::<T>::block_number().saturating_add(100u32.into())
        });
        terms::<T>(lease_id);
        let evidence = statement::<T>(&who, lease_id, false);
        let caller: T::AccountId = account("caller", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(caller), lease_id, evidence);

        assert_eq!(state_of::<T>(lease_id), Some(EscrowState::Degraded));
    }

    /// The final statement after a lapsed dispute: the lapse applied, both
    /// held tranches paid, the last charge held, the unused cap returned and
    /// the lease completed with all its terminal effects, its mesh network left
    /// included.
    #[benchmark]
    fn complete_and_payout() {
        let who = parties::<T>();
        let lease_id = active_lease::<T>();
        let consumer = pallet_openinfra_lease::Leases::<T>::get(lease_id)
            .expect("scheduled")
            .consumer;
        crate::join_full_network::<T>(&consumer, lease_id);
        let mut record = escrow::<T>(&who, 15_000, 2 * TRANCHE + 5_000);
        record.state = EscrowState::Disputed;
        pallet_escrow::Escrows::<T>::insert(lease_id, record);
        matured_holds::<T>(lease_id);
        open_dispute::<T>(lease_id, &who.payer, EscrowState::Funded);
        pass_lapse::<T>();
        terms::<T>(lease_id);
        let evidence = statement::<T>(&who, lease_id, true);
        let caller: T::AccountId = account("caller", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(caller), lease_id, evidence);

        assert_eq!(state_of::<T>(lease_id), Some(EscrowState::Completed));
        assert_eq!(
            pallet_openinfra_lease::Leases::<T>::get(lease_id).map(|lease| lease.state),
            Some(pallet_openinfra_lease::pallet::LeaseState::Completed)
        );
        assert!(!pallet_mesh::Memberships::<T>::contains_key(lease_id));
    }

    /// Nothing held, so the refund also closes the payer's open escrow, after
    /// a lapsed dispute of a completed lease.
    #[benchmark]
    fn refund_escrow() {
        let who = parties::<T>();
        let lease_id = active_lease::<T>();
        pallet_openinfra_lease::Pallet::<T>::complete_on_closing(lease_id);
        let mut record = escrow::<T>(&who, 0, CAP);
        record.state = EscrowState::Disputed;
        pallet_escrow::Escrows::<T>::insert(lease_id, record);
        open_dispute::<T>(lease_id, &who.payer, EscrowState::Funded);
        pass_lapse::<T>();
        let block = frame_system::Pallet::<T>::block_number()
            .saturating_add(<T as pallet_escrow::Config>::RefundWindow::get());
        frame_system::Pallet::<T>::set_block_number(block);

        #[extrinsic_call]
        _(RawOrigin::Signed(who.payer), lease_id);

        assert_eq!(state_of::<T>(lease_id), Some(EscrowState::Refunded));
    }

    /// The second party disputes after the first one's dispute lapsed: the
    /// lapse applied, both tranches paid and a new deposit held.
    #[benchmark]
    fn dispute_escrow() {
        let who = parties::<T>();
        let mut record = escrow::<T>(&who, CAP, 2 * TRANCHE);
        record.state = EscrowState::Disputed;
        pallet_escrow::Escrows::<T>::insert(LEASE, record);
        matured_holds::<T>(LEASE);
        open_dispute::<T>(LEASE, &who.payer, EscrowState::Funded);
        pass_lapse::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(who.provider), LEASE, [1; 32]);

        assert_eq!(state::<T>(), Some(EscrowState::Disputed));
    }

    /// A ruling that pays the provider part of the reserve, with a fee, and
    /// returns the rest.
    #[benchmark]
    fn resolve_dispute() {
        let who = parties::<T>();
        let mut record = escrow::<T>(&who, 15_000, CAP - 5_000);
        record.state = EscrowState::Disputed;
        pallet_escrow::Escrows::<T>::insert(LEASE, record);
        matured_holds::<T>(LEASE);
        // Ruled against: the deposit is burned.
        open_dispute::<T>(LEASE, &who.payer, EscrowState::Funded);

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            LEASE,
            DisputeOutcome::PayProvider(15_000u32.into()),
        );

        assert_eq!(state::<T>(), Some(EscrowState::Completed));
    }

    /// The other ruling: the payer is refunded and the provider penalised.
    #[benchmark]
    fn resolve_dispute_refund() {
        let who = parties::<T>();
        let mut record = escrow::<T>(&who, 15_000, CAP - 5_000);
        record.state = EscrowState::Disputed;
        pallet_escrow::Escrows::<T>::insert(LEASE, record);
        matured_holds::<T>(LEASE);
        open_dispute::<T>(LEASE, &who.provider, EscrowState::Funded);

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        resolve_dispute(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            LEASE,
            DisputeOutcome::RefundPayer,
        );

        assert_eq!(state::<T>(), Some(EscrowState::Refunded));
    }

    #[benchmark]
    fn release_quarantined_escrow() {
        let who = parties::<T>();
        let _ = escrow::<T>(&who, 0, CAP);
        let now = frame_system::Pallet::<T>::block_number();
        let raw: BoundedVec<u8, frame_support::traits::ConstU32<MAX_QUARANTINED_RAW_LEN>> =
            alloc::vec![0; MAX_QUARANTINED_RAW_LEN as usize]
                .try_into()
                .expect("at the bound");
        pallet_escrow::LegacyQuarantine::<T>::insert(
            LEASE,
            QuarantinedEscrow::<T> {
                raw,
                payer: who.payer,
                provider: who.provider,
                max_charge: CAP.into(),
                cumulative_charged: 0u32.into(),
                state: EscrowState::Funded,
                settled_at: None,
                quarantined_at: now,
            },
        );

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(origin as <T as frame_system::Config>::RuntimeOrigin, LEASE);

        assert!(!pallet_escrow::LegacyQuarantine::<T>::contains_key(LEASE));
    }

    /// Lifting the pause, which also records when.
    #[benchmark]
    fn set_paused() {
        pallet_escrow::EscrowPaused::<T>::put(true);

        #[extrinsic_call]
        _(RawOrigin::Root, false);

        assert!(!pallet_escrow::EscrowPaused::<T>::get());
    }

    #[benchmark]
    fn set_fee_basis_points() {
        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(origin as <T as frame_system::Config>::RuntimeOrigin, 500);

        assert_eq!(pallet_escrow::FeeBasisPoints::<T>::get(), 500);
    }

    #[benchmark]
    fn set_treasury_account() {
        pallet_escrow::TreasuryAccount::<T>::put(account::<T::AccountId>("old", 0, 0));
        let new: T::AccountId = account("new", 0, 0);

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            new.clone(),
        );

        assert_eq!(pallet_escrow::TreasuryAccount::<T>::get(), Some(new));
    }

    #[benchmark]
    fn release_payout() {
        let payer: T::AccountId = account("payer", 0, 0);
        let provider: T::AccountId = account("provider", 0, 0);
        let treasury: T::AccountId = account("treasury", 0, 0);
        for who in [&payer, &provider, &treasury] {
            T::endow_account(who, BENCH_ENDOWMENT);
        }
        <T as pallet_escrow::Config>::Currency::reserve(&payer, 20_000u32.into())
            .expect("the payer is endowed");
        pallet_escrow::FeeBasisPoints::<T>::put(500);
        pallet_escrow::TreasuryAccount::<T>::put(&treasury);
        let zero: BlockNumberFor<T> = 0u32.into();
        pallet_escrow::Escrows::<T>::insert(
            1,
            EscrowRecord::<T> {
                payer: payer.clone(),
                provider,
                lease_id: 1,
                max_charge: 20_000u32.into(),
                price: PriceSchedule {
                    cpu_core_second: 1,
                    ram_mb_second: 1,
                    storage_gb_second: 1,
                    network_mb: 1,
                },
                metering_schema_version: 1,
                last_evidence_sequence: 2,
                state: EscrowState::Disputed,
                funded_at: zero,
                settled_at: Some(zero),
                disputed_once: false,
                cumulative_charged: 20_000u32.into(),
                last_period_end: 2,
                last_period_end_block: Some(zero),
                last_streamed_at: Some(zero),
            },
        );
        pallet_escrow::PayoutHolds::<T>::insert(
            1,
            PayoutHold {
                older: Tranche {
                    amount: 10_000u32.into(),
                    release_at: zero,
                },
                newer: Some(Tranche {
                    amount: 10_000u32.into(),
                    release_at: zero,
                }),
            },
        );
        pallet_escrow::PayerOpenEscrowCount::<T>::insert(&payer, 1);
        open_dispute::<T>(1, &payer, EscrowState::Completed);
        pass_lapse::<T>();
        let caller: T::AccountId = account("caller", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(caller), 1);

        assert!(pallet_escrow::PayoutHolds::<T>::get(1).is_none());
        assert_eq!(pallet_escrow::PayerOpenEscrowCount::<T>::get(&payer), 0);
    }
}
