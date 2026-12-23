//! `pallet-rewards`' extrinsics. A settlement is measured on a streamed
//! escrow, the path that reads every input it has.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct RewardsBench<T: crate::Config>(pallet_openinfra_rewards::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{scheduled_lease_with_delivery, Config};
    use frame_benchmarking::v2::*;
    use frame_support::traits::Get;
    use frame_system::{pallet_prelude::BlockNumberFor, RawOrigin};
    use pallet_openinfra_rewards::Call;
    use sp_runtime::traits::Saturating;

    use super::RewardsBench as Pallet;

    #[benchmark]
    fn claim_reward() {
        let who: T::AccountId = account("provider", 0, 0);
        pallet_openinfra_rewards::RewardBalances::<T>::insert(&who, 1_000);

        #[extrinsic_call]
        _(RawOrigin::Signed(who.clone()));

        assert_eq!(pallet_openinfra_rewards::RewardBalances::<T>::get(&who), 0);
    }

    #[benchmark]
    fn settle_provider_reward() {
        let (consumer, provider, lease_id) = scheduled_lease_with_delivery::<T>();
        pallet_openinfra_lease::Leases::<T>::mutate(lease_id, |lease| {
            lease.as_mut().expect("scheduled").state =
                pallet_openinfra_lease::LeaseState::Completed;
        });
        let confirmed: BlockNumberFor<T> = 1u32.into();
        let settled: BlockNumberFor<T> = 100_000u32.into();
        pallet_scheduling::DeployConfirmations::<T>::insert(lease_id, confirmed);
        pallet_scheduling::TerminalLeaseBlocks::<T>::insert(lease_id, settled);
        pallet_escrow::Escrows::<T>::insert(
            lease_id,
            pallet_escrow::EscrowRecord {
                payer: consumer,
                provider: provider.clone(),
                lease_id,
                max_charge: 1_000u32.into(),
                price: pallet_escrow::PriceSchedule {
                    cpu_core_second: 1,
                    ram_mb_second: 1,
                    storage_gb_second: 1,
                    network_mb: 1,
                },
                metering_schema_version: 1,
                last_evidence_sequence: 1,
                state: pallet_escrow::EscrowState::Completed,
                funded_at: confirmed,
                settled_at: Some(settled),
                disputed_once: false,
                cumulative_charged: 500u32.into(),
                last_period_end: 1,
                last_period_end_block: Some(settled),
                last_streamed_at: Some(settled),
            },
        );
        pallet_reputation::ReputationScores::<T>::insert(&provider, 500);
        pallet_openinfra_rewards::RewardBalances::<T>::insert(&provider, 1);
        frame_system::Pallet::<T>::set_block_number(
            settled
                .saturating_add(<T as pallet_openinfra_rewards::Config>::DisputeWindow::get())
                .saturating_add(1u32.into()),
        );
        let anyone: T::AccountId = account("anyone", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(anyone), lease_id);

        assert!(pallet_openinfra_rewards::ProcessedLeases::<T>::contains_key(lease_id));
    }
}
