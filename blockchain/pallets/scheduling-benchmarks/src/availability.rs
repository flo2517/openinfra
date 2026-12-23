//! `pallet-availability`'s extrinsics: a heartbeat on its refunded path and a
//! proof with the longest signature.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct AvailabilityBench<T: crate::Config>(pallet_availability::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{seed_candidate, Config};
    use alloc::vec;
    use frame_benchmarking::v2::*;
    use frame_support::traits::Get;
    use frame_system::{pallet_prelude::BlockNumberFor, RawOrigin};
    use pallet_availability::Call;

    use super::AvailabilityBench as Pallet;

    #[benchmark]
    fn submit_heartbeat() {
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        let first: BlockNumberFor<T> = 1u32.into();
        pallet_availability::LastRefundedHeartbeat::<T>::insert(&provider, first);
        pallet_availability::LastHeartbeat::<T>::insert(&provider, first);
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()));

        assert_eq!(
            pallet_availability::LastRefundedHeartbeat::<T>::get(&provider),
            Some(1_000u32.into())
        );
    }

    #[benchmark]
    fn submit_proof() {
        let validator: T::AccountId = account("validator", 0, 0);
        T::seed_active_validators(core::slice::from_ref(&validator));
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        pallet_availability::LastProofSequence::<T>::insert(&provider, 1);
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        let samples = <T as pallet_availability::Config>::MaxProofSamples::get();

        #[extrinsic_call]
        _(
            RawOrigin::Signed(validator),
            provider.clone(),
            2,
            1_000u32.into(),
            samples,
            samples,
            [1u8; 32],
            vec![1u8; 96],
        );

        assert_eq!(
            pallet_availability::LastProofSequence::<T>::get(&provider),
            2
        );
    }
}
