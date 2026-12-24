//! `pallet-availability`'s extrinsic: a heartbeat on its refunded path.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct AvailabilityBench<T: crate::Config>(pallet_availability::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{seed_candidate, Config};
    use frame_benchmarking::v2::*;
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
}
