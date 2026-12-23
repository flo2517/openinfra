//! `pallet-resource-market`'s extrinsics. An offer change notifies the
//! scheduling mirror, one stored list of every schedulable provider: each call
//! that reaches it runs against the full list.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct MarketBench<T: crate::Config>(pallet_resource_market::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{fill_mirror, seed_candidate, Config, OFFER_CPU, OFFER_RAM, OFFER_STORAGE};
    use alloc::vec;
    use frame_benchmarking::v2::*;
    use frame_support::{traits::Get, BoundedVec};
    use frame_system::RawOrigin;
    use pallet_resource_market::Call;

    use super::MarketBench as Pallet;

    /// A replaced offer whose provider joins the mirror, the last free slot.
    #[benchmark]
    fn announce_offer() {
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        fill_mirror::<T>(None);
        let capabilities: BoundedVec<
            u8,
            <T as pallet_resource_market::Config>::MaxCapabilitiesLen,
        > = vec![7u8; <T as pallet_resource_market::Config>::MaxCapabilitiesLen::get() as usize]
            .try_into()
            .expect("at the bound");

        #[extrinsic_call]
        _(
            RawOrigin::Signed(provider.clone()),
            OFFER_CPU,
            OFFER_RAM,
            OFFER_STORAGE,
            capabilities,
        );

        assert!(pallet_scheduling::SchedulableProviders::<T>::get().contains(&provider));
    }

    /// The offer of the mirror's last member, with capacity still committed.
    #[benchmark]
    fn remove_offer() {
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        fill_mirror::<T>(Some(&provider));
        pallet_resource_market::Committed::<T>::insert(
            &provider,
            pallet_resource_market::CapacityCommitment {
                cpu: 1,
                ram: 1,
                storage: 1,
            },
        );

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()));

        assert!(!pallet_scheduling::SchedulableProviders::<T>::get().contains(&provider));
    }

    #[benchmark]
    fn declare_offer_attributes() {
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        let zone: BoundedVec<u8, <T as pallet_resource_market::Config>::MaxZoneLen> =
            vec![b'z'; <T as pallet_resource_market::Config>::MaxZoneLen::get() as usize]
                .try_into()
                .expect("at the bound");

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()), zone, true);

        assert!(
            pallet_resource_market::Offers::<T>::get(&provider)
                .expect("seeded")
                .virtualization_capable
        );
    }

    #[benchmark]
    fn declare_offer_gpu() {
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        // Only a listed class is accepted: the longest one.
        let class: BoundedVec<u8, <T as pallet_resource_market::Config>::MaxGpuClassLen> =
            <T as pallet_resource_market::Config>::GpuClasses::get()
                .iter()
                .max_by_key(|class| class.len())
                .expect("the runtime lists GPU classes")
                .to_vec()
                .try_into()
                .expect("a listed class fits the bound");
        let count = <T as pallet_resource_market::Config>::MaxGpusPerOffer::get() - 1;

        #[extrinsic_call]
        _(RawOrigin::Signed(provider.clone()), count, class);

        assert_eq!(
            pallet_resource_market::Offers::<T>::get(&provider).map(|offer| offer.gpu_count),
            Some(count)
        );
    }
}
