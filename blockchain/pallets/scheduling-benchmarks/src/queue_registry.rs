//! `pallet-queue-registry`'s three extrinsics (ADR-073). Every record is
//! fixed size; `register` runs as the owner's last allowed queue.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct QueueRegistryBench<T: crate::Config>(pallet_queue_registry::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{Config, BENCH_ENDOWMENT};
    use frame_benchmarking::v2::*;
    use frame_support::{assert_ok, traits::Get};
    use frame_system::RawOrigin;
    use pallet_queue_registry::Call;

    use super::QueueRegistryBench as Pallet;

    const ID: [u8; 32] = [1; 32];

    fn registered<T: Config>() -> T::AccountId {
        let owner: T::AccountId = whitelisted_caller();
        T::endow_account(&owner, BENCH_ENDOWMENT);
        assert_ok!(pallet_queue_registry::Pallet::<T>::register(
            RawOrigin::Signed(owner.clone()).into(),
            ID,
            [2; 32],
        ));
        owner
    }

    #[benchmark]
    fn register() {
        let owner: T::AccountId = whitelisted_caller();
        T::endow_account(&owner, BENCH_ENDOWMENT);
        pallet_queue_registry::OwnerQueueCount::<T>::insert(
            &owner,
            <T as pallet_queue_registry::Config>::MaxQueuesPerOwner::get() - 1,
        );

        #[extrinsic_call]
        _(RawOrigin::Signed(owner.clone()), ID, [2; 32]);

        assert!(pallet_queue_registry::Queues::<T>::contains_key(&owner, ID));
    }

    #[benchmark]
    fn update_commitment() {
        let owner = registered::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(owner.clone()), ID, [3; 32]);

        assert_eq!(
            pallet_queue_registry::Queues::<T>::get(&owner, ID).map(|r| r.version),
            Some(2)
        );
    }

    #[benchmark]
    fn retire() {
        let owner = registered::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(owner.clone()), ID);

        assert_eq!(
            pallet_queue_registry::Queues::<T>::get(&owner, ID).map(|r| r.retired),
            Some(true)
        );
    }

    #[benchmark]
    fn remove() {
        let owner = registered::<T>();
        assert_ok!(pallet_queue_registry::Pallet::<T>::retire(
            RawOrigin::Signed(owner.clone()).into(),
            ID
        ));

        #[extrinsic_call]
        _(RawOrigin::Signed(owner.clone()), ID);

        assert!(!pallet_queue_registry::Queues::<T>::contains_key(
            &owner, ID
        ));
    }
}
