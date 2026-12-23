//! `pallet-epoch`'s three extrinsics (ADR-076). Records are fixed size;
//! `create` and `remove` move the deposit hold.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct EpochBench<T: crate::Config>(pallet_epoch::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{Config, BENCH_ENDOWMENT};
    use frame_benchmarking::v2::*;
    use frame_support::assert_ok;
    use frame_system::RawOrigin;
    use pallet_epoch::Call;

    use super::EpochBench as Pallet;

    const ID: [u8; 32] = [1; 32];

    fn created<T: Config>() -> T::AccountId {
        let owner: T::AccountId = whitelisted_caller();
        T::endow_account(&owner, BENCH_ENDOWMENT);
        assert_ok!(pallet_epoch::Pallet::<T>::create(
            RawOrigin::Signed(owner.clone()).into(),
            ID,
            account("writer", 0, 0),
            [2; 32],
        ));
        owner
    }

    #[benchmark]
    fn create() {
        let owner: T::AccountId = whitelisted_caller();
        T::endow_account(&owner, BENCH_ENDOWMENT);
        let writer: T::AccountId = account("writer", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(owner.clone()), ID, writer, [2; 32]);

        assert!(pallet_epoch::Epochs::<T>::contains_key(&owner, ID));
    }

    #[benchmark]
    fn advance() {
        let owner = created::<T>();
        let writer: T::AccountId = account("writer", 1, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(owner.clone()), ID, 1, writer, [3; 32]);

        assert_eq!(
            pallet_epoch::Epochs::<T>::get(&owner, ID).map(|r| r.epoch),
            Some(2)
        );
    }

    #[benchmark]
    fn remove() {
        let owner = created::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(owner.clone()), ID);

        assert!(!pallet_epoch::Epochs::<T>::contains_key(&owner, ID));
    }
}
