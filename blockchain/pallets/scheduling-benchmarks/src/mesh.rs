//! `pallet-mesh`'s three extrinsics (ADR-065), each on its worst path: a
//! network at `MaxNetworkMembers`, a scheduled lease carrying max-shape
//! delivery locators, so every read the lease bridge makes is a hit.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct MeshBench<T: crate::Config>(pallet_mesh::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{
        fill_network, join_full_network, scheduled_lease_with_delivery, Config, BENCH_ENDOWMENT,
        MESH_TAG as TAG,
    };
    use frame_system::RawOrigin;
    use pallet_mesh::Call;

    use super::MeshBench as Pallet;

    fn joined<T: Config>() -> (T::AccountId, T::AccountId, u64) {
        let (consumer, provider, lease_id) = scheduled_lease_with_delivery::<T>();
        join_full_network::<T>(&consumer, lease_id);
        (consumer, provider, lease_id)
    }

    #[benchmark]
    fn join_network() {
        let (consumer, _, lease_id) = scheduled_lease_with_delivery::<T>();
        T::endow_account(&consumer, BENCH_ENDOWMENT);
        fill_network::<T>(&consumer);

        #[extrinsic_call]
        _(RawOrigin::Signed(consumer.clone()), lease_id, TAG);

        assert!(pallet_mesh::Memberships::<T>::contains_key(lease_id));
    }

    #[benchmark]
    fn publish_mesh_key() {
        let (_, provider, lease_id) = joined::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(provider), lease_id, [9; 32]);

        assert_eq!(
            pallet_mesh::Memberships::<T>::get(lease_id).and_then(|m| m.wg_public_key),
            Some([9; 32])
        );
    }

    #[benchmark]
    fn leave_network() {
        let (consumer, _, lease_id) = joined::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(consumer), lease_id);

        assert!(!pallet_mesh::Memberships::<T>::contains_key(lease_id));
    }
}
