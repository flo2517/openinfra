//! `pallet-gateway`'s extrinsics (ADR-069), with the longest endpoint the
//! runtime allows.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct GatewayBench<T: crate::Config>(pallet_gateway::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{Config, BENCH_ENDOWMENT};
    use frame_benchmarking::v2::*;
    use frame_support::{assert_ok, traits::Get};
    use frame_system::RawOrigin;
    use pallet_gateway::{BalanceOf, Call, Endpoint};
    use sp_runtime::SaturatedConversion;

    use super::GatewayBench as Pallet;

    const BOND: u64 = 1_000;

    fn endpoint<T: Config>() -> Endpoint<T> {
        alloc::vec![b'a'; <T as pallet_gateway::Config>::MaxEndpointLen::get() as usize]
            .try_into()
            .expect("at the bound")
    }

    /// A funded account, with the bond amount set.
    fn candidate<T: Config>() -> T::AccountId {
        let gateway: T::AccountId = whitelisted_caller();
        T::endow_account(&gateway, BENCH_ENDOWMENT);
        let bond: BalanceOf<T> = BOND.saturated_into();
        pallet_gateway::BondAmount::<T>::put(bond);
        gateway
    }

    #[benchmark]
    fn register() {
        let gateway = candidate::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(gateway.clone()), endpoint::<T>(), [1; 32]);

        assert!(pallet_gateway::Gateways::<T>::contains_key(&gateway));
    }

    #[benchmark]
    fn deregister() {
        let gateway = candidate::<T>();
        assert_ok!(pallet_gateway::Pallet::<T>::register(
            RawOrigin::Signed(gateway.clone()).into(),
            endpoint::<T>(),
            [1; 32],
        ));

        #[extrinsic_call]
        _(RawOrigin::Signed(gateway.clone()));

        assert!(!pallet_gateway::Gateways::<T>::contains_key(&gateway));
    }

    #[benchmark]
    fn update() {
        let gateway = candidate::<T>();
        assert_ok!(pallet_gateway::Pallet::<T>::register(
            RawOrigin::Signed(gateway.clone()).into(),
            endpoint::<T>(),
            [1; 32],
        ));

        #[extrinsic_call]
        _(RawOrigin::Signed(gateway.clone()), endpoint::<T>(), [2; 32]);

        assert_eq!(
            pallet_gateway::Gateways::<T>::get(&gateway).map(|record| record.transport_key),
            Some([2; 32])
        );
    }

    #[benchmark]
    fn set_bond_amount() {
        let bond: BalanceOf<T> = BOND.saturated_into();
        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(origin as T::RuntimeOrigin, bond);

        assert_eq!(pallet_gateway::BondAmount::<T>::get(), Some(bond));
    }
}
