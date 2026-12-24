//! ADR-069 (issue #54): the gateway registry, step G1.
//!
//! A gateway is a bonded operator that terminates public ingress and routes
//! into the private mesh. It is a separate role from a provider (ADR-069 §1),
//! so it has its own registry. A gateway registers a public endpoint and a
//! transport key, holds a bond from its own account, and removes itself to
//! release the bond. The pallet holds no authority over leases and knows
//! nothing about routes: routes are derived off-chain from finalized state
//! (ADR-056 §3), and this registry only says which gateways exist.
//!
//! The bond starts at the runtime's default and governance can change it.
//! Slashing of a gateway and the revocation bound are open in ADR-069 and not
//! decided here: a gateway that leaves gets its whole bond back at once.

#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{pallet_prelude::*, BoundedVec};
use scale_info::TypeInfo;

/// Public endpoint as the gateway advertises it (opaque to this pallet, for
/// example `host:port` bytes). Bounded so one record has a fixed size.
pub type Endpoint<T> = BoundedVec<u8, <T as Config>::MaxEndpointLen>;

/// The gateway's transport key (ADR-067 §1 pins keys read from chain state).
pub type TransportKey = [u8; 32];

/// Call weights. The runtime supplies measured values.
pub trait WeightInfo {
    fn register() -> Weight;
    fn deregister() -> Weight;
    fn set_bond_amount() -> Weight;
    fn update() -> Weight;
}

impl WeightInfo for () {
    fn register() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn deregister() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn set_bond_amount() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn update() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[derive(
    Encode, Decode, DecodeWithMemTracking, Clone, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
#[scale_info(skip_type_params(T))]
#[codec(mel_bound(T: Config))]
pub struct GatewayRecord<T: Config> {
    pub endpoint: Endpoint<T>,
    pub transport_key: TransportKey,
    /// Held from the gateway's account; released exactly on deregistration,
    /// even if the bond constant changes later.
    pub bond: BalanceOf<T>,
}

pub type BalanceOf<T> = <<T as Config>::Currency as frame_support::traits::fungible::Inspect<
    <T as frame_system::Config>::AccountId,
>>::Balance;

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use frame_support::traits::{fungible::MutateHold, tokens::Precision};
    use frame_system::pallet_prelude::*;

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The bond a gateway holds while registered (ADR-069 §1).
        #[codec(index = 0)]
        GatewayBond,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type Currency: MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        type RuntimeHoldReason: From<HoldReason>;
        /// Origin allowed to set the bond amount: a governance decision in the
        /// runtime (ADR-049).
        type UpdateOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// The starting bond, written at genesis and by [`migrations::InitBondAmount`]
        /// on an upgrade. Governance changes it later through `set_bond_amount`.
        #[pallet::constant]
        type DefaultBond: Get<BalanceOf<Self>>;
        /// Upper bound on the advertised endpoint length in bytes.
        #[pallet::constant]
        type MaxEndpointLen: Get<u32>;
        type WeightInfo: WeightInfo;
    }

    /// The bond each new registration holds. Unset means no gateway can
    /// register yet: registration refuses rather than holding a default.
    #[pallet::storage]
    pub type BondAmount<T: Config> = StorageValue<_, BalanceOf<T>, OptionQuery>;

    #[pallet::genesis_config]
    #[derive(frame_support::DefaultNoBound)]
    pub struct GenesisConfig<T: Config> {
        #[serde(skip)]
        pub _config: core::marker::PhantomData<T>,
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            BondAmount::<T>::put(T::DefaultBond::get());
        }
    }

    /// Gateway account -> its registration.
    #[pallet::storage]
    pub type Gateways<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, GatewayRecord<T>, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        GatewayRegistered {
            gateway: T::AccountId,
            transport_key: TransportKey,
        },
        GatewayDeregistered {
            gateway: T::AccountId,
        },
        BondAmountSet {
            amount: BalanceOf<T>,
        },
        /// The gateway changed its endpoint, its transport key or both.
        GatewayUpdated {
            gateway: T::AccountId,
            transport_key: TransportKey,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// The account is already registered as a gateway.
        AlreadyRegistered,
        /// The account is not a registered gateway.
        NotRegistered,
        /// The endpoint is empty.
        EmptyEndpoint,
        /// No bond amount has been set, so no gateway can register yet.
        BondNotSet,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Register the caller as a gateway at `endpoint` with `transport_key`,
        /// holding the bond from the caller.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::register())]
        pub fn register(
            origin: OriginFor<T>,
            endpoint: Endpoint<T>,
            transport_key: TransportKey,
        ) -> DispatchResult {
            let gateway = ensure_signed(origin)?;
            ensure!(
                !Gateways::<T>::contains_key(&gateway),
                Error::<T>::AlreadyRegistered
            );
            ensure!(!endpoint.is_empty(), Error::<T>::EmptyEndpoint);
            let bond = BondAmount::<T>::get().ok_or(Error::<T>::BondNotSet)?;
            T::Currency::hold(&HoldReason::GatewayBond.into(), &gateway, bond)?;
            Gateways::<T>::insert(
                &gateway,
                GatewayRecord {
                    endpoint,
                    transport_key,
                    bond,
                },
            );
            Self::deposit_event(Event::GatewayRegistered {
                gateway,
                transport_key,
            });
            Ok(())
        }

        /// Set the bond each new registration holds. Existing registrations keep
        /// the amount they were registered with.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::set_bond_amount())]
        pub fn set_bond_amount(origin: OriginFor<T>, amount: BalanceOf<T>) -> DispatchResult {
            T::UpdateOrigin::ensure_origin(origin)?;
            BondAmount::<T>::put(amount);
            Self::deposit_event(Event::BondAmountSet { amount });
            Ok(())
        }

        /// Replace the caller's endpoint and transport key. The bond stays as
        /// it is, whatever the amount for new registrations is now.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::update())]
        pub fn update(
            origin: OriginFor<T>,
            endpoint: Endpoint<T>,
            transport_key: TransportKey,
        ) -> DispatchResult {
            let gateway = ensure_signed(origin)?;
            ensure!(!endpoint.is_empty(), Error::<T>::EmptyEndpoint);
            Gateways::<T>::try_mutate(&gateway, |record| -> DispatchResult {
                let record = record.as_mut().ok_or(Error::<T>::NotRegistered)?;
                record.endpoint = endpoint;
                record.transport_key = transport_key;
                Ok(())
            })?;
            Self::deposit_event(Event::GatewayUpdated {
                gateway,
                transport_key,
            });
            Ok(())
        }

        /// Remove the caller's registration and release its bond.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::deregister())]
        pub fn deregister(origin: OriginFor<T>) -> DispatchResult {
            let gateway = ensure_signed(origin)?;
            let record = Gateways::<T>::take(&gateway).ok_or(Error::<T>::NotRegistered)?;
            T::Currency::release(
                &HoldReason::GatewayBond.into(),
                &gateway,
                record.bond,
                Precision::BestEffort,
            )?;
            Self::deposit_event(Event::GatewayDeregistered { gateway });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// The registration of a gateway account, if any.
        pub fn gateway(account: &T::AccountId) -> Option<GatewayRecord<T>> {
            Gateways::<T>::get(account)
        }
    }
}

/// Migrations the runtime runs once, on the upgrade that adds this pallet's
/// starting bond.
pub mod migrations {
    use super::*;
    use frame_support::traits::OnRuntimeUpgrade;

    /// Sets the starting bond if none is stored. A chain that already has one
    /// (for example from governance) keeps it.
    pub struct InitBondAmount<T>(core::marker::PhantomData<T>);
    impl<T: Config> OnRuntimeUpgrade for InitBondAmount<T> {
        fn on_runtime_upgrade() -> Weight {
            if BondAmount::<T>::get().is_none() {
                BondAmount::<T>::put(T::DefaultBond::get());
                T::DbWeight::get().reads_writes(1, 1)
            } else {
                T::DbWeight::get().reads(1)
            }
        }
    }
}

#[cfg(test)]
mod tests;
