//! ADR-065: membership of the peer-to-peer WireGuard mesh.
//!
//! A network is identified by `(consumer, network_tag)`. The tenant signs
//! each of its leases into a network; the lease's provider then publishes
//! the WireGuard public key it generated for that lease. That is the whole
//! on-chain part: provider endpoints and pre-shared key material are never
//! stored here (ADR-065 §3, ADR-012 §3). Default deny: a lease that is in
//! no network has no tunnel.

#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

use frame_support::weights::Weight;

#[cfg(test)]
mod tests;

/// The facts about a lease that joining and publishing are gated on. The
/// runtime reads them from pallet-lease and pallet-scheduling; this pallet
/// has no compile dependency on either.
pub struct MeshLease<AccountId> {
    pub consumer: AccountId,
    pub provider: AccountId,
    /// Created or Active, and its end block not reached.
    pub live: bool,
    /// At least one ADR-045 §4 delivery locator: peers reach the lease's
    /// provider with their encrypted peer records through it.
    pub has_delivery_locator: bool,
}

pub trait LeaseSource<AccountId> {
    fn mesh_lease(lease_id: u64) -> Option<MeshLease<AccountId>>;
}

pub trait WeightInfo {
    fn join_network() -> Weight;
    fn leave_network() -> Weight;
    fn publish_mesh_key() -> Weight;
}

impl WeightInfo for () {
    fn join_network() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn leave_network() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn publish_mesh_key() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::{LeaseSource, WeightInfo};
    use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
    use frame_support::{
        pallet_prelude::*,
        traits::{
            fungible::{Inspect, MutateHold},
            tokens::Precision,
        },
    };
    use frame_system::pallet_prelude::*;
    use scale_info::TypeInfo;

    pub type LeaseId = u64;
    /// Chosen by the tenant; distinguishes that tenant's networks.
    pub type NetworkTag = [u8; 32];
    /// An X25519 public key, as WireGuard uses it.
    pub type WgPublicKey = [u8; 32];

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Inspect<<T as frame_system::Config>::AccountId>>::Balance;

    /// One network's slots. The index is the slot, which fixes the member's
    /// overlay address (ADR-065 §5); `None` is a free slot.
    pub type Slots<T> = BoundedVec<Option<LeaseId>, <T as Config>::MaxNetworkMembers>;

    #[derive(
        Clone, Debug, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct Membership<T: Config> {
        pub consumer: T::AccountId,
        pub network_tag: NetworkTag,
        pub slot: u8,
        /// `None` until the lease's provider publishes it.
        pub wg_public_key: Option<WgPublicKey>,
        /// The amount held from `consumer`, released when the lease leaves.
        pub deposit: BalanceOf<T>,
    }

    #[pallet::composite_enum]
    pub enum HoldReason {
        /// [`Config::MembershipDeposit`], held from the tenant per member lease.
        #[codec(index = 0)]
        MeshMembership,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type LeaseSource: LeaseSource<Self::AccountId>;
        type Currency: MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        type RuntimeHoldReason: From<HoldReason>;
        #[pallet::constant]
        type MembershipDeposit: Get<BalanceOf<Self>>;
        /// At most 255, so that a slot fits a `u8`.
        #[pallet::constant]
        type MaxNetworkMembers: Get<u32>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn memberships)]
    pub type Memberships<T: Config> =
        StorageMap<_, Blake2_128Concat, LeaseId, Membership<T>, OptionQuery>;

    #[pallet::storage]
    #[pallet::getter(fn networks)]
    pub type Networks<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        NetworkTag,
        Slots<T>,
        ValueQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        NetworkJoined {
            lease_id: LeaseId,
            consumer: T::AccountId,
            network_tag: NetworkTag,
            slot: u8,
        },
        NetworkLeft {
            lease_id: LeaseId,
            consumer: T::AccountId,
            network_tag: NetworkTag,
        },
        MeshKeyPublished {
            lease_id: LeaseId,
            wg_public_key: WgPublicKey,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        LeaseNotFound,
        NotTheConsumer,
        NotTheProvider,
        /// The lease is terminal, disputed, or past its end block.
        LeaseNotLive,
        NoDeliveryLocator,
        AlreadyMember,
        NotAMember,
        NetworkFull,
        InvalidPublicKey,
        /// Another member of the same network already shows this key.
        KeyAlreadyInNetwork,
        InsufficientDepositFunds,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// The tenant puts its own lease in one of its networks.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::join_network())]
        pub fn join_network(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            network_tag: NetworkTag,
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let lease = T::LeaseSource::mesh_lease(lease_id).ok_or(Error::<T>::LeaseNotFound)?;
            ensure!(lease.consumer == caller, Error::<T>::NotTheConsumer);
            ensure!(lease.live, Error::<T>::LeaseNotLive);
            ensure!(lease.has_delivery_locator, Error::<T>::NoDeliveryLocator);
            ensure!(
                !Memberships::<T>::contains_key(lease_id),
                Error::<T>::AlreadyMember
            );

            let mut slots = Networks::<T>::get(&caller, network_tag);
            let slot = match slots.iter().position(Option::is_none) {
                Some(free) => {
                    slots[free] = Some(lease_id);
                    free
                }
                None => {
                    slots
                        .try_push(Some(lease_id))
                        .map_err(|_| Error::<T>::NetworkFull)?;
                    slots.len() - 1
                }
            };
            let slot = u8::try_from(slot).map_err(|_| Error::<T>::NetworkFull)?;

            let deposit = T::MembershipDeposit::get();
            T::Currency::hold(&HoldReason::MeshMembership.into(), &caller, deposit)
                .map_err(|_| Error::<T>::InsufficientDepositFunds)?;

            Networks::<T>::insert(&caller, network_tag, slots);
            Memberships::<T>::insert(
                lease_id,
                Membership::<T> {
                    consumer: caller.clone(),
                    network_tag,
                    slot,
                    wg_public_key: None,
                    deposit,
                },
            );
            Self::deposit_event(Event::NetworkJoined {
                lease_id,
                consumer: caller,
                network_tag,
                slot,
            });
            Ok(())
        }

        /// The tenant takes its lease out. Works in any lease state.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::leave_network())]
        pub fn leave_network(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let membership = Memberships::<T>::get(lease_id).ok_or(Error::<T>::NotAMember)?;
            ensure!(membership.consumer == caller, Error::<T>::NotTheConsumer);
            Self::remove_lease(lease_id);
            Ok(())
        }

        /// The lease's provider publishes, or rotates, the lease's WireGuard
        /// public key. Only the latest key is kept. A key that another member
        /// of the network shows is refused: a peer is identified by its key, so
        /// a copy would cut the first member off.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::publish_mesh_key())]
        pub fn publish_mesh_key(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            wg_public_key: WgPublicKey,
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            let lease = T::LeaseSource::mesh_lease(lease_id).ok_or(Error::<T>::LeaseNotFound)?;
            ensure!(lease.provider == caller, Error::<T>::NotTheProvider);
            ensure!(lease.live, Error::<T>::LeaseNotLive);
            // The all-zero string is not a usable X25519 public key.
            ensure!(wg_public_key != [0u8; 32], Error::<T>::InvalidPublicKey);
            let mut membership = Memberships::<T>::get(lease_id).ok_or(Error::<T>::NotAMember)?;
            let taken = Networks::<T>::get(&membership.consumer, membership.network_tag)
                .iter()
                .flatten()
                .filter(|member| **member != lease_id)
                .filter_map(Memberships::<T>::get)
                .any(|member| member.wg_public_key == Some(wg_public_key));
            ensure!(!taken, Error::<T>::KeyAlreadyInNetwork);
            membership.wg_public_key = Some(wg_public_key);
            Memberships::<T>::insert(lease_id, membership);
            Self::deposit_event(Event::MeshKeyPublished {
                lease_id,
                wg_public_key,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// Drops a lease from its network and releases its deposit. A no-op
        /// for a lease in no network, so the runtime can call it on every
        /// end of a lease.
        pub fn remove_lease(lease_id: LeaseId) {
            let Some(membership) = Memberships::<T>::take(lease_id) else {
                return;
            };
            Networks::<T>::mutate_exists(&membership.consumer, membership.network_tag, |entry| {
                let Some(slots) = entry.as_mut() else {
                    return;
                };
                if let Some(slot) = slots.get_mut(usize::from(membership.slot)) {
                    *slot = None;
                }
                if slots.iter().all(Option::is_none) {
                    *entry = None;
                }
            });
            // Best effort: ending a lease must not fail over its deposit.
            let _ = T::Currency::release(
                &HoldReason::MeshMembership.into(),
                &membership.consumer,
                membership.deposit,
                Precision::BestEffort,
            );
            Self::deposit_event(Event::NetworkLeft {
                lease_id,
                consumer: membership.consumer,
                network_tag: membership.network_tag,
            });
        }
    }
}
