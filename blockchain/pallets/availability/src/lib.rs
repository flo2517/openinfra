#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use pallet::*;

use frame_support::{
    dispatch::{DispatchResultWithPostInfo, Pays, PostDispatchInfo},
    pallet_prelude::*,
    traits::{Get, StorageVersion},
    weights::Weight,
};
use frame_system::pallet_prelude::*;
use sp_runtime::traits::Saturating;

pub trait ProviderInspector<AccountId> {
    fn is_registered(provider: &AccountId) -> bool;
}

impl<AccountId> ProviderInspector<AccountId> for () {
    fn is_registered(_: &AccountId) -> bool {
        true
    }
}

pub trait WeightInfo {
    fn submit_heartbeat() -> Weight;
}

impl WeightInfo for () {
    fn submit_heartbeat() -> Weight {
        Weight::zero()
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type ProviderInspector: ProviderInspector<Self::AccountId>;
        /// ADR-046 §2 (issue #230): the heartbeat refund window -- at
        /// most one refunded `submit_heartbeat` per this many blocks.
        /// The ADR names the duty ("at most one refunded heartbeat per
        /// heartbeat interval") and leaves the interval to the
        /// implementation ("the pallet has no such window today"); the
        /// runtime wires 5 blocks, the on-chain expression of the
        /// system's declared heartbeat cadence (providerjoin's
        /// `defaultHeartbeatInterval` = 15s at the runtime's ~3s Aura
        /// cadence). An honest heartbeat is refunded; a spammer beating
        /// that cadence pays for every beat inside the window.
        #[pallet::constant]
        type HeartbeatRefundInterval: Get<BlockNumberFor<Self>>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// 1: the challenges of ADR-047 §3 are gone. 2: the proofs are too
    /// (ADR-047 Amendment 6). The runtime's versioned migrations clear each once.
    const STORAGE_VERSION: StorageVersion = StorageVersion::new(2);

    #[pallet::storage]
    pub type LastHeartbeat<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

    /// ADR-046 §2 (issue #230): the block of the provider's last
    /// REFUNDED heartbeat -- the duty-refund window's anchor. Updated only on a
    /// refunded heartbeat: a heartbeat that pays (inside the window) does
    /// not move the anchor, so a spammer cannot extend their own free
    /// window by paying.
    #[pallet::storage]
    pub type LastRefundedHeartbeat<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        HeartbeatReceived {
            provider: T::AccountId,
            block: BlockNumberFor<T>,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        ProviderNotRegistered,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::submit_heartbeat())]
        pub fn submit_heartbeat(origin: OriginFor<T>) -> DispatchResultWithPostInfo {
            let provider = ensure_signed(origin)?;
            ensure!(
                T::ProviderInspector::is_registered(&provider),
                Error::<T>::ProviderNotRegistered
            );
            let block = frame_system::Pallet::<T>::block_number();
            LastHeartbeat::<T>::insert(&provider, block);
            Self::deposit_event(Event::HeartbeatReceived {
                provider: provider.clone(),
                block,
            });
            // ADR-046 §2 (issue #230): submit_heartbeat is a duty -- the
            // provider's up-front charge is refunded at most once per
            // HeartbeatRefundInterval (the ADR names the duty and leaves
            // the window to the implementation; the runtime wires 5
            // blocks ~ the system's 15s cadence). First heartbeat ever:
            // refunded. Inside the window since the last REFUNDED one:
            // keeps its fee (and does not move the anchor -- paying can
            // never extend a spammer's free window).
            let refunded = match LastRefundedHeartbeat::<T>::get(&provider) {
                None => true,
                Some(last) => block >= last.saturating_add(T::HeartbeatRefundInterval::get()),
            };
            if refunded {
                LastRefundedHeartbeat::<T>::insert(&provider, block);
                Ok(PostDispatchInfo {
                    actual_weight: None,
                    pays_fee: Pays::No,
                })
            } else {
                Ok(().into())
            }
        }

        // Call indices 1 to 3 belonged to removed calls (ADR-047 §3 and
        // Amendment 6) and are not used again.
    }
}

#[cfg(test)]
mod tests;
