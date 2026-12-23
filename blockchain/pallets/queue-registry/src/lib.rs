//! ADR-073 queue registry: a commitments-only registry of queues.
//!
//! Stores, per owner account and `queue_id_hash`, a 32-byte commitment and a
//! version. The key holds the owner, so no other account can take a queue id
//! before its owner registers it (Amendment 2). It never stores a queue name, message, endpoint or tenant data
//! (ADR-060 §5, R-Q3). `register` takes no deposit, so a record stays
//! for good; economics are open (ADR-059, ADR-060 Q11).
#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

use frame_support::pallet_prelude::*;
use frame_system::pallet_prelude::*;

pub type Commitment = [u8; 32];

/// The pallet's index in construct_runtime!, checked by a runtime test.
/// Off-chain encoders use this constant (tenantctl queue create does).
pub const RUNTIME_PALLET_INDEX: u8 = 24;

/// Call indexes, in the order the extrinsics are declared below.
pub const CALL_REGISTER: u8 = 0;
pub const CALL_UPDATE_COMMITMENT: u8 = 1;
pub const CALL_RETIRE: u8 = 2;

#[derive(Clone, Encode, Decode, Eq, PartialEq, Debug, TypeInfo, MaxEncodedLen)]
pub struct QueueRecord {
    pub commitment: Commitment,
    pub version: u32,
    pub retired: bool,
}

pub trait WeightInfo {
    fn register() -> Weight;
    fn update_commitment() -> Weight;
    fn retire() -> Weight;
}

impl WeightInfo for () {
    fn register() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn update_commitment() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn retire() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;

    const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// Maximum queues one owner may hold, retired ones included (R-Q4).
        #[pallet::constant]
        type MaxQueuesPerOwner: Get<u32>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::storage]
    pub type Queues<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        [u8; 32],
        QueueRecord,
        OptionQuery,
    >;

    #[pallet::storage]
    pub type OwnerQueueCount<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        Registered {
            owner: T::AccountId,
            queue_id_hash: [u8; 32],
        },
        CommitmentUpdated {
            owner: T::AccountId,
            queue_id_hash: [u8; 32],
            version: u32,
        },
        Retired {
            owner: T::AccountId,
            queue_id_hash: [u8; 32],
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        AlreadyRegistered,
        /// The signer owns no queue with this id hash.
        NotFound,
        Retired,
        TooManyQueues,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Register a queue. The signer becomes its owner. R-Q4 bounds the count.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::register())]
        pub fn register(
            origin: OriginFor<T>,
            queue_id_hash: [u8; 32],
            commitment: Commitment,
        ) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            ensure!(
                !Queues::<T>::contains_key(&owner, queue_id_hash),
                Error::<T>::AlreadyRegistered
            );
            let count = OwnerQueueCount::<T>::get(&owner);
            ensure!(
                count < T::MaxQueuesPerOwner::get(),
                Error::<T>::TooManyQueues
            );
            OwnerQueueCount::<T>::insert(&owner, count.saturating_add(1));
            Queues::<T>::insert(
                &owner,
                queue_id_hash,
                QueueRecord {
                    commitment,
                    version: 1,
                    retired: false,
                },
            );
            Self::deposit_event(Event::Registered {
                owner,
                queue_id_hash,
            });
            Ok(())
        }

        /// Replace the commitment (owner only, R-Q1). Bumps the version.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::update_commitment())]
        pub fn update_commitment(
            origin: OriginFor<T>,
            queue_id_hash: [u8; 32],
            commitment: Commitment,
        ) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            let version = Queues::<T>::try_mutate(
                &owner,
                queue_id_hash,
                |maybe| -> Result<u32, DispatchError> {
                    let rec = maybe.as_mut().ok_or(Error::<T>::NotFound)?;
                    ensure!(!rec.retired, Error::<T>::Retired);
                    rec.commitment = commitment;
                    rec.version = rec.version.saturating_add(1);
                    Ok(rec.version)
                },
            )?;
            Self::deposit_event(Event::CommitmentUpdated {
                owner,
                queue_id_hash,
                version,
            });
            Ok(())
        }

        /// Retire a queue (owner only, R-Q2). The record stays readable for audit.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::retire())]
        pub fn retire(origin: OriginFor<T>, queue_id_hash: [u8; 32]) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            Queues::<T>::try_mutate(&owner, queue_id_hash, |maybe| -> DispatchResult {
                let rec = maybe.as_mut().ok_or(Error::<T>::NotFound)?;
                ensure!(!rec.retired, Error::<T>::Retired);
                rec.retired = true;
                Ok(())
            })?;
            Self::deposit_event(Event::Retired {
                owner,
                queue_id_hash,
            });
            Ok(())
        }
    }
}

#[cfg(test)]
mod mock;
#[cfg(test)]
mod tests;
