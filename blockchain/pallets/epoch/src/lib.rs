//! ADR-076: on-chain epoch record for fencing replicated volumes and
//! managed-database groups (ADR-055 §6 G4, ADR-058 §5).
//!
//! One record per replicated resource. The owner account (the tenant's signed
//! key) creates the resource at epoch 1 and advances it to `epoch + 1` with the
//! writer of the new epoch. Epochs are strictly sequential: an advance names the
//! epoch it expects to replace, so two advances for the same epoch cannot both
//! finalize. Only hashes and small integers are stored (ADR-012 §3).
//!
//! A record holds a deposit from its owner until the owner removes it, and it
//! is stored under the owner's account, so no other account can claim, change
//! or recreate it. A removed resource id must not be used again: a new record
//! starts at epoch 1 (ADR-076 Amendment 1).
//!
//! Members read `Epochs` from finalized state (ADR-044 Amendment 3) and refuse
//! writes unless their epoch matches the current record.

#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::pallet_prelude::*;
use frame_system::pallet_prelude::*;
use scale_info::TypeInfo;

/// Hash of the replicated resource's identity (opaque to this pallet).
pub type ResourceId = [u8; 32];

/// Hash of the signed group definition (ADR-058 §2). Only the hash goes on chain.
pub type GroupHash = [u8; 32];

/// Call weights, measured by `pallet-scheduling-benchmarks`' `EpochBench`
/// and set by the runtime.
pub trait WeightInfo {
    fn create() -> Weight;
    fn advance() -> Weight;
    fn remove() -> Weight;
}

impl WeightInfo for () {
    fn create() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn advance() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[derive(
    Encode, Decode, DecodeWithMemTracking, Clone, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
pub struct EpochRecord<AccountId, Balance> {
    /// Current epoch; starts at 1.
    pub epoch: u32,
    /// The single writer of `epoch`.
    pub writer: AccountId,
    /// Hash of the group definition the epoch belongs to.
    pub group_hash: GroupHash,
    /// What is held from the owner for this record, so that removal releases
    /// exactly that even after [`pallet::Config::EpochDeposit`] changes.
    pub deposit: Balance,
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use frame_support::traits::{
        fungible::{Inspect, MutateHold},
        tokens::Precision,
    };

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Inspect<<T as frame_system::Config>::AccountId>>::Balance;

    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The refundable deposit for one epoch record (ADR-046 §3).
        #[codec(index = 0)]
        EpochDeposit,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// The currency the record deposit is held in.
        type Currency: MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        type RuntimeHoldReason: From<HoldReason>;
        /// Held once per record, released by [`Pallet::remove`].
        #[pallet::constant]
        type EpochDeposit: Get<BalanceOf<Self>>;
        type WeightInfo: WeightInfo;
    }

    /// (tenant account, resource id) -> the current epoch record.
    #[pallet::storage]
    pub type Epochs<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        ResourceId,
        EpochRecord<T::AccountId, BalanceOf<T>>,
        OptionQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        /// A resource was created at epoch 1.
        EpochCreated {
            owner: T::AccountId,
            resource: ResourceId,
            writer: T::AccountId,
            group_hash: GroupHash,
        },
        /// The resource advanced to `epoch`.
        EpochAdvanced {
            owner: T::AccountId,
            resource: ResourceId,
            epoch: u32,
            writer: T::AccountId,
            group_hash: GroupHash,
        },
        /// The record was removed and its deposit released.
        EpochRemoved {
            owner: T::AccountId,
            resource: ResourceId,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// A record already exists for this resource.
        ResourceExists,
        /// The caller has no record for this resource.
        UnknownResource,
        /// `expected_epoch` is not the current epoch (the advance is stale or replayed).
        StaleEpoch,
        /// The next epoch would overflow `u32`.
        EpochOverflow,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Create a resource at epoch 1 with `writer` as its writer. Holds the
        /// deposit from the caller.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::create())]
        pub fn create(
            origin: OriginFor<T>,
            resource: ResourceId,
            writer: T::AccountId,
            group_hash: GroupHash,
        ) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            ensure!(
                !Epochs::<T>::contains_key(&owner, resource),
                Error::<T>::ResourceExists
            );
            let deposit = T::EpochDeposit::get();
            T::Currency::hold(&HoldReason::EpochDeposit.into(), &owner, deposit)?;
            Epochs::<T>::insert(
                &owner,
                resource,
                EpochRecord {
                    epoch: 1,
                    writer: writer.clone(),
                    group_hash,
                    deposit,
                },
            );
            Self::deposit_event(Event::EpochCreated {
                owner,
                resource,
                writer,
                group_hash,
            });
            Ok(())
        }

        /// Advance the caller's `resource` from `expected_epoch` to
        /// `expected_epoch + 1`, only from the epoch it currently holds.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::advance())]
        pub fn advance(
            origin: OriginFor<T>,
            resource: ResourceId,
            expected_epoch: u32,
            new_writer: T::AccountId,
            group_hash: GroupHash,
        ) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            Epochs::<T>::try_mutate(&owner, resource, |maybe| -> DispatchResult {
                let record = maybe.as_mut().ok_or(Error::<T>::UnknownResource)?;
                ensure!(record.epoch == expected_epoch, Error::<T>::StaleEpoch);
                let next = expected_epoch
                    .checked_add(1)
                    .ok_or(Error::<T>::EpochOverflow)?;
                record.epoch = next;
                record.writer = new_writer.clone();
                record.group_hash = group_hash;
                Self::deposit_event(Event::EpochAdvanced {
                    owner: owner.clone(),
                    resource,
                    epoch: next,
                    writer: new_writer,
                    group_hash,
                });
                Ok(())
            })
        }

        /// Remove the caller's record when the database or volume ends, and
        /// release its deposit. Members that find no record refuse writes.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::remove())]
        pub fn remove(origin: OriginFor<T>, resource: ResourceId) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            let record = Epochs::<T>::take(&owner, resource).ok_or(Error::<T>::UnknownResource)?;
            T::Currency::release(
                &HoldReason::EpochDeposit.into(),
                &owner,
                record.deposit,
                Precision::BestEffort,
            )?;
            Self::deposit_event(Event::EpochRemoved { owner, resource });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// Current `(epoch, writer)` for an owner's resource, if it exists.
        pub fn current(owner: &T::AccountId, resource: ResourceId) -> Option<(u32, T::AccountId)> {
            Epochs::<T>::get(owner, resource).map(|r| (r.epoch, r.writer))
        }
    }
}

#[cfg(test)]
mod tests;
