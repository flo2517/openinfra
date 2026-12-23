#![cfg_attr(not(feature = "std"), no_std)]
//! The on-chain pointer to a tenant's sealed bucket manifest (ADR-074).
//!
//! A tenant keeps the list of a bucket's objects in a manifest that only it
//! can open, stored on storage nodes. This pallet records, per tenant account
//! and opaque bucket identifier, which manifest is the current one: a
//! sequence number, the manifest's identifiers and the provider accounts that
//! hold it. No name, size or endpoint goes on chain.
//!
//! The sequence only moves forward by one, so an older pointer cannot be
//! replayed over a newer one, and two publications from the same base cannot
//! both succeed.
//!
//! A removed bucket id must not be used again: a new record starts at sequence
//! 1. A client keeps the highest sequence it saw for a bucket.

pub use pallet::*;

#[cfg(test)]
mod tests;

use frame_support::weights::Weight;

/// The most nodes a manifest pointer names (ADR-068 §6: three copies).
pub const MAX_HOLDERS: u32 = 3;
/// The fewest, which is the write quorum of ADR-068 §6.
pub const MIN_HOLDERS: u32 = 2;

/// Whether an account is a provider that may be named as holding a manifest.
pub trait HolderSource<AccountId> {
    fn may_hold(who: &AccountId) -> bool;
}

pub trait WeightInfo {
    fn set_manifest() -> Weight;
    fn remove_bucket() -> Weight;
}

impl WeightInfo for () {
    fn set_manifest() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove_bucket() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use frame_support::{
        pallet_prelude::*,
        traits::{
            fungible::{Inspect, MutateHold},
            tokens::Precision,
        },
    };
    use frame_system::pallet_prelude::*;

    const STORAGE_VERSION: StorageVersion = StorageVersion::new(0);

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Inspect<<T as frame_system::Config>::AccountId>>::Balance;

    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The refundable deposit for one bucket's record (ADR-046 §3).
        #[codec(index = 0)]
        BucketDeposit,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// The currency the bucket deposit is held in.
        type Currency: MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        type RuntimeHoldReason: From<HoldReason>;
        /// Held once per bucket, released by [`Pallet::remove_bucket`].
        #[pallet::constant]
        type BucketDeposit: Get<BalanceOf<Self>>;
        /// Which accounts may be named as manifest holders.
        type Holders: HolderSource<Self::AccountId>;
        type WeightInfo: WeightInfo;
    }

    /// The current manifest of one bucket.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct BucketPointer<T: Config> {
        /// 1 for the first publication, then one more each time.
        pub sequence: u64,
        /// Selects the manifest's data key, which only the tenant can derive.
        pub manifest_id: [u8; 16],
        /// The content address of the sealed manifest on the nodes.
        pub blob_id: [u8; 32],
        /// The providers that hold it.
        pub holders: BoundedVec<T::AccountId, ConstU32<MAX_HOLDERS>>,
        pub updated_at: BlockNumberFor<T>,
        /// What was held for this record, so that removal releases exactly
        /// that even after [`Config::BucketDeposit`] changes.
        pub deposit: BalanceOf<T>,
    }

    /// (tenant account, bucket id) -> the bucket's current manifest.
    #[pallet::storage]
    pub type Buckets<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        [u8; 32],
        BucketPointer<T>,
        OptionQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        ManifestSet {
            tenant: T::AccountId,
            bucket_id: [u8; 32],
            sequence: u64,
        },
        BucketRemoved {
            tenant: T::AccountId,
            bucket_id: [u8; 32],
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// The sequence is not the next one: another publication came first,
        /// or an old one is being replayed.
        StaleSequence,
        /// Fewer than two holders were named.
        TooFewHolders,
        /// A holder is named twice.
        DuplicateHolder,
        /// A holder is not a provider in good standing.
        InvalidHolder,
        /// The tenant has no record of this bucket.
        NoSuchBucket,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Makes a manifest the current one of the caller's bucket. `sequence`
        /// must be 1 for a new bucket and the stored sequence plus one
        /// otherwise. A new bucket holds the deposit.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::set_manifest())]
        pub fn set_manifest(
            origin: OriginFor<T>,
            bucket_id: [u8; 32],
            sequence: u64,
            manifest_id: [u8; 16],
            blob_id: [u8; 32],
            holders: BoundedVec<T::AccountId, ConstU32<MAX_HOLDERS>>,
        ) -> DispatchResult {
            let tenant = ensure_signed(origin)?;
            ensure!(
                holders.len() >= MIN_HOLDERS as usize,
                Error::<T>::TooFewHolders
            );
            for (position, holder) in holders.iter().enumerate() {
                ensure!(
                    holders.iter().take(position).all(|other| other != holder),
                    Error::<T>::DuplicateHolder
                );
                ensure!(T::Holders::may_hold(holder), Error::<T>::InvalidHolder);
            }

            let stored = Buckets::<T>::get(&tenant, bucket_id);
            let previous = stored.as_ref().map_or(0, |pointer| pointer.sequence);
            ensure!(
                previous.checked_add(1) == Some(sequence),
                Error::<T>::StaleSequence
            );
            let deposit = match stored {
                Some(pointer) => pointer.deposit,
                None => {
                    let deposit = T::BucketDeposit::get();
                    T::Currency::hold(&HoldReason::BucketDeposit.into(), &tenant, deposit)?;
                    deposit
                }
            };

            Buckets::<T>::insert(
                &tenant,
                bucket_id,
                BucketPointer {
                    sequence,
                    manifest_id,
                    blob_id,
                    holders,
                    updated_at: frame_system::Pallet::<T>::block_number(),
                    deposit,
                },
            );
            Self::deposit_event(Event::ManifestSet {
                tenant,
                bucket_id,
                sequence,
            });
            Ok(())
        }

        /// Removes the caller's record of a bucket and releases its deposit.
        /// The blobs on the nodes are the tenant's to delete.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::remove_bucket())]
        pub fn remove_bucket(origin: OriginFor<T>, bucket_id: [u8; 32]) -> DispatchResult {
            let tenant = ensure_signed(origin)?;
            let pointer = Buckets::<T>::take(&tenant, bucket_id).ok_or(Error::<T>::NoSuchBucket)?;
            T::Currency::release(
                &HoldReason::BucketDeposit.into(),
                &tenant,
                pointer.deposit,
                Precision::BestEffort,
            )?;
            Self::deposit_event(Event::BucketRemoved { tenant, bucket_id });
            Ok(())
        }
    }
}
