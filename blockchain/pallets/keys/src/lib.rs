//! Key rotation (ADR-049 Amendment 6). An identity is the account that first
//! held a role. It never moves: every record stays keyed by it. What rotates is
//! the key that may act for it.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod extension;
#[cfg(test)]
mod tests;

pub use extension::{CheckRetiredKey, PRESENT_KEY_CALL, RETIRED_KEY, ROTATED_IDENTITY};
pub use pallet::*;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::pallet_prelude::DispatchResult;
use frame_support::weights::Weight;
use scale_info::TypeInfo;
use sp_runtime::AccountId32;

/// The domain tag of the signed rotation message.
pub const DOMAIN: [u8; 25] = *b"openinfra/key-rotation/v1";

/// A signature over the rotation message. Only these two schemes.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
)]
pub enum KeySignature {
    Ed25519([u8; 64]),
    Sr25519([u8; 64]),
}

impl KeySignature {
    fn verifies(&self, message: &[u8], key: &AccountId32) -> bool {
        let key: [u8; 32] = key.clone().into();
        match self {
            KeySignature::Ed25519(raw) => sp_io::crypto::ed25519_verify(
                &sp_core::ed25519::Signature::from_raw(*raw),
                message,
                &sp_core::ed25519::Public::from_raw(key),
            ),
            KeySignature::Sr25519(raw) => sp_io::crypto::sr25519_verify(
                &sp_core::sr25519::Signature::from_raw(*raw),
                message,
                &sp_core::sr25519::Public::from_raw(key),
            ),
        }
    }
}

/// What the runtime knows about accounts and this pallet does not.
pub trait IdentityRules {
    /// Whether `identity` may rotate at all.
    fn may_rotate(identity: &AccountId32) -> bool;

    /// Whether `new_key` has never signed and holds no record of its own.
    fn is_fresh(new_key: &AccountId32) -> bool;

    /// Replaces the identity's statement key when it is the outgoing acting
    /// key, and does nothing otherwise. `ed25519` says what the new key is.
    fn rotate_statement_key(
        identity: &AccountId32,
        outgoing: &AccountId32,
        new_key: &AccountId32,
        ed25519: bool,
    ) -> DispatchResult;
}

pub trait WeightInfo {
    fn act_as() -> Weight;
    fn rotate() -> Weight;
    fn rotate_by_signature() -> Weight;
}

impl WeightInfo for () {
    fn act_as() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn rotate() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn rotate_by_signature() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use alloc::boxed::Box;
    use frame_support::{
        dispatch::{DispatchErrorWithPostInfo, GetDispatchInfo, PostDispatchInfo},
        pallet_prelude::*,
        traits::{
            fungible::{Inspect, Mutate},
            tokens::{Fortitude, Precision, Preservation},
            Contains, IsSubType, IsType,
        },
    };
    use frame_system::pallet_prelude::*;
    use sp_runtime::traits::{Dispatchable, Saturating, Zero};

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Inspect<<T as frame_system::Config>::AccountId>>::Balance;

    #[pallet::config]
    pub trait Config: frame_system::Config<AccountId = AccountId32> {
        type RuntimeCall: Parameter
            + Dispatchable<RuntimeOrigin = Self::RuntimeOrigin, PostInfo = PostDispatchInfo>
            + GetDispatchInfo
            + IsSubType<Call<Self>>
            + IsType<<Self as frame_system::Config>::RuntimeCall>;

        type Currency: Mutate<Self::AccountId>;

        type Rules: IdentityRules;

        /// The calls `act_as` may dispatch. `act_as` itself is always refused.
        type ActAsCalls: Contains<<Self as Config>::RuntimeCall>;

        /// The calls a present key may sign itself.
        type PresentKeyCalls: Contains<<Self as frame_system::Config>::RuntimeCall>;

        /// Burned from the identity's free balance at each rotation.
        #[pallet::constant]
        type RotationFee: Get<BalanceOf<Self>>;

        /// Moved from the identity to the new key for its fees, or what is there.
        #[pallet::constant]
        type RotationFloat: Get<BalanceOf<Self>>;

        /// How far ahead a signed rotation's deadline may be.
        #[pallet::constant]
        type MaxDeadline: Get<BlockNumberFor<Self>>;

        type WeightInfo: WeightInfo;
    }

    /// A key that was an identity's acting key, and when.
    #[derive(Clone, Debug, Eq, PartialEq, Encode, Decode, TypeInfo, MaxEncodedLen)]
    pub struct PastKey<BlockNumber> {
        pub key: AccountId32,
        pub from: BlockNumber,
        pub to: BlockNumber,
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    /// Set once an identity has rotated. Absent: the identity signs for itself.
    #[pallet::storage]
    pub type CurrentKey<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, T::AccountId, OptionQuery>;

    #[pallet::storage]
    pub type IdentityOfKey<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, T::AccountId, OptionQuery>;

    /// Keys that sign nothing any more. Never pruned: a pruned key would be
    /// usable again. An identity's own account is not listed; [`CurrentKey`]
    /// refuses it.
    #[pallet::storage]
    pub type RetiredKeys<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

    /// Rotations an identity has made, for replay protection.
    #[pallet::storage]
    pub type Rotations<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    #[pallet::storage]
    pub type KeyHistory<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Twox64Concat,
        u32,
        PastKey<BlockNumberFor<T>>,
        OptionQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        Rotated {
            identity: T::AccountId,
            new_key: T::AccountId,
            rotation: u32,
        },
        ActedAs {
            identity: T::AccountId,
            key: T::AccountId,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// This account cannot be an identity.
        NotRotatable,
        /// The account is a present key or a retired key.
        NotAnIdentity,
        DeadlinePassed,
        DeadlineTooFar,
        /// The new key has signed before, holds a record, or has been a key.
        KeyNotFresh,
        BadNewKeySignature,
        BadKeySignature,
        /// The signer is not the identity's present key.
        NotPresentKey,
        CallNotAllowed,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Dispatches `call` as `identity`, signed by its present key. Fails
        /// when `call` fails, so a successful extrinsic means a successful call.
        #[pallet::call_index(0)]
        #[pallet::weight({
            let info = call.get_dispatch_info();
            (
                T::WeightInfo::act_as().saturating_add(info.call_weight),
                DispatchClass::Normal,
            )
        })]
        pub fn act_as(
            origin: OriginFor<T>,
            identity: T::AccountId,
            call: Box<<T as Config>::RuntimeCall>,
        ) -> DispatchResultWithPostInfo {
            let key = ensure_signed(origin)?;
            ensure!(
                CurrentKey::<T>::get(&identity).as_ref() == Some(&key),
                Error::<T>::NotPresentKey
            );
            let info = call.get_dispatch_info();
            ensure!(
                info.class == DispatchClass::Normal
                    && !matches!(call.is_sub_type(), Some(Call::act_as { .. }))
                    && T::ActAsCalls::contains(&call),
                Error::<T>::CallNotAllowed
            );
            // An ordinary signed origin: it carries the base call filter.
            let result = call.dispatch(frame_system::RawOrigin::Signed(identity.clone()).into());
            let post = match result {
                Ok(post) => post,
                Err(error) => error.post_info,
            };
            let post_info = PostDispatchInfo {
                actual_weight: Some(
                    T::WeightInfo::act_as()
                        .saturating_add(post.actual_weight.unwrap_or(info.call_weight)),
                ),
                pays_fee: post.pays_fee,
            };
            match result {
                Ok(_) => {
                    Self::deposit_event(Event::ActedAs { identity, key });
                    Ok(post_info)
                }
                Err(error) => Err(DispatchErrorWithPostInfo {
                    post_info,
                    error: error.error,
                }),
            }
        }

        /// The identity replaces its own acting key. Signed by the identity:
        /// directly the first time, through `act_as` afterwards.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::rotate())]
        pub fn rotate(
            origin: OriginFor<T>,
            new_key: T::AccountId,
            deadline: BlockNumberFor<T>,
            new_key_signature: KeySignature,
        ) -> DispatchResult {
            let identity = ensure_signed(origin)?;
            Self::do_rotate(identity, new_key, deadline, None, new_key_signature)
        }

        /// The same, carried by anyone who pays the fee, with the acting key's
        /// signature over the message.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::rotate_by_signature())]
        pub fn rotate_by_signature(
            origin: OriginFor<T>,
            identity: T::AccountId,
            new_key: T::AccountId,
            deadline: BlockNumberFor<T>,
            key_signature: KeySignature,
            new_key_signature: KeySignature,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            Self::do_rotate(
                identity,
                new_key,
                deadline,
                Some(key_signature),
                new_key_signature,
            )
        }
    }

    impl<T: Config> Pallet<T> {
        /// The key that acts for `identity`.
        pub fn acting_key(identity: &T::AccountId) -> T::AccountId {
            CurrentKey::<T>::get(identity).unwrap_or_else(|| identity.clone())
        }

        /// What both keys sign.
        pub fn rotation_message(
            identity: &T::AccountId,
            new_key: &T::AccountId,
            deadline: BlockNumberFor<T>,
        ) -> alloc::vec::Vec<u8> {
            (
                DOMAIN,
                frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero()),
                identity,
                Self::acting_key(identity),
                new_key,
                Rotations::<T>::get(identity),
                deadline,
            )
                .encode()
        }

        fn do_rotate(
            identity: T::AccountId,
            new_key: T::AccountId,
            deadline: BlockNumberFor<T>,
            key_signature: Option<KeySignature>,
            new_key_signature: KeySignature,
        ) -> DispatchResult {
            // The zero account is nobody's: it is neither an identity nor a key.
            let zero = AccountId32::new([0; 32]);
            ensure!(identity != zero, Error::<T>::NotRotatable);
            ensure!(new_key != zero, Error::<T>::KeyNotFresh);
            ensure!(T::Rules::may_rotate(&identity), Error::<T>::NotRotatable);
            ensure!(
                !IdentityOfKey::<T>::contains_key(&identity)
                    && !RetiredKeys::<T>::contains_key(&identity),
                Error::<T>::NotAnIdentity
            );
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(now <= deadline, Error::<T>::DeadlinePassed);
            ensure!(
                deadline.saturating_sub(now) <= T::MaxDeadline::get(),
                Error::<T>::DeadlineTooFar
            );
            let outgoing = Self::acting_key(&identity);
            ensure!(
                new_key != identity
                    && !CurrentKey::<T>::contains_key(&new_key)
                    && !IdentityOfKey::<T>::contains_key(&new_key)
                    && !RetiredKeys::<T>::contains_key(&new_key)
                    && T::Rules::is_fresh(&new_key),
                Error::<T>::KeyNotFresh
            );
            let message = Self::rotation_message(&identity, &new_key, deadline);
            ensure!(
                new_key_signature.verifies(&message, &new_key),
                Error::<T>::BadNewKeySignature
            );
            if let Some(signature) = key_signature {
                ensure!(
                    signature.verifies(&message, &outgoing),
                    Error::<T>::BadKeySignature
                );
            }
            T::Rules::rotate_statement_key(
                &identity,
                &outgoing,
                &new_key,
                matches!(new_key_signature, KeySignature::Ed25519(_)),
            )?;

            // The identity's own account keeps its balance and its records.
            let first = outgoing == identity;
            if !first {
                let left = T::Currency::reducible_balance(
                    &outgoing,
                    Preservation::Expendable,
                    Fortitude::Polite,
                );
                if !left.is_zero() {
                    T::Currency::transfer(&outgoing, &identity, left, Preservation::Expendable)?;
                }
            }
            T::Currency::burn_from(
                &identity,
                T::RotationFee::get(),
                Preservation::Preserve,
                Precision::Exact,
                Fortitude::Polite,
            )?;
            // A present key's account is kept while it is one, so that an
            // emptied key does not restart its nonce.
            frame_system::Pallet::<T>::inc_providers(&new_key);
            let float = T::RotationFloat::get().min(T::Currency::reducible_balance(
                &identity,
                Preservation::Preserve,
                Fortitude::Polite,
            ));
            if !float.is_zero() {
                T::Currency::transfer(&identity, &new_key, float, Preservation::Preserve)?;
            }

            let rotation = Rotations::<T>::get(&identity);
            let from = rotation
                .checked_sub(1)
                .and_then(|previous| KeyHistory::<T>::get(&identity, previous))
                .map_or_else(Zero::zero, |past| past.to);
            KeyHistory::<T>::insert(
                &identity,
                rotation,
                PastKey {
                    key: outgoing.clone(),
                    from,
                    to: now,
                },
            );
            if !first {
                RetiredKeys::<T>::insert(&outgoing, now);
                IdentityOfKey::<T>::remove(&outgoing);
                frame_system::Pallet::<T>::dec_providers(&outgoing)?;
            }
            CurrentKey::<T>::insert(&identity, &new_key);
            IdentityOfKey::<T>::insert(&new_key, &identity);
            let rotation = rotation.saturating_add(1);
            Rotations::<T>::insert(&identity, rotation);
            Self::deposit_event(Event::Rotated {
                identity,
                new_key,
                rotation,
            });
            Ok(())
        }
    }
}
