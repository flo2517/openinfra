//! The transaction extension that refuses what a rotation retired. It adds no
//! bytes to an extrinsic.

use crate::{Config, CurrentKey, IdentityOfKey, RetiredKeys};
use codec::{Decode, DecodeWithMemTracking, Encode};
use core::marker::PhantomData;
use frame_support::{pallet_prelude::*, traits::Contains};
use scale_info::TypeInfo;
use sp_runtime::{
    traits::{
        AsSystemOriginSigner, DispatchInfoOf, Dispatchable, TransactionExtension, ValidateResult,
    },
    transaction_validity::{InvalidTransaction, TransactionSource, ValidTransaction},
};

/// `InvalidTransaction::Custom` codes. 1 is the runtime's immortal-era refusal.
pub const RETIRED_KEY: u8 = 2;
pub const ROTATED_IDENTITY: u8 = 3;
pub const PRESENT_KEY_CALL: u8 = 4;

/// Three rules for a signed extrinsic: a retired key signs nothing, an identity
/// that has rotated signs nothing with its own account, and a present key signs
/// only what [`Config::PresentKeyCalls`] lists.
#[derive(Encode, Decode, DecodeWithMemTracking, Clone, Eq, PartialEq, TypeInfo)]
#[scale_info(skip_type_params(T))]
pub struct CheckRetiredKey<T>(PhantomData<T>);

impl<T> CheckRetiredKey<T> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<T> Default for CheckRetiredKey<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> core::fmt::Debug for CheckRetiredKey<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CheckRetiredKey")
    }
}

impl<T: Config + Send + Sync> TransactionExtension<<T as frame_system::Config>::RuntimeCall>
    for CheckRetiredKey<T>
where
    <<T as frame_system::Config>::RuntimeCall as Dispatchable>::RuntimeOrigin:
        AsSystemOriginSigner<T::AccountId> + Clone,
{
    const IDENTIFIER: &'static str = "CheckRetiredKey";
    type Implicit = ();
    type Val = ();
    type Pre = ();

    fn weight(&self, _: &<T as frame_system::Config>::RuntimeCall) -> Weight {
        T::DbWeight::get().reads(3)
    }

    fn validate(
        &self,
        origin: <<T as frame_system::Config>::RuntimeCall as Dispatchable>::RuntimeOrigin,
        call: &<T as frame_system::Config>::RuntimeCall,
        _info: &DispatchInfoOf<<T as frame_system::Config>::RuntimeCall>,
        _len: usize,
        _self_implicit: Self::Implicit,
        _inherited_implication: &impl Encode,
        _source: TransactionSource,
    ) -> ValidateResult<Self::Val, <T as frame_system::Config>::RuntimeCall> {
        if let Some(who) = origin.as_system_origin_signer() {
            let refused = if RetiredKeys::<T>::contains_key(who) {
                Some(RETIRED_KEY)
            } else if CurrentKey::<T>::contains_key(who) {
                Some(ROTATED_IDENTITY)
            } else if IdentityOfKey::<T>::contains_key(who) && !T::PresentKeyCalls::contains(call) {
                Some(PRESENT_KEY_CALL)
            } else {
                None
            };
            if let Some(code) = refused {
                return Err(InvalidTransaction::Custom(code).into());
            }
        }
        Ok((ValidTransaction::default(), (), origin))
    }

    sp_runtime::impl_tx_ext_default!(<T as frame_system::Config>::RuntimeCall; prepare);
}
