//! `pallet-keys` (ADR-049 Amendment 6). The worst case of a rotation is a
//! provider's second one by signature: the outgoing key is swept and retired
//! and the statement key is replaced.

use frame_benchmarking::v2::*;

pub struct KeysBench<T: crate::Config>(pallet_keys::Pallet<T>);

#[benchmarks]
mod keys {
    use crate::{keys::KeysBench as Pallet, Config, BENCH_ENDOWMENT};
    use alloc::boxed::Box;
    use frame_support::traits::Get;
    use frame_system::RawOrigin;
    use pallet_keys::{Call, CurrentKey, IdentityOfKey, KeySignature, Rotations};
    use sp_core::{crypto::KeyTypeId, ed25519};
    use sp_runtime::AccountId32;

    const KEY_TYPE: KeyTypeId = KeyTypeId(*b"keys");

    fn generate() -> (ed25519::Public, AccountId32) {
        let public = sp_io::crypto::ed25519_generate(KEY_TYPE, None);
        (public, AccountId32::new(public.0))
    }

    fn sign(public: &ed25519::Public, message: &[u8]) -> KeySignature {
        let signature = sp_io::crypto::ed25519_sign(KEY_TYPE, public, message)
            .expect("the key was generated here");
        KeySignature::Ed25519(signature.0)
    }

    /// A provider identity that already rotated once, to `present`.
    fn rotated_provider<T: Config>() -> (AccountId32, ed25519::Public, AccountId32) {
        let (_, identity) = generate();
        let (present_public, present) = generate();
        T::endow_account(&identity, BENCH_ENDOWMENT);
        T::endow_account(&present, BENCH_ENDOWMENT);
        frame_system::Pallet::<T>::inc_providers(&present);
        let statement_key: [u8; 32] = present.clone().into();
        pallet_provider_registry::Providers::<T>::insert(
            &identity,
            pallet_provider_registry::Provider {
                owner: identity.clone(),
                public_key: statement_key,
                status: pallet_provider_registry::ProviderStatus::Active,
            },
        );
        pallet_provider_registry::ProviderByKey::<T>::insert(statement_key, &identity);
        CurrentKey::<T>::insert(&identity, &present);
        IdentityOfKey::<T>::insert(&present, &identity);
        Rotations::<T>::insert(&identity, 1);
        (identity, present_public, present)
    }

    #[benchmark]
    fn act_as() {
        let (identity, _, present) = rotated_provider::<T>();
        let call = T::keys_remark();

        #[extrinsic_call]
        act_as(RawOrigin::Signed(present), identity.clone(), Box::new(call));

        assert!(CurrentKey::<T>::contains_key(&identity));
    }

    #[benchmark]
    fn rotate() {
        let (identity, _, _) = rotated_provider::<T>();
        let (new_public, new_key) = generate();
        let deadline = frame_system::Pallet::<T>::block_number() + T::MaxDeadline::get();
        let message = pallet_keys::Pallet::<T>::rotation_message(&identity, &new_key, deadline);
        let signature = sign(&new_public, &message);

        #[extrinsic_call]
        rotate(
            RawOrigin::Signed(identity.clone()),
            new_key.clone(),
            deadline,
            signature,
        );

        assert_eq!(CurrentKey::<T>::get(&identity), Some(new_key));
    }

    #[benchmark]
    fn rotate_by_signature() {
        let (identity, present_public, _) = rotated_provider::<T>();
        let (new_public, new_key) = generate();
        let deadline = frame_system::Pallet::<T>::block_number() + T::MaxDeadline::get();
        let message = pallet_keys::Pallet::<T>::rotation_message(&identity, &new_key, deadline);
        let key_signature = sign(&present_public, &message);
        let new_key_signature = sign(&new_public, &message);
        let relayer: AccountId32 = generate().1;

        #[extrinsic_call]
        rotate_by_signature(
            RawOrigin::Signed(relayer),
            identity.clone(),
            new_key.clone(),
            deadline,
            key_signature,
            new_key_signature,
        );

        assert_eq!(CurrentKey::<T>::get(&identity), Some(new_key));
    }
}
