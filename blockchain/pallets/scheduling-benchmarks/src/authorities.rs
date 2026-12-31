//! `pallet-authorities` (ADR-085), with the longest list the chain takes.

use frame_benchmarking::v2::*;

pub struct AuthoritiesBench<T: crate::Config>(pallet_authorities::Pallet<T>);

#[benchmarks]
mod authorities {
    use crate::{authorities::AuthoritiesBench as Pallet, Config};
    use alloc::{boxed::Box, vec::Vec};
    use frame_support::{
        traits::{Get, Hooks},
        BoundedVec, WeakBoundedVec,
    };
    use frame_system::{pallet_prelude::BlockNumberFor, RawOrigin};
    use pallet_authorities::{
        Call, ChangeWaits, Key, KeyProof, Places, RetiredKeys, Voters, KEPT_LISTS,
    };
    use sp_core::{crypto::KeyTypeId, ed25519, sr25519};
    use sp_runtime::{traits::Hash, AccountId32};

    const KEY_TYPE: KeyTypeId = KeyTypeId(*b"auth");

    struct Keys {
        aura: sr25519::Public,
        grandpa: ed25519::Public,
    }

    fn generate() -> Keys {
        Keys {
            aura: sp_io::crypto::sr25519_generate(KEY_TYPE, None),
            grandpa: sp_io::crypto::ed25519_generate(KEY_TYPE, None),
        }
    }

    fn proofs<T: Config>(keys: &Keys, operator: &AccountId32) -> (KeyProof, KeyProof) {
        let message = pallet_authorities::Pallet::<T>::possession_message(
            operator,
            &keys.aura.0,
            &keys.grandpa.0,
        );
        (
            sp_io::crypto::sr25519_sign(KEY_TYPE, &keys.aura, &message)
                .expect("the key was generated here")
                .0,
            sp_io::crypto::ed25519_sign(KEY_TYPE, &keys.grandpa, &message)
                .expect("the key was generated here")
                .0,
        )
    }

    fn operator(index: u32) -> AccountId32 {
        let mut account = [0x0f; 32];
        account[..4].copy_from_slice(&index.to_le_bytes());
        AccountId32::new(account)
    }

    fn most<T: Config>() -> u32 {
        <T as pallet_aura::Config>::MaxAuthorities::get()
    }

    /// So many authorities, adopted.
    fn adopted<T: Config>(count: u32) -> Vec<(AccountId32, Key, Key)> {
        let places = listed::<T>(count);
        pallet_authorities::Pallet::<T>::adopt(
            <T as Config>::governance_origin(),
            BoundedVec::truncate_from(places.clone()),
            KEPT_LISTS,
        )
        .expect("the present keys");
        places
    }

    fn listed<T: Config>(count: u32) -> Vec<(AccountId32, Key, Key)> {
        let keys: Vec<Keys> = (0..count).map(|_| generate()).collect();
        pallet_aura::Authorities::<T>::put(BoundedVec::truncate_from(
            keys.iter().map(|keys| keys.aura.into()).collect(),
        ));
        pallet_grandpa::Authorities::<T>::put(WeakBoundedVec::force_from(
            keys.iter().map(|keys| (keys.grandpa.into(), 1)).collect(),
            None,
        ));
        keys.iter()
            .enumerate()
            .map(|(index, keys)| (operator(index as u32), keys.aura.0, keys.grandpa.0))
            .collect()
    }

    #[benchmark]
    fn adopt() {
        // A correction, which also clears every kept list.
        let places = adopted::<T>(most::<T>());
        for set_id in 0..KEPT_LISTS {
            Voters::<T>::insert(set_id, BoundedVec::truncate_from(all_voters(&places)));
        }
        let origin = <T as Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as T::RuntimeOrigin,
            BoundedVec::truncate_from(places),
            7,
        );

        assert_eq!(pallet_grandpa::CurrentSetId::<T>::get(), 7);
    }

    fn all_voters(places: &[(AccountId32, Key, Key)]) -> Vec<Key> {
        places.iter().map(|place| place.2).collect()
    }

    #[benchmark]
    fn admit() {
        adopted::<T>(most::<T>() - 1);
        let who = operator(99);
        let keys = generate();
        let (aura_proof, grandpa_proof) = proofs::<T>(&keys, &who);
        let origin = <T as Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as T::RuntimeOrigin,
            who.clone(),
            keys.aura.0,
            keys.grandpa.0,
            aura_proof,
            grandpa_proof,
        );

        assert!(pallet_authorities::Pallet::<T>::is_operator(&who));
    }

    #[benchmark]
    fn remove() {
        adopted::<T>(most::<T>());
        let origin = <T as Config>::governance_origin();

        #[extrinsic_call]
        _(origin as T::RuntimeOrigin, operator(0));

        assert!(!pallet_authorities::Pallet::<T>::is_operator(&operator(0)));
    }

    #[benchmark]
    fn set_operator() {
        let last = most::<T>() - 1;
        adopted::<T>(last + 1);
        let origin = <T as Config>::governance_origin();

        #[extrinsic_call]
        _(origin as T::RuntimeOrigin, operator(last), operator(99));

        assert!(pallet_authorities::Pallet::<T>::is_operator(&operator(99)));
    }

    #[benchmark]
    fn replace_keys() {
        let last = most::<T>() - 1;
        let places = adopted::<T>(last + 1);
        let who = operator(last);
        let keys = generate();
        let (aura_proof, grandpa_proof) = proofs::<T>(&keys, &who);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(who),
            keys.aura.0,
            keys.grandpa.0,
            aura_proof,
            grandpa_proof,
        );

        assert!(RetiredKeys::<T>::contains_key(places[last as usize].1));
    }

    #[benchmark]
    fn report_double_vote() {
        let last = most::<T>() - 1;
        let places = adopted::<T>(last + 1);
        let voter = ed25519::Public::from_raw(places[last as usize].2);
        let set_id = KEPT_LISTS;
        let vote = |target: u8| {
            let vote = finality_grandpa::Precommit::<T::Hash, BlockNumberFor<T>> {
                target_hash: T::Hashing::hash(&[target]),
                target_number: 5u32.into(),
            };
            let payload = sp_consensus_grandpa::localized_payload(
                3,
                set_id,
                &finality_grandpa::Message::Precommit(vote.clone()),
            );
            let signature = sp_io::crypto::ed25519_sign(KEY_TYPE, &voter, &payload)
                .expect("the key was generated here");
            (vote, signature.into())
        };
        let proof = Box::new(sp_consensus_grandpa::EquivocationProof::new(
            set_id,
            sp_consensus_grandpa::Equivocation::Precommit(finality_grandpa::Equivocation {
                round_number: 3,
                identity: voter.into(),
                first: vote(1),
                second: vote(2),
            }),
        ));

        #[extrinsic_call]
        _(RawOrigin::Signed(operator(99)), proof);

        assert!(!pallet_authorities::Pallet::<T>::is_operator(&operator(
            last
        )));
    }

    /// The start of the block that applies a change, and what it adds to the end
    /// of that block in `pallet-grandpa`.
    #[benchmark]
    fn apply() {
        let places = adopted::<T>(most::<T>());
        Voters::<T>::insert(1, BoundedVec::truncate_from(all_voters(&places)));
        ChangeWaits::<T>::put(());
        // A benchmark that starts at block zero is moved to block one after this.
        let now = BlockNumberFor::<T>::from(5u32);
        frame_system::Pallet::<T>::set_block_number(now);

        #[block]
        {
            pallet_authorities::Pallet::<T>::on_initialize(now);
            pallet_grandpa::Pallet::<T>::on_finalize(now);
        }

        assert!(!ChangeWaits::<T>::exists());
        assert!(!pallet_grandpa::PendingChange::<T>::exists());
        assert_eq!(Places::<T>::get().len() as u32, most::<T>());
        assert!(!Voters::<T>::contains_key(1));
        assert!(Voters::<T>::contains_key(KEPT_LISTS + 1));
    }
}
