//! The chain's authorities (ADR-085): who runs each place, how its two keys are
//! replaced, and what a double vote costs.
//!
//! A place is one block author (Aura) that is also one finality voter (GRANDPA).
//! Governance chooses its operator, an account whose key is not on the server.
//!
//! The calls only change [`pallet::Places`]. The next block starts by handing the
//! whole list to both consensus pallets as one ordinary change, so several calls
//! in one block all hold. Until governance has adopted the present lists, the
//! pallet does nothing.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(test)]
mod tests;

pub use pallet::*;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::weights::Weight;
use scale_info::TypeInfo;
use sp_runtime::AccountId32;

/// The domain tag of the message the new keys of a place sign.
pub const DOMAIN: [u8; 26] = *b"openinfra/authority-key/v1";

/// No removal goes below this many places (ADR-085).
pub const MIN_PLACES: usize = 4;

/// How many lists of voters are kept, the present one included.
pub const KEPT_LISTS: u64 = 64;

/// A public key of an authority: Sr25519 for Aura, Ed25519 for GRANDPA.
pub type Key = [u8; 32];
/// That key's signature over [`Pallet::possession_message`].
pub type KeyProof = [u8; 64];

/// One authority.
#[derive(Clone, Debug, Eq, PartialEq, Encode, Decode, TypeInfo, MaxEncodedLen)]
pub struct Place<BlockNumber> {
    pub operator: AccountId32,
    pub aura: Key,
    pub grandpa: Key,
    /// When the operator or its admission last set the keys, zero if never.
    pub keys_since: BlockNumber,
}

/// Where a key voted twice.
#[derive(
    Clone, Debug, Eq, PartialEq, Encode, Decode, DecodeWithMemTracking, TypeInfo, MaxEncodedLen,
)]
pub struct DoubleVote {
    pub set_id: u64,
    pub round: u64,
}

/// What the runtime knows about accounts and this pallet does not.
pub trait OperatorRules {
    /// Whether this account can sign for a place: it is not a key of another
    /// identity.
    fn may_operate(account: &AccountId32) -> bool;
}

pub trait WeightInfo {
    fn adopt() -> Weight;
    fn admit() -> Weight;
    fn remove() -> Weight;
    fn set_operator() -> Weight;
    fn replace_keys() -> Weight;
    fn report_double_vote() -> Weight;
    fn apply() -> Weight;
}

impl WeightInfo for () {
    fn adopt() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn admit() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn set_operator() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn replace_keys() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn report_double_vote() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn apply() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use alloc::{boxed::Box, vec::Vec};
    use frame_support::pallet_prelude::*;
    use frame_system::pallet_prelude::*;
    use sp_consensus_aura::sr25519::AuthorityId as AuraId;
    use sp_consensus_grandpa::{AuthorityId as GrandpaId, EquivocationProof};
    use sp_runtime::traits::{Saturating, Zero};

    pub type MaxPlaces<T> = <T as pallet_aura::Config>::MaxAuthorities;
    pub type PlacesOf<T> = BoundedVec<Place<BlockNumberFor<T>>, MaxPlaces<T>>;

    #[pallet::config]
    pub trait Config:
        frame_system::Config<AccountId = AccountId32>
        + pallet_aura::Config<AuthorityId = AuraId>
        + pallet_grandpa::Config
    {
        /// Chooses the operators: a governance decision in the runtime (ADR-049).
        type AdminOrigin: EnsureOrigin<Self::RuntimeOrigin>;

        type Rules: OperatorRules;

        /// How long an operator waits after its keys were set before it may
        /// replace them.
        #[pallet::constant]
        type ReplaceDelay: Get<BlockNumberFor<Self>>;

        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    /// The authorities. Empty until governance adopts the present lists.
    #[pallet::storage]
    pub type Places<T: Config> = StorageValue<_, PlacesOf<T>, ValueQuery>;

    /// Set when [`Places`] holds keys the consensus pallets do not have yet.
    #[pallet::storage]
    pub type ChangeWaits<T: Config> = StorageValue<_, (), OptionQuery>;

    /// The voters of the present list and of the ones before it, by the number
    /// the votes carry. At most [`KEPT_LISTS`].
    #[pallet::storage]
    pub type Voters<T: Config> =
        StorageMap<_, Twox64Concat, u64, BoundedVec<Key, MaxPlaces<T>>, OptionQuery>;

    /// Keys that had a place. Never pruned: a pruned key would be usable again.
    #[pallet::storage]
    pub type RetiredKeys<T: Config> =
        StorageMap<_, Blake2_128Concat, Key, BlockNumberFor<T>, OptionQuery>;

    /// The last double vote proven against a voting key.
    #[pallet::storage]
    pub type DoubleVotes<T: Config> = StorageMap<_, Blake2_128Concat, Key, DoubleVote, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        /// Governance named the operators of the present authorities.
        Adopted {
            set_id: u64,
        },
        Admitted {
            operator: T::AccountId,
            aura: Key,
            grandpa: Key,
        },
        Removed {
            operator: T::AccountId,
        },
        OperatorChanged {
            old: T::AccountId,
            new: T::AccountId,
        },
        KeysReplaced {
            operator: T::AccountId,
            aura: Key,
            grandpa: Key,
        },
        /// `removed` names the operator that lost its place, if one did.
        DoubleVoteProven {
            grandpa: Key,
            vote: DoubleVote,
            removed: Option<T::AccountId>,
        },
        /// Both consensus pallets have the list. Its voters take over once this
        /// block is finalized.
        Applied {
            set_id: u64,
            places: u32,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// Governance has not adopted the present authorities.
        NotAdopted,
        /// The keys given are not the ones the chain has now.
        NotThePresentKeys,
        /// A change of the list has not been applied yet.
        ChangeWaiting,
        NotAnOperator,
        AlreadyAnOperator,
        /// This account cannot be an operator.
        OperatorNotAllowed,
        TooManyPlaces,
        /// The list would have fewer than four places.
        TooFewPlaces,
        /// A key has or had a place, or is given twice.
        KeyNotFresh,
        /// A new key did not sign the request.
        BadKeyProof,
        /// The keys of this place were set too recently.
        TooSoon,
        /// The key was not on that list of voters, or the list is not kept.
        UnknownVoter,
        /// A double vote of this key on this list or a later one is recorded.
        AlreadyReported,
        /// The two votes do not prove a double vote.
        BadVoteProof,
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_initialize(_now: BlockNumberFor<T>) -> Weight {
            if ChangeWaits::<T>::exists() {
                Self::apply();
                <T as Config>::WeightInfo::apply()
            } else {
                T::DbWeight::get().reads(1)
            }
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Names the operator of each present authority. The keys must be exactly
        /// the ones the chain has. `set_id` is the number the nodes count for the
        /// present list of voters: zero on a chain whose voters never changed.
        /// Also corrects either one later.
        #[pallet::call_index(0)]
        #[pallet::weight(<T as Config>::WeightInfo::adopt())]
        pub fn adopt(
            origin: OriginFor<T>,
            places: BoundedVec<(T::AccountId, Key, Key), MaxPlaces<T>>,
            set_id: u64,
        ) -> DispatchResult {
            T::AdminOrigin::ensure_origin(origin)?;
            ensure!(
                !ChangeWaits::<T>::exists() && !pallet_grandpa::PendingChange::<T>::exists(),
                Error::<T>::ChangeWaiting
            );
            let mut aura: Vec<Key> = pallet_aura::Authorities::<T>::get()
                .iter()
                .map(raw)
                .collect();
            let mut grandpa: Vec<Key> = pallet_grandpa::Authorities::<T>::get()
                .iter()
                .map(|(key, _)| raw(key))
                .collect();
            let mut given_aura: Vec<Key> = places.iter().map(|place| place.1).collect();
            let mut given_grandpa: Vec<Key> = places.iter().map(|place| place.2).collect();
            for list in [&mut aura, &mut grandpa, &mut given_aura, &mut given_grandpa] {
                list.sort_unstable();
            }
            ensure!(
                !places.is_empty() && aura == given_aura && grandpa == given_grandpa,
                Error::<T>::NotThePresentKeys
            );
            for keys in [&aura, &grandpa] {
                ensure!(
                    keys.windows(2).all(|pair| pair[0] != pair[1]),
                    Error::<T>::KeyNotFresh
                );
            }
            let mut adopted = PlacesOf::<T>::default();
            for (operator, aura, grandpa) in places {
                Self::check_operator(&adopted, &operator)?;
                adopted
                    .try_push(Place {
                        operator,
                        aura,
                        grandpa,
                        keys_since: Zero::zero(),
                    })
                    .map_err(|_| Error::<T>::TooManyPlaces)?;
            }
            // Lists kept under another count prove nothing any more.
            let _ = Voters::<T>::clear(u32::MAX, None);
            pallet_grandpa::CurrentSetId::<T>::put(set_id);
            Voters::<T>::insert(set_id, voters::<T>(&adopted));
            Places::<T>::put(adopted);
            Self::deposit_event(Event::Adopted { set_id });
            Ok(())
        }

        /// Gives an operator a place. The operator's node makes the keys and the
        /// proofs (`author_rotateKeysWithOwner`).
        #[pallet::call_index(1)]
        #[pallet::weight(<T as Config>::WeightInfo::admit())]
        pub fn admit(
            origin: OriginFor<T>,
            operator: T::AccountId,
            aura: Key,
            grandpa: Key,
            aura_proof: KeyProof,
            grandpa_proof: KeyProof,
        ) -> DispatchResult {
            T::AdminOrigin::ensure_origin(origin)?;
            let mut places = Self::adopted()?;
            Self::check_operator(&places, &operator)?;
            Self::check_new_keys(
                &places,
                &operator,
                (&aura, &grandpa),
                (&aura_proof, &grandpa_proof),
            )?;
            places
                .try_push(Place {
                    operator: operator.clone(),
                    aura,
                    grandpa,
                    keys_since: frame_system::Pallet::<T>::block_number(),
                })
                .map_err(|_| Error::<T>::TooManyPlaces)?;
            Self::change(places);
            Self::deposit_event(Event::Admitted {
                operator,
                aura,
                grandpa,
            });
            Ok(())
        }

        /// Takes an operator's place away.
        #[pallet::call_index(2)]
        #[pallet::weight(<T as Config>::WeightInfo::remove())]
        pub fn remove(origin: OriginFor<T>, operator: T::AccountId) -> DispatchResult {
            T::AdminOrigin::ensure_origin(origin)?;
            let mut places = Self::adopted()?;
            let index = position(&places, &operator).ok_or(Error::<T>::NotAnOperator)?;
            ensure!(places.len() > MIN_PLACES, Error::<T>::TooFewPlaces);
            Self::take_place(&mut places, index);
            Self::change(places);
            Self::deposit_event(Event::Removed { operator });
            Ok(())
        }

        /// Gives a place to another account, keys unchanged: for an operator key
        /// that is lost.
        #[pallet::call_index(3)]
        #[pallet::weight(<T as Config>::WeightInfo::set_operator())]
        pub fn set_operator(
            origin: OriginFor<T>,
            old: T::AccountId,
            new: T::AccountId,
        ) -> DispatchResult {
            T::AdminOrigin::ensure_origin(origin)?;
            let mut places = Self::adopted()?;
            Self::check_operator(&places, &new)?;
            let index = position(&places, &old).ok_or(Error::<T>::NotAnOperator)?;
            places[index].operator = new.clone();
            Places::<T>::put(places);
            Self::deposit_event(Event::OperatorChanged { old, new });
            Ok(())
        }

        /// The operator replaces both keys of its place. The old ones keep working
        /// until the voters have finalized the block that applies the change.
        #[pallet::call_index(4)]
        #[pallet::weight(<T as Config>::WeightInfo::replace_keys())]
        pub fn replace_keys(
            origin: OriginFor<T>,
            aura: Key,
            grandpa: Key,
            aura_proof: KeyProof,
            grandpa_proof: KeyProof,
        ) -> DispatchResult {
            let operator = ensure_signed(origin)?;
            let mut places = Self::adopted()?;
            let index = position(&places, &operator).ok_or(Error::<T>::NotAnOperator)?;
            let now = frame_system::Pallet::<T>::block_number();
            let since = places[index].keys_since;
            ensure!(
                since.is_zero() || now.saturating_sub(since) >= T::ReplaceDelay::get(),
                Error::<T>::TooSoon
            );
            Self::check_new_keys(
                &places,
                &operator,
                (&aura, &grandpa),
                (&aura_proof, &grandpa_proof),
            )?;
            Self::retire(&places[index]);
            places[index].aura = aura;
            places[index].grandpa = grandpa;
            places[index].keys_since = now;
            Self::change(places);
            Self::deposit_event(Event::KeysReplaced {
                operator,
                aura,
                grandpa,
            });
            Ok(())
        }

        /// Proves that a key voted for two blocks in one round. Anyone may, and it
        /// is free when the proof holds. The key loses its place if it still has one
        /// and four remain; otherwise the vote is only recorded.
        #[pallet::call_index(5)]
        #[pallet::weight(<T as Config>::WeightInfo::report_double_vote())]
        pub fn report_double_vote(
            origin: OriginFor<T>,
            proof: Box<EquivocationProof<T::Hash, BlockNumberFor<T>>>,
        ) -> DispatchResultWithPostInfo {
            ensure_signed(origin)?;
            let grandpa = raw(proof.offender());
            let vote = DoubleVote {
                set_id: proof.set_id(),
                round: proof.round(),
            };
            ensure!(
                Voters::<T>::get(vote.set_id).is_some_and(|voters| voters.contains(&grandpa)),
                Error::<T>::UnknownVoter
            );
            ensure!(
                DoubleVotes::<T>::get(grandpa).is_none_or(|known| known.set_id < vote.set_id),
                Error::<T>::AlreadyReported
            );
            ensure!(
                sp_consensus_grandpa::check_equivocation_proof(*proof),
                Error::<T>::BadVoteProof
            );
            DoubleVotes::<T>::insert(grandpa, &vote);
            let mut places = Places::<T>::get();
            let removed = places
                .iter()
                .position(|place| place.grandpa == grandpa)
                .filter(|_| places.len() > MIN_PLACES)
                .map(|index| {
                    let operator = Self::take_place(&mut places, index);
                    Self::change(places);
                    operator
                });
            Self::deposit_event(Event::DoubleVoteProven {
                grandpa,
                vote,
                removed,
            });
            Ok(Pays::No.into())
        }
    }

    impl<T: Config> Pallet<T> {
        /// What both new keys of a place sign. It names the chain and the operator,
        /// and starts with bytes no block and no finality vote starts with.
        pub fn possession_message(operator: &T::AccountId, aura: &Key, grandpa: &Key) -> Vec<u8> {
            (
                DOMAIN,
                frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero()),
                operator,
                aura,
                grandpa,
            )
                .encode()
        }

        pub fn is_operator(account: &T::AccountId) -> bool {
            position(&Places::<T>::get(), account).is_some()
        }

        /// Forgets the places after the lists were replaced from outside (the
        /// recovery runtime), and retires the keys that are no longer on them.
        /// Governance adopts the new lists afterwards.
        pub fn lists_were_replaced(still_listed: impl Fn(&Key) -> bool) {
            let now = frame_system::Pallet::<T>::block_number();
            for place in Places::<T>::take() {
                for key in [place.aura, place.grandpa] {
                    if !still_listed(&key) {
                        RetiredKeys::<T>::insert(key, now);
                    }
                }
            }
            ChangeWaits::<T>::kill();
        }

        /// Hands the list to both consensus pallets. A change already under way
        /// (only the recovery runtime makes one that lasts) goes first.
        fn apply() {
            let places = Places::<T>::get();
            let voters_list = places
                .iter()
                .map(|place| (grandpa_id(place.grandpa), 1))
                .collect();
            // Dated at this block and without delay: this very block announces it
            // to the nodes and its voters take over once it is finalized.
            if pallet_grandpa::Pallet::<T>::schedule_change(voters_list, Zero::zero(), None)
                .is_err()
            {
                return;
            }
            let authors: Vec<AuraId> = places
                .iter()
                .map(|place| sp_core::sr25519::Public::from_raw(place.aura).into())
                .collect();
            pallet_aura::Pallet::<T>::change_authorities(BoundedVec::truncate_from(authors));
            // The number the nodes give this list: `pallet_grandpa` moves its own
            // only through the session pallet, which this runtime does not have.
            let set_id = pallet_grandpa::CurrentSetId::<T>::get().saturating_add(1);
            pallet_grandpa::CurrentSetId::<T>::put(set_id);
            Voters::<T>::insert(set_id, voters::<T>(&places));
            if let Some(old) = set_id.checked_sub(KEPT_LISTS) {
                Voters::<T>::remove(old);
            }
            ChangeWaits::<T>::kill();
            Self::deposit_event(Event::Applied {
                set_id,
                places: places.len() as u32,
            });
        }

        fn adopted() -> Result<PlacesOf<T>, Error<T>> {
            let places = Places::<T>::get();
            ensure!(!places.is_empty(), Error::<T>::NotAdopted);
            Ok(places)
        }

        fn change(places: PlacesOf<T>) {
            Places::<T>::put(places);
            ChangeWaits::<T>::put(());
        }

        fn take_place(places: &mut PlacesOf<T>, index: usize) -> T::AccountId {
            let place = places.remove(index);
            Self::retire(&place);
            place.operator
        }

        fn retire(place: &Place<BlockNumberFor<T>>) {
            let now = frame_system::Pallet::<T>::block_number();
            RetiredKeys::<T>::insert(place.aura, now);
            RetiredKeys::<T>::insert(place.grandpa, now);
        }

        fn check_operator(places: &PlacesOf<T>, operator: &T::AccountId) -> DispatchResult {
            ensure!(
                position(places, operator).is_none(),
                Error::<T>::AlreadyAnOperator
            );
            ensure!(
                T::Rules::may_operate(operator),
                Error::<T>::OperatorNotAllowed
            );
            Ok(())
        }

        fn check_new_keys(
            places: &PlacesOf<T>,
            operator: &T::AccountId,
            (aura, grandpa): (&Key, &Key),
            (aura_proof, grandpa_proof): (&KeyProof, &KeyProof),
        ) -> DispatchResult {
            let taken = |key: &Key| {
                RetiredKeys::<T>::contains_key(key)
                    || places
                        .iter()
                        .any(|place| place.aura == *key || place.grandpa == *key)
            };
            ensure!(
                aura != grandpa && !taken(aura) && !taken(grandpa),
                Error::<T>::KeyNotFresh
            );
            let message = Self::possession_message(operator, aura, grandpa);
            ensure!(
                sp_io::crypto::sr25519_verify(
                    &sp_core::sr25519::Signature::from_raw(*aura_proof),
                    &message,
                    &sp_core::sr25519::Public::from_raw(*aura),
                ) && sp_io::crypto::ed25519_verify(
                    &sp_core::ed25519::Signature::from_raw(*grandpa_proof),
                    &message,
                    &sp_core::ed25519::Public::from_raw(*grandpa),
                ),
                Error::<T>::BadKeyProof
            );
            Ok(())
        }
    }

    fn position<B>(places: &[Place<B>], operator: &AccountId32) -> Option<usize> {
        places.iter().position(|place| place.operator == *operator)
    }

    fn voters<T: Config>(places: &PlacesOf<T>) -> BoundedVec<Key, MaxPlaces<T>> {
        BoundedVec::truncate_from(places.iter().map(|place| place.grandpa).collect())
    }

    fn raw(key: &impl AsRef<[u8]>) -> Key {
        key.as_ref().try_into().unwrap_or_default()
    }

    fn grandpa_id(key: Key) -> GrandpaId {
        sp_core::ed25519::Public::from_raw(key).into()
    }
}
