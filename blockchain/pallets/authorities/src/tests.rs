use crate::{
    ChangeWaits, DoubleVote, DoubleVotes, Error, Event, Key, KeyProof, Places, RetiredKeys, Voters,
    KEPT_LISTS,
};
use codec::{Decode, Encode};
use frame_support::{
    assert_noop, assert_ok, derive_impl,
    dispatch::Pays,
    traits::{ConstU32, ConstU64, Hooks},
    BoundedVec,
};
use sp_consensus_aura::sr25519::AuthorityId as AuraId;
use sp_consensus_grandpa::{
    localized_payload, AuthorityId as GrandpaId, Equivocation, EquivocationProof,
};
use sp_core::{ed25519, sr25519, Pair, H256};
use sp_runtime::{traits::IdentityLookup, AccountId32, BuildStorage, DigestItem};

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Timestamp: pallet_timestamp,
        Aura: pallet_aura,
        Grandpa: pallet_grandpa,
        Authorities: crate,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = AccountId32;
    type Lookup = IdentityLookup<AccountId32>;
}

#[derive_impl(pallet_timestamp::config_preludes::TestDefaultConfig)]
impl pallet_timestamp::Config for Test {}

impl pallet_aura::Config for Test {
    type AuthorityId = AuraId;
    type DisabledValidators = ();
    type MaxAuthorities = ConstU32<6>;
    type AllowMultipleBlocksPerSlot = frame_support::traits::ConstBool<false>;
    type SlotDuration = ConstU64<6_000>;
}

impl pallet_grandpa::Config for Test {
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
    type MaxAuthorities = ConstU32<6>;
    type MaxNominators = ConstU32<0>;
    type MaxSetIdSessionEntries = ConstU64<0>;
    type KeyOwnerProof = sp_core::Void;
    type EquivocationReportSystem = ();
}

pub struct Rules;
impl crate::OperatorRules for Rules {
    fn may_operate(account: &AccountId32) -> bool {
        *account != AccountId32::new([0; 32])
    }
}

const DELAY: u64 = 10;

impl crate::Config for Test {
    type AdminOrigin = frame_system::EnsureRoot<AccountId32>;
    type Rules = Rules;
    type ReplaceDelay = ConstU64<DELAY>;
    type WeightInfo = ();
}

/// The key pairs of one authority, made from a number.
struct Server {
    aura: sr25519::Pair,
    grandpa: ed25519::Pair,
}

fn server(seed: u8) -> Server {
    Server {
        aura: sr25519::Pair::from_seed(&[seed; 32]),
        grandpa: ed25519::Pair::from_seed(&[seed; 32]),
    }
}

impl Server {
    fn aura(&self) -> Key {
        self.aura.public().0
    }
    fn grandpa(&self) -> Key {
        self.grandpa.public().0
    }
    fn proofs(&self, operator: &AccountId32) -> (KeyProof, KeyProof) {
        let message = Authorities::possession_message(operator, &self.aura(), &self.grandpa());
        (self.aura.sign(&message).0, self.grandpa.sign(&message).0)
    }
}

fn operator(seed: u8) -> AccountId32 {
    AccountId32::new([seed; 32])
}

fn root() -> RuntimeOrigin {
    frame_system::RawOrigin::Root.into()
}

fn signed(seed: u8) -> RuntimeOrigin {
    RuntimeOrigin::signed(operator(seed))
}

fn new_test_ext(authorities: u8) -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_aura::GenesisConfig::<Test> {
        authorities: (1..=authorities)
            .map(|seed| server(seed).aura.public().into())
            .collect(),
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    pallet_grandpa::GenesisConfig::<Test> {
        authorities: (1..=authorities)
            .map(|seed| (server(seed).grandpa.public().into(), 1))
            .collect(),
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(|| start_block(1));
    ext
}

fn start_block(number: u64) {
    System::reset_events();
    System::initialize(&number, &H256::repeat_byte(1), &Default::default());
    Grandpa::on_initialize(number);
    Authorities::on_initialize(number);
}

/// Ends the present block and starts the next one.
fn next_block() {
    Grandpa::on_finalize(System::block_number());
    start_block(System::block_number() + 1);
}

fn present(authorities: u8) -> Vec<(AccountId32, Key, Key)> {
    (1..=authorities)
        .map(|seed| (operator(seed), server(seed).aura(), server(seed).grandpa()))
        .collect()
}

fn adopt(places: Vec<(AccountId32, Key, Key)>, set_id: u64) -> sp_runtime::DispatchResult {
    Authorities::adopt(root(), BoundedVec::truncate_from(places), set_id)
}

/// A chain of so many authorities, each with its operator.
fn adopted(authorities: u8) -> sp_io::TestExternalities {
    let mut ext = new_test_ext(authorities);
    ext.execute_with(|| {
        assert_ok!(adopt(present(authorities), 0));
    });
    ext
}

fn admit(who: u8, keys: &Server) -> sp_runtime::DispatchResult {
    let (aura_proof, grandpa_proof) = keys.proofs(&operator(who));
    Authorities::admit(
        root(),
        operator(who),
        keys.aura(),
        keys.grandpa(),
        aura_proof,
        grandpa_proof,
    )
}

fn replace(who: u8, keys: &Server) -> sp_runtime::DispatchResult {
    let (aura_proof, grandpa_proof) = keys.proofs(&operator(who));
    Authorities::replace_keys(
        signed(who),
        keys.aura(),
        keys.grandpa(),
        aura_proof,
        grandpa_proof,
    )
}

fn raw(key: &impl AsRef<[u8]>) -> Key {
    key.as_ref().try_into().unwrap()
}

fn aura_list() -> Vec<Key> {
    pallet_aura::Authorities::<Test>::get()
        .iter()
        .map(raw)
        .collect()
}

fn grandpa_list() -> Vec<Key> {
    Grandpa::grandpa_authorities()
        .iter()
        .map(|(key, weight)| {
            assert_eq!(*weight, 1);
            raw(key)
        })
        .collect()
}

fn aura_keys(seeds: &[u8]) -> Vec<Key> {
    seeds.iter().map(|seed| server(*seed).aura()).collect()
}

fn grandpa_keys(seeds: &[u8]) -> Vec<Key> {
    seeds.iter().map(|seed| server(*seed).grandpa()).collect()
}

/// Both consensus pallets have exactly these authorities.
fn assert_lists(seeds: &[u8]) {
    assert_eq!(aura_list(), aura_keys(seeds));
    assert_eq!(grandpa_list(), grandpa_keys(seeds));
}

fn vote(target: u8) -> finality_grandpa::Prevote<H256, u64> {
    finality_grandpa::Prevote {
        target_hash: H256::repeat_byte(target),
        target_number: 5,
    }
}

/// Two votes of one key in round 3 of a list.
fn double_vote(seed: u8, set_id: u64, targets: (u8, u8)) -> Box<EquivocationProof<H256, u64>> {
    let keys = server(seed);
    let signed_vote = |target| {
        let vote = vote(target);
        let payload =
            localized_payload(3, set_id, &finality_grandpa::Message::Prevote(vote.clone()));
        (vote, keys.grandpa.sign(&payload).into())
    };
    Box::new(EquivocationProof::new(
        set_id,
        Equivocation::Prevote(finality_grandpa::Equivocation {
            round_number: 3,
            identity: GrandpaId::from(keys.grandpa.public()),
            first: signed_vote(targets.0),
            second: signed_vote(targets.1),
        }),
    ))
}

#[test]
fn nothing_works_before_the_lists_are_adopted() {
    new_test_ext(5).execute_with(|| {
        assert_noop!(admit(9, &server(9)), Error::<Test>::NotAdopted);
        assert_noop!(replace(1, &server(9)), Error::<Test>::NotAdopted);
        assert_noop!(
            Authorities::remove(root(), operator(1)),
            Error::<Test>::NotAdopted
        );
        assert_noop!(
            Authorities::set_operator(root(), operator(1), operator(9)),
            Error::<Test>::NotAdopted
        );
        assert_noop!(
            Authorities::report_double_vote(signed(9), double_vote(1, 0, (1, 2))),
            Error::<Test>::UnknownVoter
        );
        next_block();
        assert_lists(&[1, 2, 3, 4, 5]);
        assert_eq!(Grandpa::current_set_id(), 0);
    });
}

#[test]
fn only_governance_chooses_operators() {
    adopted(5).execute_with(|| {
        let places = BoundedVec::truncate_from(present(5));
        assert!(Authorities::adopt(signed(1), places, 0).is_err());
        assert!(Authorities::remove(signed(1), operator(1)).is_err());
        assert!(Authorities::set_operator(signed(1), operator(1), operator(9)).is_err());
        let (aura_proof, grandpa_proof) = server(9).proofs(&operator(9));
        assert!(Authorities::admit(
            signed(9),
            operator(9),
            server(9).aura(),
            server(9).grandpa(),
            aura_proof,
            grandpa_proof
        )
        .is_err());
    });
}

#[test]
fn adoption_takes_exactly_the_present_keys() {
    new_test_ext(3).execute_with(|| {
        assert_noop!(adopt(vec![], 0), Error::<Test>::NotThePresentKeys);
        assert_noop!(adopt(present(2), 0), Error::<Test>::NotThePresentKeys);
        assert_noop!(adopt(present(4), 0), Error::<Test>::NotThePresentKeys);
        let mut wrong = present(3);
        wrong[0].2 = server(9).grandpa();
        assert_noop!(adopt(wrong, 0), Error::<Test>::NotThePresentKeys);
        let mut twice = present(3);
        twice[1].0 = operator(1);
        assert_noop!(adopt(twice, 0), Error::<Test>::AlreadyAnOperator);
        let mut nobody = present(3);
        nobody[1].0 = operator(0);
        assert_noop!(adopt(nobody, 0), Error::<Test>::OperatorNotAllowed);

        // The number of the list is what governance read from the nodes.
        assert_ok!(adopt(present(3), 7));
        assert_eq!(Grandpa::current_set_id(), 7);
        assert_eq!(Voters::<Test>::get(7).unwrap(), grandpa_keys(&[1, 2, 3]));
        System::assert_last_event(Event::Adopted { set_id: 7 }.into());

        // The adoption changes no list.
        next_block();
        assert_lists(&[1, 2, 3]);
        assert_eq!(Grandpa::current_set_id(), 7);
        assert!(!System::digest()
            .logs
            .iter()
            .any(|log| matches!(log, DigestItem::Consensus(..))));

        // It can be corrected.
        assert_ok!(adopt(present(3), 6));
        assert_eq!(Grandpa::current_set_id(), 6);
        assert_eq!(Voters::<Test>::iter().count(), 1);
    });
}

#[test]
fn a_repeated_key_is_not_adopted() {
    new_test_ext(4).execute_with(|| {
        let mut keys = present(4);
        keys[3].1 = keys[2].1;
        pallet_aura::Authorities::<Test>::put(BoundedVec::truncate_from(
            keys.iter()
                .map(|place| sr25519::Public::from_raw(place.1).into())
                .collect::<Vec<AuraId>>(),
        ));
        assert_noop!(adopt(keys, 0), Error::<Test>::KeyNotFresh);
    });
}

/// The operator alone replaces both keys: in force for the authors with the next
/// block, announced to the voters by that same block.
#[test]
fn an_operator_replaces_its_keys() {
    adopted(4).execute_with(|| {
        next_block();
        assert_ok!(replace(2, &server(12)));
        assert_lists(&[1, 2, 3, 4]);
        assert_eq!(Grandpa::current_set_id(), 0);

        next_block();
        assert_eq!(aura_list(), aura_keys(&[1, 12, 3, 4]));
        assert_eq!(Grandpa::current_set_id(), 1);
        assert_eq!(
            Voters::<Test>::get(1).unwrap(),
            grandpa_keys(&[1, 12, 3, 4])
        );
        System::assert_last_event(
            Event::Applied {
                set_id: 1,
                places: 4,
            }
            .into(),
        );
        Grandpa::on_finalize(System::block_number());
        assert_lists(&[1, 12, 3, 4]);
        let announced: Vec<_> = System::digest()
            .logs
            .iter()
            .filter_map(|log| match log {
                DigestItem::Consensus(engine, _) => Some(*engine),
                _ => None,
            })
            .collect();
        assert_eq!(
            announced,
            vec![
                sp_consensus_aura::AURA_ENGINE_ID,
                sp_consensus_grandpa::GRANDPA_ENGINE_ID
            ]
        );

        // Applied once.
        start_block(System::block_number() + 1);
        assert_eq!(Grandpa::current_set_id(), 1);
        assert!(!ChangeWaits::<Test>::exists());
    });
}

#[test]
fn replacing_waits_its_turn() {
    adopted(4).execute_with(|| {
        next_block();
        assert_ok!(replace(2, &server(12)));
        assert_noop!(replace(2, &server(13)), Error::<Test>::TooSoon);
        // Another operator is not held back by it, in the same block either.
        assert_ok!(replace(3, &server(14)));
        next_block();
        assert_eq!(aura_list(), aura_keys(&[1, 12, 14, 4]));
        assert_eq!(Grandpa::current_set_id(), 1);
        for _ in 1..DELAY - 1 {
            next_block();
        }
        assert_noop!(replace(2, &server(13)), Error::<Test>::TooSoon);
        next_block();
        assert_ok!(replace(2, &server(13)));
    });
}

#[test]
fn a_removal_and_a_replacement_in_one_block_both_hold() {
    adopted(5).execute_with(|| {
        assert_ok!(replace(2, &server(12)));
        assert_ok!(Authorities::remove(root(), operator(2)));
        assert_ok!(replace(3, &server(13)));
        assert_ok!(admit(6, &server(6)));
        next_block();
        next_block();
        assert_lists(&[1, 13, 4, 5, 6]);
        assert_eq!(Grandpa::current_set_id(), 1);
        assert_noop!(replace(2, &server(14)), Error::<Test>::NotAnOperator);
    });
}

#[test]
fn a_new_key_proves_itself_and_was_never_used() {
    adopted(5).execute_with(|| {
        next_block();
        let keys = server(12);
        let (aura_proof, grandpa_proof) = keys.proofs(&operator(2));
        let call = |who: u8, aura: &Server, grandpa: &Server, a: KeyProof, g: KeyProof| {
            Authorities::replace_keys(signed(who), aura.aura(), grandpa.grandpa(), a, g)
        };
        // Another operator cannot use the proofs, nor may one of them be wrong.
        assert_noop!(
            call(3, &keys, &keys, aura_proof, grandpa_proof),
            Error::<Test>::BadKeyProof
        );
        assert_noop!(
            call(2, &keys, &keys, [0; 64], grandpa_proof),
            Error::<Test>::BadKeyProof
        );
        assert_noop!(
            call(2, &keys, &keys, aura_proof, [0; 64]),
            Error::<Test>::BadKeyProof
        );
        // Proofs made for another chain.
        let genesis = System::block_hash(0);
        frame_system::BlockHash::<Test>::insert(0, H256::repeat_byte(8));
        assert_noop!(
            call(2, &keys, &keys, aura_proof, grandpa_proof),
            Error::<Test>::BadKeyProof
        );
        frame_system::BlockHash::<Test>::insert(0, genesis);
        // A present key, its own included.
        assert_noop!(replace(2, &server(3)), Error::<Test>::KeyNotFresh);
        assert_noop!(replace(2, &server(2)), Error::<Test>::KeyNotFresh);
        assert_noop!(admit(6, &server(3)), Error::<Test>::KeyNotFresh);

        assert_ok!(call(2, &keys, &keys, aura_proof, grandpa_proof));
        // A past one, for whoever.
        assert!(RetiredKeys::<Test>::contains_key(server(2).aura()));
        assert!(RetiredKeys::<Test>::contains_key(server(2).grandpa()));
        assert_noop!(replace(3, &server(2)), Error::<Test>::KeyNotFresh);
        assert_noop!(admit(6, &server(2)), Error::<Test>::KeyNotFresh);
        assert_ok!(Authorities::remove(root(), operator(5)));
        assert_noop!(admit(6, &server(5)), Error::<Test>::KeyNotFresh);
    });
}

#[test]
fn the_list_stays_between_four_and_the_maximum() {
    adopted(5).execute_with(|| {
        assert_ok!(admit(6, &server(6)));
        assert_noop!(admit(7, &server(7)), Error::<Test>::TooManyPlaces);
        assert_noop!(admit(6, &server(8)), Error::<Test>::AlreadyAnOperator);
        assert_ok!(Authorities::remove(root(), operator(6)));
        assert_ok!(Authorities::remove(root(), operator(5)));
        assert_noop!(
            Authorities::remove(root(), operator(4)),
            Error::<Test>::TooFewPlaces
        );
        assert_noop!(
            Authorities::remove(root(), operator(5)),
            Error::<Test>::NotAnOperator
        );
    });
}

#[test]
fn a_place_changes_hands() {
    adopted(4).execute_with(|| {
        next_block();
        assert_noop!(
            Authorities::set_operator(root(), operator(1), operator(2)),
            Error::<Test>::AlreadyAnOperator
        );
        assert_noop!(
            Authorities::set_operator(root(), operator(1), operator(0)),
            Error::<Test>::OperatorNotAllowed
        );
        assert_noop!(
            Authorities::set_operator(root(), operator(8), operator(9)),
            Error::<Test>::NotAnOperator
        );
        assert_ok!(Authorities::set_operator(root(), operator(1), operator(9)));
        assert!(Authorities::is_operator(&operator(9)));
        assert!(!Authorities::is_operator(&operator(1)));
        assert!(!ChangeWaits::<Test>::exists());
        assert_noop!(replace(1, &server(12)), Error::<Test>::NotAnOperator);
        assert_ok!(replace(9, &server(12)));
    });
}

#[test]
fn a_double_vote_costs_the_place() {
    adopted(5).execute_with(|| {
        next_block();
        let post = Authorities::report_double_vote(signed(9), double_vote(2, 0, (1, 2))).unwrap();
        assert_eq!(post.pays_fee, Pays::No);
        let vote = DoubleVote {
            set_id: 0,
            round: 3,
        };
        assert_eq!(
            DoubleVotes::<Test>::get(server(2).grandpa()),
            Some(vote.clone())
        );
        System::assert_last_event(
            Event::DoubleVoteProven {
                grandpa: server(2).grandpa(),
                vote,
                removed: Some(operator(2)),
            }
            .into(),
        );
        assert_noop!(
            Authorities::report_double_vote(signed(9), double_vote(2, 0, (3, 4))),
            Error::<Test>::AlreadyReported
        );
        // Four are left: the next one is only recorded.
        assert_ok!(Authorities::report_double_vote(
            signed(9),
            double_vote(3, 0, (1, 2))
        ));
        System::assert_last_event(
            Event::DoubleVoteProven {
                grandpa: server(3).grandpa(),
                vote: DoubleVote {
                    set_id: 0,
                    round: 3,
                },
                removed: None,
            }
            .into(),
        );
        next_block();
        next_block();
        assert_lists(&[1, 3, 4, 5]);

        // It does so again on a later list, once there are five.
        assert_ok!(admit(6, &server(6)));
        next_block();
        next_block();
        assert_noop!(
            Authorities::report_double_vote(signed(9), double_vote(3, 0, (3, 4))),
            Error::<Test>::AlreadyReported
        );
        assert_ok!(Authorities::report_double_vote(
            signed(9),
            double_vote(3, 2, (1, 2))
        ));
        next_block();
        next_block();
        assert_lists(&[1, 4, 5, 6]);
    });
}

/// Whoever stole a key that was replaced since cannot take the new one off.
#[test]
fn a_double_vote_of_a_replaced_key_is_only_recorded() {
    adopted(5).execute_with(|| {
        next_block();
        assert_ok!(replace(2, &server(12)));
        next_block();
        assert_ok!(Authorities::report_double_vote(
            signed(9),
            double_vote(2, 0, (1, 2))
        ));
        assert!(DoubleVotes::<Test>::contains_key(server(2).grandpa()));
        next_block();
        assert_lists(&[1, 12, 3, 4, 5]);
    });
}

#[test]
fn a_double_vote_is_proven_against_its_own_list() {
    adopted(5).execute_with(|| {
        next_block();
        let report = |proof| Authorities::report_double_vote(signed(9), proof);
        assert_noop!(
            report(double_vote(2, 0, (1, 1))),
            Error::<Test>::BadVoteProof
        );
        // Signed for another list, presented as this one.
        let other = double_vote(2, 1, (1, 2));
        let mut bytes = other.encode();
        bytes[..8].copy_from_slice(&0u64.to_le_bytes());
        let forged = Decode::decode(&mut &bytes[..]).unwrap();
        assert_noop!(report(forged), Error::<Test>::BadVoteProof);
        assert_noop!(report(other), Error::<Test>::UnknownVoter);
        // Not a voter of that list.
        assert_noop!(
            report(double_vote(9, 0, (1, 2))),
            Error::<Test>::UnknownVoter
        );
        assert_ok!(admit(6, &server(6)));
        next_block();
        next_block();
        assert_noop!(
            report(double_vote(6, 0, (1, 2))),
            Error::<Test>::UnknownVoter
        );
        assert_ok!(report(double_vote(6, 1, (1, 2))));
    });
}

#[test]
fn past_lists_are_kept_for_a_bounded_number_of_changes() {
    adopted(5).execute_with(|| {
        for _ in 0..KEPT_LISTS + 3 {
            ChangeWaits::<Test>::put(());
            next_block();
        }
        assert_eq!(Grandpa::current_set_id(), KEPT_LISTS + 3);
        assert_eq!(Voters::<Test>::iter().count() as u64, KEPT_LISTS);
        assert!(!Voters::<Test>::contains_key(3));
        assert!(Voters::<Test>::contains_key(4));
        assert_noop!(
            Authorities::report_double_vote(signed(9), double_vote(2, 3, (1, 2))),
            Error::<Test>::UnknownVoter
        );
        assert_ok!(Authorities::report_double_vote(
            signed(9),
            double_vote(2, 4, (1, 2))
        ));
    });
}

/// The recovery runtime replaces the voters by a change that waits some blocks.
#[test]
fn a_change_under_way_goes_first() {
    adopted(5).execute_with(|| {
        next_block();
        assert_ok!(replace(2, &server(12)));
        assert_ok!(Grandpa::schedule_change(
            vec![(server(20).grandpa.public().into(), 1)],
            3,
            None
        ));
        assert_noop!(adopt(present(5), 0), Error::<Test>::ChangeWaiting);
        for _ in 0..3 {
            next_block();
            assert!(ChangeWaits::<Test>::exists());
            assert_eq!(aura_list(), aura_keys(&[1, 2, 3, 4, 5]));
            assert_eq!(Grandpa::current_set_id(), 0);
        }
        next_block();
        assert!(!ChangeWaits::<Test>::exists());
        next_block();
        assert_lists(&[1, 12, 3, 4, 5]);
    });
}

#[test]
fn a_recovery_starts_over_with_an_adoption() {
    adopted(5).execute_with(|| {
        assert_ok!(replace(2, &server(12)));
        Authorities::lists_were_replaced(|key| *key == server(1).aura());
        assert!(Places::<Test>::get().is_empty());
        assert!(!RetiredKeys::<Test>::contains_key(server(1).aura()));
        for key in [server(1).grandpa(), server(2).aura(), server(12).grandpa()] {
            assert!(RetiredKeys::<Test>::contains_key(key));
        }
        next_block();
        assert_eq!(Grandpa::current_set_id(), 0);
        assert_noop!(replace(3, &server(13)), Error::<Test>::NotAdopted);
        assert_ok!(adopt(present(5), 4));
        assert_ok!(replace(3, &server(13)));
        next_block();
        assert_eq!(Grandpa::current_set_id(), 5);
    });
}

/// The message can be read neither as a finality vote nor as the 32 bytes an
/// author signs for a block.
#[test]
fn the_message_is_no_vote_and_no_block() {
    new_test_ext(4).execute_with(|| {
        let message = Authorities::possession_message(&operator(1), &[2; 32], &[3; 32]);
        assert_eq!(message.len(), 26 + 4 * 32);
        assert!(message.starts_with(b"openinfra/"));
        let vote = localized_payload(1, 0, &finality_grandpa::Message::Prevote(vote(1)));
        assert_ne!(message[0], vote[0]);
        assert_eq!(message[26..58], System::block_hash(0).encode()[..]);
    });
}
