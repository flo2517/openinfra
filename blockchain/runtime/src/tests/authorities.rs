//! ADR-085 with this runtime's own wiring: governance, the node's key request and
//! what the consensus runtime APIs answer.

use super::threats::{chain, id, signed};
use super::*;
use frame_support::{assert_noop, assert_ok, traits::Hooks, BoundedVec};
use pallet_authorities::{Error, Key, KeyProof, Places};
use polkadot_sdk::sp_keystore::{testing::MemoryKeystore, KeystoreExt};
use sp_consensus_grandpa::runtime_decl_for_grandpa_api::GrandpaApi;
use sp_core::Encode;
use sp_session::runtime_decl_for_session_keys::SessionKeysV2;

type NodeKeys = ((Key, Key), (KeyProof, KeyProof));

/// What `author_rotateKeysWithOwner` returns to an operator.
fn node_makes_keys(operator: &interface::AccountId) -> NodeKeys {
    let made = Runtime::generate_session_keys(operator.encode(), None);
    let keys: [u8; 64] = made.keys.try_into().expect("two keys");
    let proof: [u8; 128] = made.proof.try_into().expect("two signatures");
    (
        (
            keys[..32].try_into().unwrap(),
            keys[32..].try_into().unwrap(),
        ),
        (
            proof[..64].try_into().unwrap(),
            proof[64..].try_into().unwrap(),
        ),
    )
}

/// Runs `test` on a chain of `count` authorities, with a node's keystore.
fn with_authorities(count: u8, test: impl FnOnce()) {
    let mut ext = chain(&[id(101)]);
    ext.register_extension(KeystoreExt::new(MemoryKeystore::new()));
    ext.execute_with(|| {
        let mut places = Vec::new();
        for n in 0..count {
            let ((aura, grandpa), _) = node_makes_keys(&id(150 + n));
            places.push((id(150 + n), aura, grandpa));
        }
        pallet_aura::Authorities::<Runtime>::put(BoundedVec::truncate_from(
            places
                .iter()
                .map(|place| sp_core::sr25519::Public::from_raw(place.1).into())
                .collect(),
        ));
        pallet_grandpa::Authorities::<Runtime>::put(
            frame_support::WeakBoundedVec::<_, _>::force_from(
                places
                    .iter()
                    .map(|place| (sp_core::ed25519::Public::from_raw(place.2).into(), 1))
                    .collect(),
                None,
            ),
        );
        assert_ok!(Authorities::adopt(
            governance_origin(),
            BoundedVec::truncate_from(places),
            0
        ));
        test();
    });
}

/// Ends this block and starts the next, for the pallets that change the lists.
fn next_block() {
    let now = System::block_number();
    Grandpa::on_finalize(now);
    System::set_block_number(now + 1);
    Authorities::on_initialize(now + 1);
}

/// The node makes the keys and the proofs, the operator signs one call, and the
/// two consensus APIs, which nodes and light clients read, answer with the new
/// lists and their number.
#[test]
fn a_node_makes_keys_that_the_chain_takes() {
    with_authorities(4, || {
        let operator = id(151);
        let ((aura, grandpa), (aura_proof, grandpa_proof)) = node_makes_keys(&operator);
        // Made for this operator only.
        assert_noop!(
            Authorities::replace_keys(signed(&id(152)), aura, grandpa, aura_proof, grandpa_proof),
            Error::<Runtime>::BadKeyProof
        );
        assert_ok!(Authorities::replace_keys(
            signed(&operator),
            aura,
            grandpa,
            aura_proof,
            grandpa_proof
        ));
        next_block();
        Grandpa::on_finalize(System::block_number());
        assert_eq!(Runtime::current_set_id(), 1);
        let voters = Runtime::grandpa_authorities();
        let authors = <Runtime as sp_consensus_aura::runtime_decl_for_aura_api::AuraApi<
            Block,
            sp_consensus_aura::sr25519::AuthorityId,
        >>::authorities();
        assert_eq!((voters.len(), authors.len()), (4, 4));
        assert_eq!(voters[1].0.as_ref() as &[u8], &grandpa[..]);
        assert_eq!(authors[1].as_ref() as &[u8], &aura[..]);
    });
}

#[test]
fn keys_made_without_an_operator_have_no_proof() {
    with_authorities(4, || {
        let made = Runtime::generate_session_keys(Vec::new(), None);
        assert!(made.proof.is_empty());
        let keys = Runtime::decode_session_keys(made.keys.clone()).expect("two keys");
        assert_eq!(
            keys[0],
            (made.keys[..32].to_vec(), sp_core::crypto::key_types::AURA)
        );
        assert_eq!(
            keys[1],
            (
                made.keys[32..].to_vec(),
                sp_core::crypto::key_types::GRANDPA
            )
        );
        assert!(Runtime::decode_session_keys(vec![0; 63]).is_none());
        assert!(Runtime::decode_session_keys(vec![0; 65]).is_none());
    });
}

/// An operator signs for itself, and no identity rotates onto its account.
#[test]
fn an_operator_is_no_key_of_another_identity() {
    use pallet_keys::IdentityRules;
    with_authorities(4, || {
        let (identity, present, retired) = (id(160), id(161), id(162));
        pallet_keys::CurrentKey::<Runtime>::insert(&identity, &present);
        pallet_keys::IdentityOfKey::<Runtime>::insert(&present, &identity);
        pallet_keys::RetiredKeys::<Runtime>::insert(&retired, 1);
        for account in [present, retired] {
            assert_noop!(
                Authorities::set_operator(governance_origin(), id(150), account),
                Error::<Runtime>::OperatorNotAllowed
            );
        }
        // An identity that rotated signs through `act_as`.
        assert_ok!(Authorities::set_operator(
            governance_origin(),
            id(150),
            identity
        ));
        assert!(!KeyRules::is_fresh(&id(151)));
    });
}

/// The longest adoption fits in a proposal, and only governance sends it.
#[test]
fn a_vote_can_carry_every_call_of_governance() {
    use frame_support::dispatch::GetDispatchInfo;
    let places: Vec<_> = (0..MAX_AUTHORITIES as u8)
        .map(|n| (id(n), [n; 32], [n; 32]))
        .collect();
    let calls: [RuntimeCall; 4] = [
        pallet_authorities::Call::adopt {
            places: BoundedVec::truncate_from(places),
            set_id: u64::MAX,
        }
        .into(),
        pallet_authorities::Call::admit {
            operator: id(1),
            aura: [1; 32],
            grandpa: [2; 32],
            aura_proof: [3; 64],
            grandpa_proof: [4; 64],
        }
        .into(),
        pallet_authorities::Call::remove { operator: id(1) }.into(),
        pallet_authorities::Call::set_operator {
            old: id(1),
            new: id(2),
        }
        .into(),
    ];
    chain(&[id(101)]).execute_with(|| {
        seed_governance_validators(3);
        let limits: frame_system::limits::BlockWeights =
            <Runtime as frame_system::Config>::BlockWeights::get();
        let largest = limits
            .get(frame_support::dispatch::DispatchClass::Normal)
            .max_extrinsic
            .expect("bounded");
        for call in calls {
            assert!(call.get_dispatch_info().call_weight.all_lt(largest));
            assert!(!is_emergency_call(&call));
            assert_ok!(Governance::propose(
                signed(&id(101)),
                alloc::boxed::Box::new(call)
            ));
        }
        assert!(Places::<Runtime>::get().is_empty());
    });
}

/// The operators' commands encode these calls by hand, in Go. The same file is
/// read by `TestAuthorityCallsMatchTheRuntime`.
#[test]
fn the_calls_are_the_ones_the_commands_encode() {
    use codec::DecodeAll;
    let committed: Vec<(&str, Vec<u8>)> =
        include_str!("../../../../docs/adr/vectors/authority-calls.txt")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let (name, bytes) = line.split_once(' ').expect("name and hex");
                (name, sp_core::bytes::from_hex(bytes).expect("hex"))
            })
            .collect();
    let (_, report) = committed
        .iter()
        .find(|(name, _)| *name == "report_double_vote")
        .expect("listed");
    let proof =
        sp_consensus_grandpa::EquivocationProof::<H256, BlockNumberFor<Runtime>>::decode_all(
            &mut &report[2..],
        )
        .expect("the bytes a node logs");
    assert_eq!((proof.set_id(), proof.round()), (6, 7));
    assert_eq!(proof.offender().as_ref() as &[u8], &[8; 32]);
    let calls: [(&str, RuntimeCall); 6] = [
        (
            "adopt",
            pallet_authorities::Call::adopt {
                places: BoundedVec::truncate_from(vec![
                    (id(1), [2; 32], [3; 32]),
                    (id(6), [7; 32], [8; 32]),
                ]),
                set_id: 9,
            }
            .into(),
        ),
        (
            "admit",
            pallet_authorities::Call::admit {
                operator: id(1),
                aura: [2; 32],
                grandpa: [3; 32],
                aura_proof: [4; 64],
                grandpa_proof: [5; 64],
            }
            .into(),
        ),
        (
            "remove",
            pallet_authorities::Call::remove { operator: id(1) }.into(),
        ),
        (
            "set_operator",
            pallet_authorities::Call::set_operator {
                old: id(1),
                new: id(6),
            }
            .into(),
        ),
        (
            "replace_keys",
            pallet_authorities::Call::replace_keys {
                aura: [2; 32],
                grandpa: [3; 32],
                aura_proof: [4; 64],
                grandpa_proof: [5; 64],
            }
            .into(),
        ),
        (
            "report_double_vote",
            pallet_authorities::Call::report_double_vote {
                proof: alloc::boxed::Box::new(proof),
            }
            .into(),
        ),
    ];
    // What the command declares to execute a proposal has to cover the call it carries.
    let bound = Weight::from_parts(2_000_000_000, 262_144);
    let bound_adopt = Weight::from_parts(20_000_000_000, 262_144);
    for (name, call) in &calls[..4] {
        let covered = if *name == "adopt" { bound_adopt } else { bound };
        assert!(
            call.get_dispatch_info().call_weight.all_lte(covered),
            "{name}"
        );
    }
    let mut got: Vec<(&str, Vec<u8>)> = calls
        .iter()
        .map(|(name, call)| (*name, call.encode()))
        .collect();
    chain(&[id(101)]).execute_with(|| {
        System::set_block_number(1);
        frame_system::BlockHash::<Runtime>::insert(0, H256::repeat_byte(9));
        Places::<Runtime>::put(BoundedVec::truncate_from(vec![pallet_authorities::Place {
            operator: id(1),
            aura: [2; 32],
            grandpa: [3; 32],
            keys_since: 10,
        }]));
        got.push((
            "places",
            frame_support::storage::unhashed::get_raw(&Places::<Runtime>::hashed_key())
                .expect("just written"),
        ));
        got.push((
            "possession_message",
            Authorities::possession_message(&id(1), &[2; 32], &[3; 32]),
        ));
        got.push(("execute_bound", bound.encode()));
        got.push(("execute_bound_adopt", bound_adopt.encode()));
    });
    assert_eq!(got, committed);
}
