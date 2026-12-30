//! ADR-080 on the runtime's real wiring: a commitment, a challenge window
//! rated by real validators, the day it leaves, and what cannot be slashed.

use super::threats::{chain, id, register, register_provider, signed, start_round};
use super::*;
use frame_support::{assert_noop, assert_ok, traits::fungible::InspectHold};
use pallet_network_validator::ScoreDimension;
use pallet_storage::commitments::{day_of, first_round, window_of, DAY_ROUNDS, WINDOW_ROUNDS};
use pallet_storage::DayRecord;

const DIMENSION: ScoreDimension = ScoreDimension::Storage;

/// Starts `round` with a seed under which `node`'s window is a challenge one
/// or not. The parent hash is what an author could not choose freely.
fn start_with(node: &interface::AccountId, round: u64, challenged: bool) {
    let window = window_of(round);
    let seed = (0..=u8::MAX)
        .map(|byte| [byte; 32])
        .find(|seed| pallet_storage::commitments::is_drawn(node, window, seed) == challenged)
        .expect("one seed in 12 draws the node");
    frame_system::Pallet::<Runtime>::set_parent_hash(seed.into());
    start_round(round);
}

/// Every validator rates `provider` in `round`, which must be in progress.
fn rate(
    provider: &interface::AccountId,
    round: u64,
    validators: &[interface::AccountId],
    bps: u16,
) {
    for validator in validators {
        assert_ok!(NetworkValidator::submit_evidence(
            signed(validator),
            provider.clone(),
            round,
            DIMENSION,
            bps,
            16,
            [7; 32],
        ));
    }
}

fn close(provider: &interface::AccountId, round: u64, caller: &interface::AccountId) {
    assert_ok!(NetworkValidator::close_round(
        signed(caller),
        provider.clone(),
        round,
        DIMENSION
    ));
}

fn commit(tenant: &interface::AccountId, node: &interface::AccountId) {
    assert_ok!(BucketStorage::propose_commitment(
        signed(tenant),
        node.clone(),
        1,
        [5; 32],
        64
    ));
    assert_ok!(BucketStorage::accept_commitment(
        signed(node),
        tenant.clone(),
        1,
        [5; 32],
        64
    ));
}

fn day(node: &interface::AccountId, round: u64) -> DayRecord {
    pallet_storage::Days::<Runtime>::get(node, day_of(round)).unwrap_or_default()
}

/// The repository owner's amounts (ADR-080, 2026-12-24). A change here is a
/// decision of theirs.
#[test]
fn the_owners_amounts_are_the_runtimes() {
    assert_eq!(CommitmentDeposit::get(), 10);
    assert_eq!(CommitmentSpanDeposit::get(), 3);
    assert_eq!(StorageRetentionDays::get(), 90);
}

#[test]
fn a_storage_day_is_as_long_as_it_says() {
    assert_eq!(DAY_ROUNDS * ValidatorRoundLength::get(), 28_800);
    assert_eq!(DAY_ROUNDS % WINDOW_ROUNDS, 0);
}

/// Three failed rounds in a row: outside a challenge window they are a breach
/// (ADR-036), in one they cost the day and nothing of the bond.
#[test]
fn a_failed_challenge_window_costs_the_day_and_not_the_bond() {
    for challenged in [true, false] {
        let validators = [id(11), id(12), id(13), id(14), id(15)];
        let (node, tenant) = (id(1), id(2));
        let mut accounts = validators.to_vec();
        accounts.extend([node.clone(), tenant.clone()]);
        chain(&accounts).execute_with(|| {
            validators.iter().for_each(register);
            register_provider(&node);
            assert_ok!(ProviderRegistry::bond_stake(
                signed(&node),
                MinProviderStake::get()
            ));
            let held = Balances::reserved_balance(&node);
            commit(&tenant, &node);
            assert_eq!(
                Balances::balance_on_hold(
                    &pallet_storage::HoldReason::CommitmentDeposit.into(),
                    &tenant
                ),
                CommitmentDeposit::get() + 2 * CommitmentSpanDeposit::get()
            );

            let first = first_round(100);
            start_with(&node, first, challenged);
            assert_eq!(BucketStorage::is_challenged(&node, first), challenged);
            rate(&node, first, &validators, 0);
            for round in first + 1..=first + 2 {
                start_round(round);
                close(&node, round - 1, &validators[0]);
                rate(&node, round, &validators, 0);
            }
            // The last one closes as late as it may, with its tenant gone: the
            // window's seed is still there.
            assert_ok!(BucketStorage::end_commitment(
                signed(&tenant),
                node.clone(),
                tenant.clone()
            ));
            for round in first + 3..=first + 5 {
                start_round(round);
            }
            close(&node, first + 2, &validators[0]);

            for round in first..first + 3 {
                assert_eq!(day(&node, round).has_failed(round), challenged);
            }

            System::set_block_number(System::block_number() + ValidatorDisputeWindow::get() + 1);
            let breach = ProviderSlashing::record_breach(
                signed(&tenant),
                node.clone(),
                pallet_provider_slashing::ScoreDimension::Storage,
                first,
            );
            if challenged {
                assert_eq!(
                    breach,
                    Err(pallet_provider_slashing::Error::<Runtime>::RoundNotEligible.into())
                );
                // The node's stake is untouched.
                assert_eq!(
                    pallet_provider_registry::ProviderBonds::<Runtime>::get(&node)
                        .map(|bond| bond.stake),
                    Some(MinProviderStake::get())
                );
                assert_eq!(Balances::reserved_balance(&node), held);
            } else {
                assert_ok!(breach);
            }
        });
    }
}

#[test]
fn an_upheld_dispute_judges_the_days_round_on_the_ruled_score() {
    for (ruled, passed, failed) in [
        (None, false, true),
        (Some(0), false, true),
        (Some(4_000), false, true),
        (Some(5_000), false, false),
        (Some(10_000), true, false),
    ] {
        let validators = [id(11), id(12), id(13), id(14), id(15)];
        let (node, tenant) = (id(1), id(2));
        let mut accounts = validators.to_vec();
        accounts.extend([node.clone(), tenant.clone()]);
        chain(&accounts).execute_with(|| {
            validators.iter().for_each(register);
            register_provider(&node);
            commit(&tenant, &node);
            let first = first_round(100);
            start_with(&node, first, true);
            rate(&node, first, &validators, 0);
            start_round(first + 1);
            close(&node, first, &validators[0]);
            assert!(day(&node, first).has_failed(first));

            assert_ok!(NetworkValidator::dispute_round(
                signed(&node),
                node.clone(),
                first,
                DIMENSION
            ));
            assert!(day(&node, first).is_disputed(first));
            assert_ok!(NetworkValidator::resolve_dispute(
                governance_origin(),
                node.clone(),
                first,
                DIMENSION,
                ruled.is_some(),
                ruled,
            ));
            let day = day(&node, first);
            assert!(!day.is_disputed(first) && day.is_challenged(first));
            assert_eq!(
                (day.has_passed(first), day.has_failed(first)),
                (passed, failed)
            );
        });
    }
}

#[test]
fn a_suspended_node_takes_no_new_commitment_and_may_end_one() {
    let (node, tenant, other) = (id(1), id(2), id(3));
    chain(&[node.clone(), tenant.clone(), other.clone()]).execute_with(|| {
        register_provider(&node);
        commit(&tenant, &node);
        assert_ok!(BucketStorage::propose_commitment(
            signed(&other),
            node.clone(),
            1,
            [6; 32],
            1
        ));
        assert_ok!(ProviderRegistry::bond_stake(signed(&node), 1_000));
        let becomes = |status| {
            assert_ok!(ProviderRegistry::set_status(
                governance_origin(),
                node.clone(),
                status
            ));
        };
        becomes(pallet_provider_registry::ProviderStatus::Verified);
        assert_ok!(ProviderRegistry::activate(signed(&node)));
        becomes(pallet_provider_registry::ProviderStatus::Suspended);
        assert_noop!(
            BucketStorage::accept_commitment(signed(&node), other.clone(), 1, [6; 32], 1),
            pallet_storage::Error::<Runtime>::InvalidNode
        );
        assert_ok!(BucketStorage::withdraw_proposal(
            signed(&other),
            node.clone()
        ));
        assert_ok!(BucketStorage::end_commitment(
            signed(&node),
            node.clone(),
            tenant.clone()
        ));
        start_round(first_round(1));
        assert_ok!(BucketStorage::clear_commitment(
            signed(&other),
            node.clone(),
            tenant.clone()
        ));
        // What is left is the history: one entry, since it ended before it
        // was ever in force.
        let left = || {
            Balances::balance_on_hold(
                &pallet_storage::HoldReason::CommitmentDeposit.into(),
                &tenant,
            )
        };
        assert_eq!(left(), CommitmentSpanDeposit::get());
        let prune = || BucketStorage::prune_spans(signed(&other), node.clone(), tenant.clone());
        assert!(prune().is_err());
        start_round((StorageRetentionDays::get() + 1) * DAY_ROUNDS - 1);
        assert!(prune().is_err());
        start_round((StorageRetentionDays::get() + 1) * DAY_ROUNDS);
        assert_ok!(prune());
        assert_eq!(left(), 0);
    });
}

/// Past the retention nobody can tell a challenge round from another, so no
/// `Storage` round is slashed any more. Other dimensions keep their rule.
#[test]
fn an_old_storage_streak_is_no_breach() {
    use pallet_provider_slashing::ScoreDimension::{Compute, Storage};
    let node = id(1);
    chain(std::slice::from_ref(&node)).execute_with(|| {
        register_provider(&node);
        assert_ok!(ProviderRegistry::bond_stake(
            signed(&node),
            MinProviderStake::get()
        ));
        for dimension in [ScoreDimension::Storage, ScoreDimension::Compute] {
            for round in 100..103_u64 {
                pallet_network_validator::Rounds::<Runtime>::insert(
                    (&node, round, dimension),
                    pallet_network_validator::RoundResult {
                        score_bps: 0,
                        previous_score_bps: 0,
                        submissions: 5,
                        committee_target: 5,
                        closed_at: 0,
                        status: pallet_network_validator::RoundStatus::Final,
                    },
                );
            }
        }
        let breach = |dimension| {
            ProviderSlashing::record_breach(signed(&node), node.clone(), dimension, 100)
        };
        start_round((StorageRetentionDays::get() + 1) * DAY_ROUNDS);
        assert_noop!(
            breach(Storage),
            pallet_provider_slashing::Error::<Runtime>::RoundNotEligible
        );
        assert_ok!(breach(Compute));
        start_round((StorageRetentionDays::get() + 1) * DAY_ROUNDS - 1);
        assert_ok!(breach(Storage));
    });
}
