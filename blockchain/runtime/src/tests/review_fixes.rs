//! The rules of spec 48 on the runtime's real configuration: ADR-018 Amendment 4,
//! ADR-036 Amendment 2, ADR-038 Amendment 3, ADR-045 Amendment 13 and ADR-047
//! Amendment 7.

use super::duties::provider_with_leases;
use super::threats::{chain, id, register_provider, signed, start_round};
use super::*;
use frame_support::{assert_noop, assert_ok, dispatch::GetDispatchInfo};
use pallet_openinfra_lease::{EndReason, LeaseState};
use pallet_provider_slashing::ScoreDimension::{Compute, Network};

fn abandon(who: &interface::AccountId, lease_id: u64) -> Result<(), DispatchError> {
    Scheduling::abandon_unstarted_lease(signed(who), lease_id)
        .map(|_| ())
        .map_err(|refused| refused.error)
}

/// ADR-045 Amendment 13: once started, a lease is its provider's to give up. It
/// ends, once, and its capacity and the tenant's deposit come back once.
#[test]
fn a_started_lease_is_given_up_by_its_provider_only_and_ends() {
    let (provider, tenant, other) = (id(1), id(2), id(3));
    chain(&[provider.clone(), tenant.clone(), other.clone()]).execute_with(|| {
        System::set_block_number(1);
        let before = Balances::free_balance(&tenant);
        let leases = provider_with_leases(&provider, &tenant, 2);
        let committed = || pallet_resource_market::Committed::<Runtime>::get(&provider).cpu;
        let of_two = committed();
        assert_ok!(Lease::activate_lease(signed(&provider), leases[0]));
        System::set_block_number(1 + DeploymentTimeout::get());

        for who in [&tenant, &other] {
            assert_noop!(
                abandon(who, leases[0]),
                pallet_scheduling::Error::<Runtime>::NotTheScheduledProvider
            );
        }
        assert_ok!(abandon(&provider, leases[0]));
        assert_eq!(
            pallet_openinfra_lease::Leases::<Runtime>::get(leases[0]).map(|lease| lease.state),
            Some(LeaseState::Completed)
        );
        assert_eq!(
            pallet_openinfra_lease::LeaseEnds::<Runtime>::get(leases[0]).map(|end| end.reason),
            Some(EndReason::ProviderClosed)
        );
        assert!(of_two > 0);
        assert_eq!(committed(), of_two / 2, "the other lease's");
        assert_eq!(
            Balances::free_balance(&tenant),
            before - SchedulingDeposit::get()
        );
        // The one that never started is still anyone's to clear away.
        assert_ok!(abandon(&other, leases[1]));
        assert_eq!(committed(), 0);
        assert_eq!(Balances::free_balance(&tenant), before);
    });
}

/// ADR-038 Amendment 3: a provider that lowers its offer below what its leases
/// hold is still in the list, and takes orders again as soon as it has room.
#[test]
fn an_offer_below_what_is_reserved_does_not_lose_the_place() {
    let (provider, tenant) = (id(1), id(2));
    chain(&[provider.clone(), tenant.clone()]).execute_with(|| {
        System::set_block_number(1);
        let leases = provider_with_leases(&provider, &tenant, 1);
        assert_ok!(ResourceMarket::announce_offer(
            signed(&provider),
            1,
            1,
            1,
            vec![1_u8].try_into().unwrap()
        ));
        assert_eq!(
            Scheduling::schedulable_providers().to_vec(),
            vec![provider.clone()]
        );
        let order = || {
            tenant_schedule_call([9; 32], pallet_scheduling::SPEC_VERSION_V1)
                .dispatch(signed(&tenant))
                .map_err(|refused| refused.error)
        };
        assert_eq!(
            order().err(),
            Some(pallet_scheduling::Error::<Runtime>::NoEligibleProvider.into())
        );
        assert_ok!(ResourceMarket::announce_offer(
            signed(&provider),
            8_000,
            8_192,
            512,
            vec![1_u8].try_into().unwrap()
        ));
        System::set_block_number(1 + DeploymentTimeout::get());
        assert_ok!(abandon(&tenant, leases[0]));
        assert_ok!(order());
    });
}

/// `rounds` closed at block 0 with a score that is a breach.
fn bad_rounds(provider: &interface::AccountId, rounds: core::ops::Range<u64>) {
    for round in rounds {
        pallet_network_validator::Rounds::<Runtime>::insert(
            (
                provider,
                round,
                pallet_network_validator::ScoreDimension::Compute,
            ),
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

fn breach(provider: &interface::AccountId, first_round: u64) -> DispatchResult {
    ProviderSlashing::record_breach(signed(&id(9)), provider.clone(), Compute, first_round)
}

/// ADR-036 Amendment 2: a bond answers for the rounds after the one it was placed
/// in. The rounds a provider was scored in without a bond cost it nothing.
#[test]
fn a_new_bond_does_not_answer_for_earlier_rounds() {
    let provider = id(1);
    chain(std::slice::from_ref(&provider)).execute_with(|| {
        register_provider(&provider);
        start_round(500);
        bad_rounds(&provider, 497..504);
        assert_ok!(ProviderRegistry::bond_stake(
            signed(&provider),
            MinProviderStake::get()
        ));
        for first in 497..=500 {
            assert_noop!(
                breach(&provider, first),
                pallet_provider_slashing::Error::<Runtime>::RoundAlreadySlashed
            );
        }
        assert_ok!(breach(&provider, 501));
    });
}

/// ADR-036 Amendment 2: the last block that takes a dispute is not one that takes
/// the breach built on the same round.
#[test]
fn a_round_that_can_still_be_disputed_is_no_breach() {
    let provider = id(1);
    chain(std::slice::from_ref(&provider)).execute_with(|| {
        register_provider(&provider);
        assert_ok!(ProviderRegistry::bond_stake(
            signed(&provider),
            MinProviderStake::get()
        ));
        bad_rounds(&provider, 1..4);
        System::set_block_number(ValidatorDisputeWindow::get());
        assert_noop!(
            breach(&provider, 1),
            pallet_provider_slashing::Error::<Runtime>::RoundNotEligible
        );
        System::set_block_number(1 + ValidatorDisputeWindow::get());
        assert_ok!(breach(&provider, 1));
    });
}

/// ADR-036 Amendment 2: an appeal costs a deposit and ends by itself. With nobody
/// to rule on it, the penalty applies on anyone's call and the deposit comes back.
#[test]
fn an_appeal_nobody_answers_ends_with_the_penalty() {
    let provider = id(1);
    chain(&[provider.clone(), id(9)]).execute_with(|| {
        register_provider(&provider);
        assert_ok!(ProviderRegistry::bond_stake(
            signed(&provider),
            MinProviderStake::get()
        ));
        bad_rounds(&provider, 1..4);
        System::set_block_number(1 + ValidatorDisputeWindow::get());
        assert_ok!(breach(&provider, 1));
        let recorded = System::block_number();
        let free = Balances::free_balance(&provider);
        assert_ok!(ProviderSlashing::appeal_slash(
            signed(&provider),
            provider.clone(),
            Compute
        ));
        assert_eq!(SlashAppealDeposit::get(), ValidatorDisputeBond::get());
        assert_eq!(
            Balances::free_balance(&provider),
            free - ValidatorDisputeBond::get()
        );

        // The provider cannot leave with its bond meanwhile.
        assert_noop!(
            ProviderRegistry::request_unbond(signed(&provider)),
            pallet_provider_registry::Error::<Runtime>::SlashPending
        );
        let ends = recorded + SlashAppealWindow::get() + 7 * DAYS;
        let execute = || ProviderSlashing::execute_slash(signed(&id(9)), provider.clone(), Compute);
        System::set_block_number(ends - 1);
        assert_noop!(
            execute(),
            pallet_provider_slashing::Error::<Runtime>::UnexpectedSlashState
        );
        System::set_block_number(ends);
        assert_ok!(execute());
        assert_eq!(Balances::free_balance(&provider), free);
        assert_eq!(
            pallet_provider_registry::ProviderBonds::<Runtime>::get(&provider)
                .map(|bond| bond.stake),
            Some(MinProviderStake::get() - ProviderSlashAmount::get())
        );
        assert!(
            !pallet_provider_slashing::PendingSlashes::<Runtime>::contains_key((
                &provider, Network
            ))
        );
    });
}

/// ADR-047 Amendment 7: the reward waits for the end of the payer's right to
/// contest, and that right does not run while the escrows are paused.
#[test]
fn a_pause_of_the_escrows_holds_the_reward_back_as_long() {
    let (mut ext, fixture) = settle_eligible_lease();
    ext.execute_with(|| {
        let settle = || {
            pallet_openinfra_rewards::Pallet::<Runtime>::settle_provider_reward(
                signed(&fixture.third_party),
                fixture.lease_id,
            )
        };
        let window = EscrowDisputeWindow::get();
        let not_yet = || pallet_openinfra_rewards::Error::<Runtime>::DisputeWindowOpen;

        System::set_block_number(11);
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), true));
        System::set_block_number(11 + 3 * window);
        assert_noop!(settle(), not_yet());

        let resumed = System::block_number();
        assert_ok!(Escrow::set_paused(RuntimeOrigin::root(), false));
        System::set_block_number(resumed + window);
        assert_noop!(settle(), not_yet());
        System::set_block_number(resumed + window + 1);
        assert_ok!(settle());
    });
}

/// A lease taken directly is paid for like any other call.
#[test]
fn creating_a_lease_has_a_weight() {
    let call = RuntimeCall::Lease(pallet_openinfra_lease::Call::create_lease {
        lease_id: 1,
        provider: id(1),
        resource_hash: [0; 32],
        duration: 1,
    });
    let weight = call.get_dispatch_info().call_weight;
    assert!(weight.ref_time() > 0 && weight.proof_size() > 0);
}

/// ADR-036 Amendment 3: without a bond, or with one that is used up, no penalty is
/// opened, and the bond placed afterwards has nothing to pay for.
#[test]
fn a_penalty_needs_a_bond_that_was_there_before() {
    let provider = id(1);
    let bond = || ProviderRegistry::bond_stake(signed(&provider), MinProviderStake::get());
    let refused = |first| {
        assert_noop!(
            breach(&provider, first),
            pallet_provider_slashing::Error::<Runtime>::NoBond
        );
    };
    let nothing_to_execute = || {
        assert_noop!(
            ProviderSlashing::execute_slash(signed(&id(9)), provider.clone(), Compute),
            pallet_provider_slashing::Error::<Runtime>::NoPendingSlash
        );
    };
    chain(std::slice::from_ref(&provider)).execute_with(|| {
        register_provider(&provider);
        start_round(500);
        bad_rounds(&provider, 497..500);
        refused(497);
        assert_ok!(bond());
        nothing_to_execute();

        // The whole bond goes, by any path; its record stays.
        pallet_provider_registry::Pallet::<Runtime>::slash_bond(&provider, u64::MAX);
        assert_eq!(
            pallet_provider_registry::ProviderBonds::<Runtime>::get(&provider)
                .map(|bond| bond.stake),
            Some(0)
        );
        start_round(510);
        bad_rounds(&provider, 507..514);
        refused(507);
        assert_ok!(bond());
        nothing_to_execute();
        assert_noop!(
            breach(&provider, 508),
            pallet_provider_slashing::Error::<Runtime>::RoundAlreadySlashed
        );
        assert_ok!(breach(&provider, 511));
    });
}
