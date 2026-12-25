//! ADR-046 §2 and its Amendment 2: a protocol duty costs its signer nothing
//! the first time it succeeds, and a refused or repeated one costs the fee.
//! Every call runs through the runtime's own fee extension, and the test
//! reads what the signer's balance lost.

use super::threats::{chain, id, register, register_provider, signed, start_round, DIMENSION};
use super::*;
use frame_support::{assert_ok, dispatch::GetDispatchInfo};
use polkadot_sdk::sp_runtime::{traits::DispatchTransaction, DispatchError};

/// Runs `call` signed by `who`: whether it succeeded, and what `who` paid.
fn paid(
    who: &interface::AccountId,
    call: impl Into<RuntimeCall>,
) -> (Result<(), DispatchError>, u64) {
    let call = call.into();
    let info = call.get_dispatch_info();
    let len = call.encoded_size();
    let before = Balances::free_balance(who);
    let result = pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(0)
        .dispatch_transaction(signed(who), call, &info, len, 0)
        .expect("a funded signer is valid")
        .map(|_| ())
        .map_err(|refused| refused.error);
    (result, before - Balances::free_balance(who))
}

fn free(who: &interface::AccountId, call: impl Into<RuntimeCall>) {
    assert_eq!(paid(who, call), (Ok(()), 0));
}

/// Succeeds and changes nothing, but is not free.
fn charged(who: &interface::AccountId, call: impl Into<RuntimeCall>) {
    let (result, fee) = paid(who, call);
    assert_ok!(result);
    assert!(fee > 0);
}

fn refused_and_charged(
    who: &interface::AccountId,
    call: impl Into<RuntimeCall>,
    error: impl Into<DispatchError>,
) {
    let (result, fee) = paid(who, call);
    assert_eq!(result, Err(error.into()));
    assert!(fee > 0);
}

/// An active provider with an offer, and `tenant`'s leases on it.
fn provider_with_leases(
    provider: &interface::AccountId,
    tenant: &interface::AccountId,
    leases: u8,
) -> Vec<u64> {
    register_provider(provider);
    assert_ok!(ProviderRegistry::bond_stake(signed(provider), 1_000));
    assert_ok!(ProviderRegistry::set_status(
        governance_origin(),
        provider.clone(),
        pallet_provider_registry::ProviderStatus::Verified
    ));
    assert_ok!(ProviderRegistry::activate(signed(provider)));
    assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
        signed(provider),
        8_000,
        8_192,
        512,
        vec![1_u8].try_into().unwrap()
    ));
    assert_ok!(
        pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(governance_origin(), true)
    );
    (1..=leases)
        .map(|n| {
            assert_ok!(
                tenant_schedule_call([n; 32], pallet_scheduling::SPEC_VERSION_V1)
                    .dispatch(signed(tenant))
            );
            pallet_scheduling::ScheduledWorkloads::<Runtime>::get([n; 32])
                .expect("scheduled")
                .lease_id
        })
        .collect()
}

/// A lease the provider never confirmed (its Agent refused the layers, and nothing started) comes
/// back in full at the deployment timeout: the tenant's money is what it was before the lease, the
/// provider gets nothing, and nothing is burned. Anyone may close it once the timeout has passed.
#[test]
fn a_refused_unstarted_lease_comes_back_in_full_at_the_timeout() {
    let (provider, tenant, other) = (id(1), id(2), id(3));
    chain(&[provider.clone(), tenant.clone(), other.clone()]).execute_with(|| {
        let leases = provider_with_leases(&provider, &tenant, 1);
        let tenant_before = Balances::free_balance(&tenant) + Balances::reserved_balance(&tenant);
        let provider_before = Balances::free_balance(&provider);
        let issuance_before = Balances::total_issuance();

        // Before the timeout nobody can close it.
        let abandon = |lease_id| pallet_scheduling::Call::<Runtime>::abandon_unstarted_lease { lease_id };
        refused_and_charged(
            &other,
            abandon(leases[0]),
            pallet_scheduling::Error::<Runtime>::DeploymentTimeoutNotElapsed,
        );
        System::set_block_number(System::block_number() + DeploymentTimeout::get());
        free(&other, abandon(leases[0]));

        assert_eq!(
            Balances::free_balance(&tenant) + Balances::reserved_balance(&tenant),
            tenant_before,
            "the tenant did not get its whole deposit and escrow back"
        );
        assert_eq!(Balances::reserved_balance(&tenant), 0, "money stayed reserved");
        assert_eq!(
            Balances::free_balance(&provider),
            provider_before,
            "the provider was paid for a lease that never started"
        );
        assert_eq!(
            Balances::total_issuance(),
            issuance_before,
            "money was burned on the way back"
        );
    });
}

#[test]
fn a_providers_duties_are_free_once() {
    let (provider, tenant) = (id(1), id(2));
    chain(&[provider.clone(), tenant.clone()]).execute_with(|| {
        let leases = provider_with_leases(&provider, &tenant, 2);

        // The first deployment confirmation.
        let confirm = |lease_id| pallet_scheduling::Call::<Runtime>::confirm_deployed_by_provider {
            lease_id,
        };
        assert_ok!(drive_lease(
            leases[0],
            pallet_openinfra_lease::LeaseState::Active
        ));
        refused_and_charged(
            &tenant,
            confirm(leases[0]),
            pallet_scheduling::Error::<Runtime>::NotTheScheduledProvider,
        );
        free(&provider, confirm(leases[0]));
        charged(&provider, confirm(leases[0]));

        // The release of a lease that never started.
        let abandon =
            |lease_id| pallet_scheduling::Call::<Runtime>::abandon_unstarted_lease { lease_id };
        refused_and_charged(
            &provider,
            abandon(leases[1]),
            pallet_scheduling::Error::<Runtime>::DeploymentTimeoutNotElapsed,
        );
        System::set_block_number(System::block_number() + DeploymentTimeout::get());
        refused_and_charged(
            &provider,
            abandon(leases[0]),
            pallet_scheduling::Error::<Runtime>::AlreadyDeployConfirmed,
        );
        free(&provider, abandon(leases[1]));
        refused_and_charged(
            &provider,
            abandon(leases[1]),
            pallet_scheduling::Error::<Runtime>::UnknownLease,
        );

        // One heartbeat per interval.
        let heartbeat = pallet_availability::Call::<Runtime>::submit_heartbeat {};
        refused_and_charged(
            &tenant,
            heartbeat.clone(),
            pallet_availability::Error::<Runtime>::ProviderNotRegistered,
        );
        free(&provider, heartbeat.clone());
        charged(&provider, heartbeat.clone());
        System::set_block_number(
            System::block_number()
                + <Runtime as pallet_availability::Config>::HeartbeatRefundInterval::get(),
        );
        free(&provider, heartbeat);
    });
}

#[test]
fn a_validators_duties_are_free_once_for_a_bonded_provider() {
    let validators = [id(11), id(12), id(13)];
    let (bonded, unbonded, outsider) = (id(1), id(2), id(3));
    let mut accounts = validators.to_vec();
    accounts.extend([bonded.clone(), unbonded.clone(), outsider.clone()]);
    chain(&accounts).execute_with(|| {
        validators.iter().for_each(register);
        register_provider(&bonded);
        assert_ok!(ProviderRegistry::bond_stake(signed(&bonded), 1_000));
        register_provider(&unbonded);

        let evidence = |provider: &interface::AccountId, round| pallet_network_validator::Call::<
            Runtime,
        >::submit_evidence {
            provider: provider.clone(),
            round,
            dimension: DIMENSION,
            score_bps: 5_000,
            sample_count: 10,
            payload_hash: [7; 32],
        };
        let close = |provider: &interface::AccountId, round| pallet_network_validator::Call::<
            Runtime,
        >::close_round {
            provider: provider.clone(),
            round,
            dimension: DIMENSION,
        };

        start_round(1);
        refused_and_charged(
            &outsider,
            evidence(&bonded, 1),
            pallet_network_validator::Error::<Runtime>::NotAnActiveValidator,
        );
        for validator in &validators {
            free(validator, evidence(&bonded, 1));
            refused_and_charged(
                validator,
                evidence(&bonded, 1),
                pallet_network_validator::Error::<Runtime>::DuplicateSubmission,
            );
            // Accepted, but nobody works for free on an account without a bond.
            charged(validator, evidence(&unbonded, 1));
        }

        start_round(2);
        free(&validators[0], close(&bonded, 1));
        refused_and_charged(
            &validators[1],
            close(&bonded, 1),
            pallet_network_validator::Error::<Runtime>::RoundAlreadyClosed,
        );
        charged(&validators[0], close(&unbonded, 1));
    });
}
