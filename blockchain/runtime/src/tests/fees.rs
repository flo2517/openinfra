//! ADR-046 §1 and its Amendment 3: what a signed call costs, read from the
//! fee event after the runtime's own executive applied it.

use super::duties::provider_with_leases;
use super::threats::{chain, id, signed};
use super::*;
use frame_support::{
    assert_ok,
    dispatch::{DispatchInfo, GetDispatchInfo},
    traits::Hooks,
};
use pallet_transaction_payment::{Multiplier, NextFeeMultiplier};
use polkadot_sdk::sp_runtime::{
    transaction_validity::{InvalidTransaction, TransactionValidityError},
    DispatchError,
};

type Signer = (sp_core::ed25519::Pair, interface::AccountId);

/// Applies `call` signed by `signer`: how it ended, and the fee it paid.
fn pay(signer: &Signer, call: impl Into<RuntimeCall>) -> (Result<(), DispatchError>, u64) {
    frame_system::Account::<Runtime>::mutate(&signer.1, |account| account.nonce = 0);
    System::reset_events();
    let result = apply_signed(&signer.0, call.into()).expect("a funded signer is valid");
    let fee = System::events()
        .into_iter()
        .find_map(|record| match record.event {
            RuntimeEvent::TransactionPayment(
                pallet_transaction_payment::Event::TransactionFeePaid { actual_fee, .. },
            ) => Some(actual_fee),
            _ => None,
        })
        .expect("a signed call pays");
    (result, fee)
}

/// `listed` candidates in the set a placement scans, the real ones included.
fn list_candidates(listed: u32) {
    pallet_scheduling::SchedulableProviders::<Runtime>::mutate(|set| {
        for n in set.len() as u32..listed {
            let mut account = [0xEE; 32];
            account[..4].copy_from_slice(&n.to_le_bytes());
            set.try_push(account.into())
                .expect("within MaxSchedulableProviders");
        }
    });
}

/// An order with two mailbox locators at their bound.
fn order(hash: u8) -> RuntimeCall {
    let mut call = tenant_schedule_call([hash; 32], pallet_scheduling::SPEC_VERSION_V1);
    if let RuntimeCall::Scheduling(pallet_scheduling::Call::schedule_workload {
        delivery, ..
    }) = &mut call
    {
        *delivery = delivery_two_locators();
    }
    call
}

/// A group whose replicas ask what `order` asks. With no `deliveries` it is
/// a custodial one.
fn group(commitment: u8, replicas: u8, deliveries: u8) -> RuntimeCall {
    let RuntimeCall::Scheduling(pallet_scheduling::Call::schedule_workload {
        profile,
        requirements,
        constraints,
        duration,
        delivery,
        ..
    }) = order(0)
    else {
        unreachable!("an order")
    };
    pallet_scheduling::Call::<Runtime>::schedule_replica_group {
        group_commitment: [commitment; 32],
        workload_id_hashes: (0..replicas)
            .map(|n| [commitment + n; 32])
            .collect::<Vec<_>>()
            .try_into()
            .expect("within the bound"),
        deliveries: vec![delivery; usize::from(deliveries)]
            .try_into()
            .expect("within the bound"),
        profile,
        requirements,
        constraints,
        duration,
        spec_version: if deliveries == 0 {
            pallet_scheduling::SPEC_VERSION_V1
        } else {
            pallet_scheduling::SPEC_VERSION_V2
        },
    }
    .into()
}

fn no_eligible_provider() -> DispatchError {
    pallet_scheduling::Error::<Runtime>::NoEligibleProvider.into()
}

/// The weight part of a fee is charged as computed, in every block.
#[test]
fn a_calls_weight_is_charged_after_every_block() {
    chain(&[]).execute_with(|| {
        let ten_ms = DispatchInfo {
            call_weight: Weight::from_parts(10_000_000_000, 0),
            ..Default::default()
        };
        for held in [0, 1, 7] {
            NextFeeMultiplier::<Runtime>::put(Multiplier::from_u32(held));
            for block in 1..=3 {
                TransactionPayment::on_finalize(block);
                assert_eq!(NextFeeMultiplier::<Runtime>::get(), Multiplier::from_u32(1));
                // base 1, then 1 + 1 per millisecond
                assert_eq!(TransactionPayment::compute_fee(0, &ten_ms, 0), 12);
            }
        }
    });
}

/// The prices of a tenant's ordinary calls, in units. A change here is a
/// change of price: it goes with an amendment of ADR-046.
#[test]
fn the_prices_of_a_tenants_calls() {
    let (provider, tenant) = (id(1), key_pair(9));
    chain(&[provider.clone(), tenant.1.clone()]).execute_with(|| {
        let leases = provider_with_leases(&provider, &tenant.1, 1);
        TransactionPayment::on_finalize(1);

        for (listed, price) in [(3, 9), (100, 28), (MaxSchedulableProviders::get(), 210)] {
            list_candidates(listed);
            let hash = 50 + (listed % 50) as u8;
            assert_eq!(
                pay(&tenant, order(hash)),
                (Ok(()), price),
                "{listed} listed"
            );
        }

        let fund = pallet_escrow::Call::fund_escrow {
            lease_id: leases[0],
            provider: provider.clone(),
            max_charge: MinEscrowAmount::get(),
            price: pallet_escrow::PriceSchedule {
                cpu_core_second: 1,
                ram_mb_second: 0,
                storage_gb_second: 0,
                network_mb: 0,
            },
            metering_schema_version: 1,
            limits: pallet_escrow::UsageLimits {
                cpu_millicores: 1_000,
                ram_mb: 100,
                storage_gb: 10,
                network_mb_per_second: 1,
            },
        };
        assert_eq!(pay(&tenant, fund), (Ok(()), 6));
        assert_ok!(drive_lease(
            leases[0],
            pallet_openinfra_lease::LeaseState::Active
        ));
        let stop = pallet_openinfra_lease::Call::request_completion {
            lease_id: leases[0],
        };
        assert_eq!(pay(&tenant, stop), (Ok(()), 6));
        let transfer = pallet_balances::Call::transfer_allow_death {
            dest: provider.clone().into(),
            value: 5,
        };
        assert_eq!(pay(&tenant, transfer), (Ok(()), 4));

        // The record of a managed database.
        let create = pallet_epoch::Call::create {
            resource: Default::default(),
            writer: provider,
            group_hash: Default::default(),
        };
        assert_eq!(at_most(create), 5);
        let remove = pallet_epoch::Call::remove {
            resource: Default::default(),
        };
        assert_eq!(at_most(remove), 4);
    });
}

/// An order pays for the candidates it scanned, refused or not, also when a
/// rotated key sends it. A replay scans none.
#[test]
fn an_order_pays_for_the_candidates_it_scanned() {
    let (provider, tenant) = (id(1), key_pair(9));
    let (new, new_key) = key_pair(10);
    let accounts = [provider.clone(), tenant.1.clone(), new_key.clone()];
    chain(&accounts).execute_with(|| {
        provider_with_leases(&provider, &tenant.1, 0);
        let bound = TransactionPayment::compute_fee(0, &order(1).get_dispatch_info(), 0);
        list_candidates(200);

        let (placed, fee) = pay(&tenant, order(1));
        assert_ok!(placed);
        assert!(fee > 40 && fee < bound / 3, "{fee} of {bound}");

        let (replayed, none) = pay(&tenant, order(1));
        assert_ok!(replayed);
        assert!(none < 10, "{none}");

        let mut too_large = order(2);
        if let RuntimeCall::Scheduling(pallet_scheduling::Call::schedule_workload {
            requirements,
            ..
        }) = &mut too_large
        {
            requirements.cpu_millicores = u32::MAX;
        }
        assert_eq!(pay(&tenant, too_large), (Err(no_eligible_provider()), fee));

        assert_ok!(rotate_call(&tenant.1, &new, &new_key).dispatch(signed(&tenant.1)));
        let (placed, through_the_key) = pay(&(new, new_key), act_as_call(&tenant.1, order(3)));
        assert_ok!(placed);
        assert!(through_the_key <= fee + 2, "{through_the_key} for {fee}");
    });
}

/// What a rotation gives a new key is enough for the account's next order.
#[test]
fn a_new_key_can_order_with_what_the_rotation_gave_it() {
    let (provider, tenant) = (id(1), key_pair(9));
    let (new, new_key) = key_pair(10);
    chain(&[provider.clone(), tenant.1.clone()]).execute_with(|| {
        provider_with_leases(&provider, &tenant.1, 0);
        assert_ok!(rotate_call(&tenant.1, &new, &new_key).dispatch(signed(&tenant.1)));
        assert_eq!(Balances::free_balance(&new_key), 250);
        let (placed, fee) = pay(&(new, new_key.clone()), act_as_call(&tenant.1, order(1)));
        assert_ok!(placed);
        assert_eq!(Balances::free_balance(&new_key), 250 - fee);
    });
}

/// The same for a replica group: each replica scans the candidates.
#[test]
fn a_replica_group_pays_for_the_candidates_it_scanned() {
    let tenant = key_pair(9);
    let providers = [id(1), id(2)];
    let mut accounts = providers.to_vec();
    accounts.push(tenant.1.clone());
    chain(&accounts).execute_with(|| {
        for provider in &providers {
            provider_with_leases(provider, &tenant.1, 0);
        }
        assert_eq!(pay(&tenant, group(10, 2, 0)), (Ok(()), 8));
        list_candidates(100);
        assert_eq!(pay(&tenant, group(10, 2, 0)), (Ok(()), 8));
        assert_eq!(pay(&tenant, group(20, 2, 0)), (Ok(()), 36));
        assert_eq!(
            pay(&tenant, group(30, 3, 0)),
            (
                Err(pallet_scheduling::Error::<Runtime>::InsufficientDistinctProviders.into()),
                42
            )
        );
    });
}

/// The most `call` can cost, which is what its signer needs free at signing.
fn at_most(call: impl Into<RuntimeCall>) -> u64 {
    use codec::Decode;
    let bytes = assemble_extrinsic(&[1; 32], 0x00, &[0; 64], &call.into(), 1);
    let extrinsic = <Block as frame::traits::Block>::Extrinsic::decode(&mut bytes.as_slice())
        .expect("the assembled extrinsic decodes");
    TransactionPayment::compute_fee(bytes.len() as u32, &extrinsic.get_dispatch_info(), 0)
}

/// What validators and governance members pay. The first valid evidence and
/// the first closing of a round stay free (ADR-047).
#[test]
fn the_prices_of_a_validators_and_a_members_calls() {
    let caller = key_pair(9);
    chain(core::slice::from_ref(&caller.1)).execute_with(|| {
        let evidence = pallet_network_validator::Call::submit_evidence {
            provider: id(1),
            round: 1,
            dimension: pallet_network_validator::ScoreDimension::Availability,
            score_bps: 1,
            sample_count: 1,
            payload_hash: [0; 32],
        };
        let close = pallet_network_validator::Call::close_round {
            provider: id(1),
            round: 1,
            dimension: pallet_network_validator::ScoreDimension::Availability,
        };
        let vote = pallet_governance::Call::vote {
            proposal_id: 0,
            approve: true,
        };
        let refused = |call: RuntimeCall| {
            let (result, fee) = pay(&caller, call);
            assert!(result.is_err());
            fee
        };
        assert_eq!(
            [
                refused(vote.into()),
                refused(close.into()),
                refused(evidence.into())
            ],
            [19, 14, 5]
        );
    });
}

/// The tenant tools refuse an order that the account can't cover from this
/// file: an order, and a group of 1 to 8 replicas, with every argument at its
/// bound.
#[test]
fn the_order_fees_the_tenant_tools_know() {
    let longest = |mut call: RuntimeCall| {
        if let RuntimeCall::Scheduling(
            pallet_scheduling::Call::schedule_workload { constraints, .. }
            | pallet_scheduling::Call::schedule_replica_group { constraints, .. },
        ) = &mut call
        {
            constraints.required_zone = vec![b'z'; MaxZoneLen::get() as usize]
                .try_into()
                .expect("at the bound");
        }
        at_most(call)
    };
    let known: serde_json::Value =
        serde_json::from_str(include_str!("../../../../sdk/vectors/order-fees.json")).unwrap();
    chain(&[]).execute_with(|| {
        assert_eq!(known["order"], longest(order(1)));
        let groups: Vec<u64> = (1..=MaxReplicasPerGroup::get() as u8)
            .map(|replicas| longest(group(1, replicas, replicas)))
            .collect();
        assert_eq!(known["groups"], serde_json::json!(groups));
    });
}

/// The Provider Agent's own defaults: it warns below 20 free units
/// (`DEFAULT_FLOAT_THRESHOLD`), and sends no partial statement that collects
/// less than 10 (`partial_statement_min_charge`).
#[test]
fn an_agents_calls_stay_within_its_limits() {
    let statement = |final_statement| pallet_escrow::MeteringSummary {
        workload_id: vec![b'w'; 64].try_into().expect("at the bound"),
        lease_id: 1,
        sequence: 1,
        period_start: 0,
        period_end: u64::MAX,
        metering_schema_version: 1,
        cpu_core_seconds: u64::MAX,
        ram_mb_seconds: u64::MAX,
        storage_gb_seconds: u64::MAX,
        network_egress_mb: u64::MAX,
        network_ingress_mb: u64::MAX,
        gpu_seconds: u64::MAX,
        final_statement,
        signature: [0; 64],
    };
    chain(&[]).execute_with(|| {
        let partial = pallet_escrow::Call::stream_settle {
            lease_id: 1,
            evidence: statement(false),
        };
        assert!(at_most(partial) <= 10);
        let calls: [RuntimeCall; 5] = [
            pallet_escrow::Call::complete_and_payout {
                lease_id: 1,
                evidence: statement(true),
            }
            .into(),
            pallet_escrow::Call::release_payout { lease_id: 1 }.into(),
            pallet_scheduling::Call::confirm_deployed_by_provider { lease_id: 1 }.into(),
            pallet_scheduling::Call::abandon_unstarted_lease { lease_id: 1 }.into(),
            pallet_availability::Call::submit_heartbeat {}.into(),
        ];
        for call in calls {
            let fee = at_most(call.clone());
            assert!(fee <= 20, "{fee} for {call:?}");
        }

        // What the Agent keeps to end its open orders (ADR-044 Amendment 11).
        let known: serde_json::Value =
            serde_json::from_str(include_str!("../../../../sdk/vectors/provider-fees.json"))
                .unwrap();
        let prices: [(&str, RuntimeCall); 5] = [
            (
                "activate_lease",
                pallet_openinfra_lease::Call::activate_lease { lease_id: 1 }.into(),
            ),
            (
                "stream_settle",
                pallet_escrow::Call::stream_settle {
                    lease_id: 1,
                    evidence: statement(false),
                }
                .into(),
            ),
            (
                "complete_and_payout",
                pallet_escrow::Call::complete_and_payout {
                    lease_id: 1,
                    evidence: statement(true),
                }
                .into(),
            ),
            (
                "release_payout",
                pallet_escrow::Call::release_payout { lease_id: 1 }.into(),
            ),
            (
                "remove_offer",
                pallet_resource_market::Call::remove_offer {}.into(),
            ),
        ];
        for (name, call) in prices {
            assert_eq!(known[name], at_most(call), "{name}");
        }
    });
}

/// The fee is withdrawn at the call's bound and the rest comes back, so an
/// account that can't cover the bound can't order.
#[test]
fn an_order_needs_its_bound_free_at_signing() {
    let (provider, tenant) = (id(1), key_pair(9));
    chain(&[provider.clone(), tenant.1.clone()]).execute_with(|| {
        provider_with_leases(&provider, &tenant.1, 0);
        let leave = |free: u64| {
            assert_ok!(Balances::force_set_balance(
                RuntimeOrigin::root(),
                tenant.1.clone().into(),
                free
            ));
        };
        leave(200);
        assert_eq!(
            apply_signed(&tenant.0, order(1)),
            Err(TransactionValidityError::Invalid(
                InvalidTransaction::Payment
            ))
        );
        // One unit short of the fee, the deposit and the existential deposit.
        leave(223);
        assert_eq!(
            pay(&tenant, order(1)).0,
            Err(pallet_scheduling::Error::<Runtime>::InsufficientDepositFunds.into())
        );
        leave(224);
        assert_eq!(pay(&tenant, order(1)), (Ok(()), 8));
    });
}
