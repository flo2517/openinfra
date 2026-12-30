//! ADR-045 Amendment 11 on the real runtime: a lease of `create_lease` that
//! never started closes, and its tenant's escrow comes back.

use super::threats::{chain, id, register_provider, signed};
use super::*;
use frame_support::{assert_noop, assert_ok};
use pallet_escrow::{EscrowState, Escrows};

const LEASE: u64 = 7;

fn fund(tenant: &interface::AccountId, provider: &interface::AccountId, lease_id: u64) {
    assert_ok!(Escrow::fund_escrow(
        signed(tenant),
        lease_id,
        provider.clone(),
        MinEscrowAmount::get(),
        pallet_escrow::PriceSchedule {
            cpu_core_second: 1,
            ram_mb_second: 0,
            storage_gb_second: 0,
            network_mb: 0,
        },
        1,
        pallet_escrow::UsageLimits {
            cpu_millicores: 1_000,
            ram_mb: 100,
            storage_gb: 10,
            network_mb_per_second: 1,
        },
    ));
}

/// Runs `test(tenant, provider)` with a verified, active provider and
/// `tenant`'s unstarted lease, whose escrow is funded.
fn with_funded_lease(test: impl FnOnce(interface::AccountId, interface::AccountId)) {
    let (tenant, provider) = (id(1), id(2));
    chain(&[tenant.clone(), provider.clone(), id(3)]).execute_with(|| {
        System::set_block_number(1);
        register_provider(&provider);
        assert_ok!(ProviderRegistry::bond_stake(signed(&provider), 1_000));
        assert_ok!(ProviderRegistry::set_status(
            governance_origin(),
            provider.clone(),
            pallet_provider_registry::ProviderStatus::Verified
        ));
        assert_ok!(ProviderRegistry::activate(signed(&provider)));
        assert_ok!(Lease::create_lease(
            signed(&tenant),
            LEASE,
            provider.clone(),
            [3; 32],
            20_000
        ));
        fund(&tenant, &provider, LEASE);
        test(tenant, provider);
    });
}

#[test]
fn closing_it_returns_the_escrow_and_pays_the_provider_nothing() {
    with_funded_lease(|tenant, provider| {
        let of_provider = Balances::free_balance(&provider);
        let free = Balances::free_balance(&tenant);
        assert_eq!(Balances::reserved_balance(&tenant), MinEscrowAmount::get());
        System::set_block_number(DeploymentTimeout::get());
        assert_noop!(
            Lease::close_unstarted_lease(signed(&id(3)), LEASE),
            pallet_openinfra_lease::Error::<Runtime>::UnstartedTimeoutNotElapsed
        );
        System::set_block_number(1 + DeploymentTimeout::get());
        assert_ok!(Lease::close_unstarted_lease(signed(&id(3)), LEASE));

        assert_eq!(Balances::reserved_balance(&tenant), 0);
        assert_eq!(
            Balances::free_balance(&tenant),
            free + MinEscrowAmount::get()
        );
        assert_eq!(Balances::free_balance(&provider), of_provider);
        assert_eq!(
            Escrows::<Runtime>::get(LEASE).map(|escrow| escrow.state),
            Some(EscrowState::Refunded)
        );
        assert_noop!(
            Lease::activate_lease(signed(&provider), LEASE),
            pallet_openinfra_lease::Error::<Runtime>::LeaseEnded
        );
    });
}

/// The escrow pause stops the money, not the closing: the tenant takes the
/// refund itself once the pause is over.
#[test]
fn a_paused_escrow_is_refunded_later() {
    with_funded_lease(|tenant, _| {
        pallet_escrow::EscrowPaused::<Runtime>::put(true);
        assert_ok!(Lease::close_unstarted_lease(signed(&tenant), LEASE));
        assert_eq!(Balances::reserved_balance(&tenant), MinEscrowAmount::get());
        pallet_escrow::EscrowPaused::<Runtime>::put(false);
        System::set_block_number(2 + EscrowRefundWindow::get());
        assert_ok!(Escrow::refund_escrow(signed(&tenant), LEASE));
        assert_eq!(Balances::reserved_balance(&tenant), 0);
    });
}

/// Closing decides nothing about an open dispute.
#[test]
fn a_disputed_escrow_keeps_its_ruling() {
    with_funded_lease(|tenant, _| {
        Escrows::<Runtime>::mutate_extant(LEASE, |escrow| escrow.state = EscrowState::Disputed);
        assert_ok!(Lease::close_unstarted_lease(signed(&tenant), LEASE));
        assert_eq!(Balances::reserved_balance(&tenant), MinEscrowAmount::get());
        assert_eq!(
            Escrows::<Runtime>::get(LEASE).map(|escrow| escrow.state),
            Some(EscrowState::Disputed)
        );
    });
}
