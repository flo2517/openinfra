//! What the Agent checks before it starts a tenant's workload, when the
//! provider set minimum terms (`[chain.payment]`). The tenant chooses the
//! price, the cap and the schema when it funds an escrow, and the chain accepts
//! any; a provider that starts without reading them may work for nothing.
//!
//! Everything is read at the verified finalized head. A value that is missing
//! or unreadable refuses the start. Nothing here stops a running container.

use agent_core::PaymentSettings;

use crate::payout::{
    billing_limits_storage_key, decode_billing_limits, decode_funded_terms, escrow_storage_key,
    read_metering_floor, unsettled_charge, FundedTerms, Limits, Price,
};
use crate::verifier::{ChainError, ChainVerifier};
use agent_core::local_state::UsageTotals;

/// Why the escrow of a lease does not let this provider start it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TermsRefusal {
    #[error("the lease has no escrow")]
    NoEscrow,
    #[error("the escrow is not open")]
    NotOpen,
    #[error("the escrow is for another lease")]
    OtherLease,
    #[error("the escrow pays another provider")]
    OtherProvider,
    #[error("the escrow is funded by an account that is not the lease's consumer")]
    OtherPayer,
    #[error("the escrow names metering schema {found}, this provider accepts {accepted}")]
    Schema { found: u16, accepted: u16 },
    #[error("the {item} price {offered} is under this provider's minimum {minimum}")]
    Price {
        item: &'static str,
        offered: u64,
        minimum: u64,
    },
    #[error("the escrow bills at most {funded} of {item}, the workload asks for {asked}")]
    Limit {
        item: &'static str,
        funded: u64,
        asked: u64,
    },
    #[error("network has a minimum price but the escrow bills no network use")]
    NoNetworkLimit,
    #[error("what is left of the escrow ({left}) does not cover {seconds} s at the lease's limits ({needed})")]
    Cap {
        left: u64,
        needed: u128,
        seconds: u64,
    },
    #[error("the chain state cannot be read: {0}")]
    Unreadable(String),
}

/// The price of `seconds` at the full limits.
fn cost_at_limits(price: &Price, limits: &Limits, seconds: u64) -> u128 {
    let over = |quantity: u64, unit: u64| {
        u128::from(quantity)
            .saturating_mul(u128::from(seconds))
            .saturating_mul(u128::from(unit))
    };
    over(u64::from(limits.cpu_millicores), price.cpu_core_second)
        .div_ceil(1_000)
        .saturating_add(over(limits.ram_mb, price.ram_mb_second))
        .saturating_add(over(limits.storage_gb, price.storage_gb_second))
        .saturating_add(over(limits.network_mb_per_second, price.network_mb))
}

/// The pure rule, on values already read.
pub fn accept(
    settings: &PaymentSettings,
    terms: &FundedTerms,
    limits: &Limits,
    asked: &Limits,
    lease_id: u64,
    provider: &[u8; 32],
    consumer: &[u8; 32],
) -> Result<(), TermsRefusal> {
    if terms.lease_id != lease_id {
        return Err(TermsRefusal::OtherLease);
    }
    if &terms.provider != provider {
        return Err(TermsRefusal::OtherProvider);
    }
    if &terms.payer != consumer {
        return Err(TermsRefusal::OtherPayer);
    }
    if !terms.funded {
        return Err(TermsRefusal::NotOpen);
    }
    if terms.schema_version != settings.metering_schema_version {
        return Err(TermsRefusal::Schema {
            found: terms.schema_version,
            accepted: settings.metering_schema_version,
        });
    }
    for (item, offered, minimum) in [
        (
            "CPU",
            terms.price.cpu_core_second,
            settings.min_price_cpu_core_second,
        ),
        (
            "memory",
            terms.price.ram_mb_second,
            settings.min_price_ram_mb_second,
        ),
        (
            "storage",
            terms.price.storage_gb_second,
            settings.min_price_storage_gb_second,
        ),
        (
            "network",
            terms.price.network_mb,
            settings.min_price_network_mb,
        ),
    ] {
        if offered < minimum {
            return Err(TermsRefusal::Price {
                item,
                offered,
                minimum,
            });
        }
    }
    // What the workload asks for and the escrow does not bill would run unpaid.
    for (item, funded, asked) in [
        (
            "CPU millicores",
            u64::from(limits.cpu_millicores),
            u64::from(asked.cpu_millicores),
        ),
        ("memory MB", limits.ram_mb, asked.ram_mb),
        ("storage GB", limits.storage_gb, asked.storage_gb),
        (
            "network MB/s",
            limits.network_mb_per_second,
            asked.network_mb_per_second,
        ),
    ] {
        if funded < asked {
            return Err(TermsRefusal::Limit {
                item,
                funded,
                asked,
            });
        }
    }
    if settings.min_price_network_mb > 0 && limits.network_mb_per_second == 0 {
        return Err(TermsRefusal::NoNetworkLimit);
    }
    let left = terms.max_charge.saturating_sub(terms.cumulative_charged);
    let needed = cost_at_limits(&terms.price, limits, settings.min_funded_secs);
    if u128::from(left) < needed {
        return Err(TermsRefusal::Cap {
            left,
            needed,
            seconds: settings.min_funded_secs,
        });
    }
    Ok(())
}

/// Reads the lease and its escrow at the finalized head and applies [`accept`].
pub async fn check(
    verifier: &dyn ChainVerifier,
    settings: &PaymentSettings,
    lease_id: u64,
    provider: &[u8; 32],
    asked: &Limits,
) -> Result<(), TermsRefusal> {
    let unreadable = |error: ChainError| TermsRefusal::Unreadable(error.to_string());
    let lease = verifier
        .read_lease(lease_id)
        .await
        .map_err(unreadable)?
        .ok_or_else(|| TermsRefusal::Unreadable("the lease is not in finalized state".into()))?;
    let escrow_key = escrow_storage_key(lease_id);
    let raw_escrow = verifier
        .read_storage_finalized(&escrow_key)
        .await
        .map_err(unreadable)?;
    let Some(escrow) = raw_escrow else {
        // The only path to "no escrow": the finalized read of the escrow key
        // returned nothing. Name the key and the block read at, so an operator
        // can compare them with the chain.
        let head = verifier.finalized_head().await.ok();
        tracing::warn!(
            lease_id,
            key = %hex::encode(&escrow_key),
            head_number = head.as_ref().map(|h| h.number),
            head_hash = head.as_ref().map(|h| format!("0x{}", hex::encode(h.hash))),
            "terms: the finalized escrow read returned no bytes"
        );
        return Err(TermsRefusal::NoEscrow);
    };
    tracing::debug!(
        lease_id,
        bytes = escrow.len(),
        "terms: the escrow bytes were read"
    );
    let terms = decode_funded_terms(&escrow)
        .map_err(|error| TermsRefusal::Unreadable(error.to_string()))?;
    let limits = verifier
        .read_storage_finalized(&billing_limits_storage_key(lease_id))
        .await
        .map_err(unreadable)?
        .ok_or_else(|| TermsRefusal::Unreadable("the escrow has no usage limits".into()))?;
    let limits = decode_billing_limits(&limits)
        .map_err(|error| TermsRefusal::Unreadable(error.to_string()))?;
    accept(
        settings,
        &terms,
        &limits,
        asked,
        lease_id,
        provider,
        &lease.consumer,
    )
}

/// Whether the lease's escrow to this provider can pay nothing more: it is
/// closed, or what was `measured` and not yet collected is more than what is
/// left in it. The second case counts whatever the escrow's state, since
/// under a dispute the chain takes no statement while the workload runs.
///
/// A lease with no escrow, or one that pays someone else, is not exhausted: it
/// never had money for this provider to run out of.
pub async fn exhausted(
    verifier: &dyn ChainVerifier,
    lease_id: u64,
    provider: &[u8; 32],
    measured: &UsageTotals,
) -> Result<bool, TermsRefusal> {
    let unreadable = |error: String| TermsRefusal::Unreadable(error);
    let Some(escrow) = verifier
        .read_storage_finalized(&escrow_storage_key(lease_id))
        .await
        .map_err(|error| unreadable(error.to_string()))?
    else {
        return Ok(false);
    };
    let terms = decode_funded_terms(&escrow).map_err(|error| unreadable(error.to_string()))?;
    if terms.lease_id != lease_id || &terms.provider != provider {
        return Ok(false);
    }
    if terms.closed {
        return Ok(true);
    }
    let Some(settled) = read_metering_floor(verifier, provider, lease_id)
        .await
        .map_err(|error| unreadable(error.to_string()))?
    else {
        return Ok(false);
    };
    let left = terms.max_charge.saturating_sub(terms.cumulative_charged);
    Ok(unsettled_charge(&terms.price, measured, &settled) > left)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Lease, LeaseState};
    use crate::testutil::TestChain;

    const PROVIDER: [u8; 32] = [0x11; 32];
    const CONSUMER: [u8; 32] = [0x22; 32];

    fn settings() -> PaymentSettings {
        PaymentSettings {
            min_price_cpu_core_second: 2,
            min_price_ram_mb_second: 1,
            min_price_storage_gb_second: 0,
            min_price_network_mb: 0,
            min_funded_secs: 100,
            metering_schema_version: 1,
        }
    }

    fn terms() -> FundedTerms {
        FundedTerms {
            payer: CONSUMER,
            provider: PROVIDER,
            lease_id: 7,
            max_charge: 10_000,
            price: Price {
                cpu_core_second: 2,
                ram_mb_second: 1,
                storage_gb_second: 0,
                network_mb: 0,
            },
            schema_version: 1,
            funded: true,
            closed: false,
            cumulative_charged: 0,
        }
    }

    // 1 core and 8 MB: 10 a second at the prices above, 1 000 over 100 s.
    fn limits() -> Limits {
        Limits {
            cpu_millicores: 1_000,
            ram_mb: 8,
            storage_gb: 5,
            network_mb_per_second: 0,
        }
    }

    fn judge(terms: &FundedTerms) -> Result<(), TermsRefusal> {
        accept(
            &settings(),
            terms,
            &limits(),
            &limits(),
            7,
            &PROVIDER,
            &CONSUMER,
        )
    }

    #[test]
    fn terms_at_the_minimum_are_accepted() {
        assert_eq!(judge(&terms()), Ok(()));
    }

    #[test]
    fn each_term_under_the_providers_asking_is_refused() {
        let mut t = terms();
        t.lease_id = 8;
        assert_eq!(judge(&t), Err(TermsRefusal::OtherLease));
        let mut t = terms();
        t.provider = [9; 32];
        assert_eq!(judge(&t), Err(TermsRefusal::OtherProvider));
        let mut t = terms();
        t.payer = [9; 32];
        assert_eq!(judge(&t), Err(TermsRefusal::OtherPayer));
        let mut t = terms();
        t.funded = false;
        assert_eq!(judge(&t), Err(TermsRefusal::NotOpen));
        let mut t = terms();
        t.schema_version = 2;
        assert!(matches!(judge(&t), Err(TermsRefusal::Schema { .. })));
        let mut t = terms();
        t.price.cpu_core_second = 1;
        assert!(matches!(
            judge(&t),
            Err(TermsRefusal::Price { item: "CPU", .. })
        ));
        let mut t = terms();
        t.price.ram_mb_second = 0;
        assert!(matches!(
            judge(&t),
            Err(TermsRefusal::Price { item: "memory", .. })
        ));
    }

    #[test]
    fn limits_under_what_the_workload_asks_are_refused() {
        let mut asked = limits();
        asked.ram_mb += 1;
        assert_eq!(
            accept(
                &settings(),
                &terms(),
                &limits(),
                &asked,
                7,
                &PROVIDER,
                &CONSUMER
            ),
            Err(TermsRefusal::Limit {
                item: "memory MB",
                funded: 8,
                asked: 9
            })
        );
        let mut asked = limits();
        asked.network_mb_per_second = 1;
        assert!(matches!(
            accept(
                &settings(),
                &terms(),
                &limits(),
                &asked,
                7,
                &PROVIDER,
                &CONSUMER
            ),
            Err(TermsRefusal::Limit {
                item: "network MB/s",
                ..
            })
        ));
    }

    #[test]
    fn what_is_left_must_cover_the_minimum_running_time() {
        let mut t = terms();
        t.max_charge = 1_000;
        assert_eq!(judge(&t), Ok(()));
        t.max_charge = 999;
        assert!(matches!(judge(&t), Err(TermsRefusal::Cap { .. })));
        t.max_charge = 1_500;
        t.cumulative_charged = 600;
        assert!(matches!(
            judge(&t),
            Err(TermsRefusal::Cap { left: 900, .. })
        ));
    }

    #[test]
    fn a_network_price_is_worthless_without_a_network_limit() {
        let mut asking = settings();
        asking.min_price_network_mb = 1;
        let mut t = terms();
        t.price.network_mb = 1;
        assert_eq!(
            accept(&asking, &t, &limits(), &limits(), 7, &PROVIDER, &CONSUMER),
            Err(TermsRefusal::NoNetworkLimit)
        );
    }

    fn record_bytes(t: &FundedTerms) -> Vec<u8> {
        let mut value = t.payer.to_vec();
        value.extend_from_slice(&t.provider);
        for number in [
            t.lease_id,
            t.max_charge,
            t.price.cpu_core_second,
            t.price.ram_mb_second,
            t.price.storage_gb_second,
            t.price.network_mb,
        ] {
            value.extend_from_slice(&number.to_le_bytes());
        }
        value.extend_from_slice(&t.schema_version.to_le_bytes());
        value.extend_from_slice(&0u64.to_le_bytes()); // last_evidence_sequence
        value.push(u8::from(!t.funded));
        value.extend_from_slice(&[0; 4 + 1 + 1]); // funded_at, settled_at, disputed_once
        value.extend_from_slice(&t.cumulative_charged.to_le_bytes());
        value.extend_from_slice(&[0; 8 + 1 + 1]);
        value
    }

    fn limits_bytes(l: &Limits) -> Vec<u8> {
        let mut value = l.cpu_millicores.to_le_bytes().to_vec();
        for number in [l.ram_mb, l.storage_gb, l.network_mb_per_second, 0] {
            value.extend_from_slice(&number.to_le_bytes());
        }
        value
    }

    fn chain_with_lease() -> TestChain {
        let chain = TestChain::new();
        chain.with_lease(
            7,
            &Lease {
                provider: PROVIDER,
                consumer: CONSUMER,
                resource_hash: [0x33; 32],
                start: 1,
                end: 5_000,
                state: LeaseState::Created,
            },
        );
        chain
    }

    #[tokio::test]
    async fn the_escrow_is_read_from_finalized_state_and_judged() {
        let chain = chain_with_lease();
        let settings = settings();
        assert_eq!(
            check(&chain, &settings, 7, &PROVIDER, &limits()).await,
            Err(TermsRefusal::NoEscrow)
        );
        chain
            .storage
            .lock()
            .unwrap()
            .insert(escrow_storage_key(7), record_bytes(&terms()));
        assert!(matches!(
            check(&chain, &settings, 7, &PROVIDER, &limits()).await,
            Err(TermsRefusal::Unreadable(_))
        ));
        chain
            .storage
            .lock()
            .unwrap()
            .insert(billing_limits_storage_key(7), limits_bytes(&limits()));
        assert_eq!(
            check(&chain, &settings, 7, &PROVIDER, &limits()).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn only_a_closed_escrow_to_this_provider_is_exhausted() {
        let chain = chain_with_lease();
        assert_eq!(
            exhausted(&chain, 7, &PROVIDER, &UsageTotals::default()).await,
            Ok(false)
        );
        for (state, over) in [(0u8, false), (1, true), (2, true), (3, false), (4, true)] {
            let mut value = record_bytes(&terms());
            // The state byte follows the sequence number.
            value[32 + 32 + 8 * 6 + 2 + 8] = state;
            chain
                .storage
                .lock()
                .unwrap()
                .insert(escrow_storage_key(7), value);
            assert_eq!(
                exhausted(&chain, 7, &PROVIDER, &UsageTotals::default()).await,
                Ok(over),
                "{state}"
            );
            assert_eq!(
                exhausted(&chain, 7, &[9; 32], &UsageTotals::default()).await,
                Ok(false)
            );
        }
        chain
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(exhausted(&chain, 7, &PROVIDER, &UsageTotals::default())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn an_unreadable_chain_refuses() {
        let chain = chain_with_lease();
        chain
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            check(&chain, &settings(), 7, &PROVIDER, &limits()).await,
            Err(TermsRefusal::Unreadable(_))
        ));
    }
}
