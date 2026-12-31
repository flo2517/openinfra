//! `pallet-provider-slashing`'s extrinsics. A slash is measured on the path
//! that suspends the provider and takes it out of a full scheduling mirror.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct SlashingBench<T: crate::Config>(pallet_provider_slashing::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{fill_mirror, seed_candidate, Config, BENCH_ENDOWMENT};
    use frame_benchmarking::v2::*;
    use frame_support::traits::{Get, ReservableCurrency};
    use frame_system::RawOrigin;
    use pallet_provider_registry::{BondRecord, BondStatus, ProviderStatus};
    use pallet_provider_slashing::{Call, PendingSlash, ScoreDimension, SlashState};

    use super::SlashingBench as Pallet;

    /// The dimension whose rounds may be challenge rounds (ADR-080 §6).
    const DIMENSION: ScoreDimension = ScoreDimension::Storage;
    const FIRST_ROUND: u64 = 2;

    /// A provider in the full mirror whose bond is just the minimum, so that
    /// any slash suspends it.
    fn bonded_provider<T: Config>() -> T::AccountId {
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        fill_mirror::<T>(Some(&provider));
        T::endow_account(&provider, BENCH_ENDOWMENT);
        let stake = <T as pallet_provider_registry::Config>::MinStake::get();
        <T as pallet_provider_registry::Config>::Currency::reserve(&provider, stake)
            .expect("endowed");
        pallet_provider_registry::ProviderBonds::<T>::insert(
            &provider,
            BondRecord {
                stake,
                status: BondStatus::Active,
            },
        );
        provider
    }

    fn pending<T: Config>(provider: &T::AccountId, state: SlashState) {
        pallet_provider_slashing::LastSlashedRound::<T>::insert((provider, DIMENSION), 1);
        pallet_provider_slashing::PendingSlashes::<T>::insert(
            (provider, DIMENSION),
            PendingSlash {
                first_round: FIRST_ROUND,
                created_at: frame_system::Pallet::<T>::block_number(),
                state,
            },
        );
    }

    /// An open appeal of `provider`, with its deposit held.
    fn appealed<T: Config>(provider: &T::AccountId) {
        T::endow_account(provider, BENCH_ENDOWMENT);
        pending::<T>(provider, SlashState::Proposed);
        pallet_provider_slashing::Pallet::<T>::appeal_slash(
            RawOrigin::Signed(provider.clone()).into(),
            provider.clone(),
            DIMENSION,
        )
        .expect("inside the window, with the deposit");
    }

    fn suspended<T: Config>(provider: &T::AccountId) -> bool {
        pallet_provider_registry::Providers::<T>::get(provider)
            .is_some_and(|record| record.status == ProviderStatus::Suspended)
    }

    #[benchmark]
    fn record_breach() {
        let provider: T::AccountId = account("provider", 0, 0);
        seed_candidate::<T>(&provider);
        pallet_provider_slashing::LastSlashedRound::<T>::insert((&provider, DIMENSION), 1);
        // The day has challenge windows, but none of the streak's rounds.
        pallet_storage::Days::<T>::insert(
            &provider,
            0,
            pallet_storage::DayRecord {
                passed: [0; 36],
                failed: [0; 36],
                disputed: [0; 36],
                // The day's last window.
                challenged: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128],
            },
        );
        let committee = <T as pallet_network_validator::Config>::TargetCommitteeSize::get();
        for offset in 0..<T as pallet_provider_slashing::Config>::BreachRounds::get() {
            pallet_network_validator::Rounds::<T>::insert(
                (
                    &provider,
                    FIRST_ROUND + u64::from(offset),
                    pallet_network_validator::ScoreDimension::Storage,
                ),
                pallet_network_validator::RoundResult {
                    score_bps: 0,
                    previous_score_bps: 0,
                    submissions: committee,
                    committee_target: committee,
                    closed_at: 0u32.into(),
                    status: pallet_network_validator::RoundStatus::Final,
                },
            );
        }
        frame_system::Pallet::<T>::set_block_number(1_000_000u32.into());
        let anyone: T::AccountId = account("anyone", 0, 0);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(anyone),
            provider.clone(),
            DIMENSION,
            FIRST_ROUND,
        );

        assert!(pallet_provider_slashing::PendingSlashes::<T>::contains_key(
            (&provider, DIMENSION)
        ));
    }

    #[benchmark]
    fn appeal_slash() {
        let provider: T::AccountId = account("provider", 0, 0);
        T::endow_account(&provider, BENCH_ENDOWMENT);
        pending::<T>(&provider, SlashState::Proposed);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(provider.clone()),
            provider.clone(),
            DIMENSION,
        );

        assert!(
            pallet_provider_slashing::PendingSlashes::<T>::get((&provider, DIMENSION))
                .is_some_and(|slash| matches!(slash.state, SlashState::Appealed))
        );
    }

    /// Rejecting the appeal, which slashes the bond and burns the deposit.
    #[benchmark]
    fn resolve_slash_appeal() {
        let provider = bonded_provider::<T>();
        appealed::<T>(&provider);
        let origin = T::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            provider.clone(),
            DIMENSION,
            false,
        );

        assert!(suspended::<T>(&provider));
    }

    /// After an appeal nobody answered: the deposit goes back as well.
    #[benchmark]
    fn execute_slash() {
        let provider = bonded_provider::<T>();
        appealed::<T>(&provider);
        let lapses = <T as pallet_provider_slashing::Config>::SlashAppealWindow::get()
            + <T as pallet_provider_slashing::Config>::AppealResolutionPeriod::get();
        frame_system::Pallet::<T>::set_block_number(lapses + 10u32.into());
        let anyone: T::AccountId = account("anyone", 0, 0);

        #[extrinsic_call]
        _(RawOrigin::Signed(anyone), provider.clone(), DIMENSION);

        assert!(suspended::<T>(&provider));
    }
}
