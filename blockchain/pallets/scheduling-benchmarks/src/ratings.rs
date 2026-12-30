//! `pallet-network-validator`'s extrinsics on their worst shape (ADR-047
//! Amendment 3): the full `MaxValidators` active set, the validator concerned
//! last in it, and `MaxSubmissionsPerRound` submissions or counted
//! validators.

use frame_benchmarking::v2::*;

/// The `#[benchmarks]`-generated `Benchmarking` impl target.
pub struct RatingsBench<T: crate::Config>(pallet_network_validator::Pallet<T>);

#[benchmarks]
mod suite {
    use crate::{seed_candidate, Config, BENCH_ENDOWMENT};
    use alloc::vec::Vec;
    use frame_benchmarking::v2::*;
    use frame_support::{
        traits::{Get, ReservableCurrency},
        BoundedVec,
    };
    use frame_system::RawOrigin;
    use pallet_network_validator::{
        Call, OpenDispute, ReputationUpdater, RoundResult, RoundStatus, ScoreDimension, Submission,
        ValidatorHold, ValidatorRecord, ValidatorStatus,
    };
    use pallet_storage::commitments::{day_of, first_round, window_of};
    use sp_runtime::traits::{SaturatedConversion, Saturating};

    use super::RatingsBench as Pallet;

    /// The dimension that also counts challenge rounds (ADR-080 §4).
    const DIMENSION: ScoreDimension = ScoreDimension::Storage;
    /// Late enough for `close_round` to have an old round to clear.
    const ROUND: u64 = 50;

    /// The whole active set, the round's seed and its fixed validator list:
    /// the committee draw runs over all of it. Returns the set.
    fn seed_set<T: Config>() -> Vec<T::AccountId> {
        let max = <T as pallet_network_validator::Config>::MaxValidators::get();
        let set: Vec<T::AccountId> = (0..max).map(|i| account("validator", i, 0)).collect();
        T::seed_active_validators(&set);
        let bounded: BoundedVec<
            T::AccountId,
            <T as pallet_network_validator::Config>::MaxValidators,
        > = set.clone().try_into().expect("the set is at the bound");
        pallet_network_validator::RoundValidators::<T>::insert(ROUND, bounded);
        pallet_network_validator::RoundSeed::<T>::insert(ROUND, T::Hash::default());
        pallet_network_validator::RoundSeed::<T>::insert(
            first_round(window_of(ROUND)),
            T::Hash::default(),
        );
        set
    }

    /// A provider with a commitment, whose window of [`ROUND`] is a challenge
    /// one and already counted a failure. Called after [`seed_set`].
    fn provider<T: Config>() -> T::AccountId {
        pallet_network_validator::RoundSeed::<T>::insert(
            first_round(window_of(ROUND)),
            T::Hash::default(),
        );
        let provider = (0..)
            .map(|index| account("provider", index, 0))
            .find(|who: &T::AccountId| {
                pallet_storage::Nodes::<T>::mutate(who, |node| node.start(0));
                pallet_storage::Pallet::<T>::is_challenged(who, ROUND)
            })
            .expect("one account in 12 is drawn");
        seed_candidate::<T>(&provider);
        pallet_storage::Pallet::<T>::round_closed(&provider, ROUND, 0, u32::MAX);
        provider
    }

    fn set_round<T: Config>(round: u64) {
        let block = round * <T as pallet_network_validator::Config>::RoundLength::get();
        frame_system::Pallet::<T>::set_block_number(block.saturated_into());
    }

    /// The counted validators: the last of the set, so that leaving it on a
    /// forced suspension scans almost all of it.
    fn submitters<T: Config>(set: &[T::AccountId]) -> Vec<T::AccountId> {
        let n = <T as pallet_network_validator::Config>::MaxSubmissionsPerRound::get() as usize;
        set[set.len() - n..].to_vec()
    }

    fn evidence<T: Config>(provider: &T::AccountId, set: &[T::AccountId]) {
        let entries: Vec<Submission<T::AccountId>> = submitters::<T>(set)
            .into_iter()
            .enumerate()
            .map(|(i, validator)| Submission {
                validator,
                score_bps: (10_000 - i) as u16,
                sample_count: u32::MAX,
                payload_hash: [i as u8; 32],
            })
            .collect();
        let entries: BoundedVec<
            Submission<T::AccountId>,
            <T as pallet_network_validator::Config>::MaxSubmissionsPerRound,
        > = entries.try_into().expect("at the bound");
        pallet_network_validator::Evidence::<T>::insert((provider, ROUND, DIMENSION), entries);
    }

    /// A closed round with `MaxSubmissionsPerRound` recorded submitters,
    /// each bonded with exactly one slash (so an upheld dispute suspends it)
    /// and holding one record.
    fn closed_round<T: Config>(
        provider: &T::AccountId,
        set: &[T::AccountId],
        status: RoundStatus,
        open_disputes: u32,
    ) {
        let now = frame_system::Pallet::<T>::block_number();
        let counted = submitters::<T>(set);
        for validator in &counted {
            T::endow_account(validator, BENCH_ENDOWMENT);
            let stake = <T as pallet_network_validator::Config>::SlashAmount::get();
            <T as pallet_network_validator::Config>::Currency::reserve(validator, stake)
                .expect("endowed");
            pallet_network_validator::Validators::<T>::insert(
                validator,
                ValidatorRecord {
                    status: ValidatorStatus::Active,
                    stake,
                    registered_at: now,
                },
            );
            pallet_network_validator::ValidatorHolds::<T>::insert(
                validator,
                ValidatorHold {
                    open_disputes,
                    disputable_until: now,
                },
            );
        }
        let counted: BoundedVec<
            T::AccountId,
            <T as pallet_network_validator::Config>::MaxSubmissionsPerRound,
        > = counted.try_into().expect("at the bound");
        let scores: BoundedVec<
            (T::AccountId, u16),
            <T as pallet_network_validator::Config>::MaxSubmissionsPerRound,
        > = counted
            .iter()
            .map(|validator| (validator.clone(), 9_000))
            .collect::<Vec<_>>()
            .try_into()
            .expect("at the bound");
        pallet_network_validator::RoundScores::<T>::insert((provider, ROUND, DIMENSION), scores);
        pallet_network_validator::RoundSubmitters::<T>::insert(
            (provider, ROUND, DIMENSION),
            counted,
        );
        pallet_network_validator::Rounds::<T>::insert(
            (provider, ROUND, DIMENSION),
            RoundResult {
                score_bps: 9_000,
                previous_score_bps: 5_000,
                submissions: <T as pallet_network_validator::Config>::MaxSubmissionsPerRound::get(),
                committee_target: <T as pallet_network_validator::Config>::TargetCommitteeSize::get(
                ),
                closed_at: now,
                status,
            },
        );
        pallet_network_validator::LatestClosedRound::<T>::insert(provider, DIMENSION, ROUND);
    }

    /// The committee and submitters of a closed round, at their bound.
    fn stored_committee<T: Config>(provider: &T::AccountId, round: u64, set: &[T::AccountId]) {
        let members: BoundedVec<
            T::AccountId,
            <T as pallet_network_validator::Config>::MaxSubmissionsPerRound,
        > = submitters::<T>(set).try_into().expect("at the bound");
        let key = (provider, round, DIMENSION);
        pallet_network_validator::RoundCommittee::<T>::insert(key, members.clone());
        let scores: BoundedVec<
            (T::AccountId, u16),
            <T as pallet_network_validator::Config>::MaxSubmissionsPerRound,
        > = members
            .iter()
            .map(|validator| (validator.clone(), 9_000))
            .collect::<Vec<_>>()
            .try_into()
            .expect("at the bound");
        pallet_network_validator::RoundScores::<T>::insert(key, scores);
        pallet_network_validator::RoundSubmitters::<T>::insert(key, members);
    }

    /// Fills the disputer's list to one short of the cap, plus `last`: the
    /// longest list a dispute reads or a settlement rewrites.
    fn open_disputes<T: Config>(
        disputer: &T::AccountId,
        last: Option<(T::AccountId, ScoreDimension)>,
    ) {
        let max = <T as pallet_network_validator::Config>::MaxOpenDisputesPerAccount::get();
        let mut open: BoundedVec<
            _,
            <T as pallet_network_validator::Config>::MaxOpenDisputesPerAccount,
        > = Default::default();
        for index in 1..max {
            let other: T::AccountId = account("disputed", index, 0);
            assert!(open.try_push((other, DIMENSION)).is_ok());
        }
        if let Some(last) = last {
            assert!(open.try_push(last).is_ok());
        }
        pallet_network_validator::DisputesOf::<T>::insert(disputer, open);
    }

    /// An open dispute with its bond reserved. Returns the disputer.
    fn dispute<T: Config>(provider: &T::AccountId) -> T::AccountId {
        let disputer: T::AccountId = account("disputer", 0, 0);
        T::endow_account(&disputer, BENCH_ENDOWMENT);
        let bond = <T as pallet_network_validator::Config>::DisputeBond::get();
        <T as pallet_network_validator::Config>::Currency::reserve(&disputer, bond)
            .expect("endowed");
        let now = frame_system::Pallet::<T>::block_number();
        pallet_network_validator::OpenDisputes::<T>::insert(
            provider,
            (ROUND, DIMENSION),
            OpenDispute {
                disputer: disputer.clone(),
                bond,
                expires_at: now.saturating_add(
                    <T as pallet_network_validator::Config>::DisputeResolutionPeriod::get(),
                ),
            },
        );
        open_disputes::<T>(&disputer, Some((provider.clone(), DIMENSION)));
        disputer
    }

    /// The full set, the last member bonded with the minimum stake.
    fn last_member<T: Config>() -> (Vec<T::AccountId>, T::AccountId) {
        let set = seed_set::<T>();
        let member = set[set.len() - 1].clone();
        T::endow_account(&member, BENCH_ENDOWMENT);
        let stake = <T as pallet_network_validator::Config>::MinStake::get();
        <T as pallet_network_validator::Config>::Currency::reserve(&member, stake)
            .expect("endowed");
        (set, member)
    }

    fn set_status<T: Config>(
        who: &T::AccountId,
        status: ValidatorStatus<frame_system::pallet_prelude::BlockNumberFor<T>>,
    ) {
        pallet_network_validator::Validators::<T>::mutate(who, |record| {
            record.as_mut().expect("seeded").status = status;
        });
    }

    /// Takes `who` out of the active set and puts another validator in its
    /// place, so the set stays as long as it can be without `who`.
    fn replace_in_set<T: Config>(who: &T::AccountId) {
        pallet_network_validator::ActiveValidatorSet::<T>::mutate(|set| {
            let index = set.iter().position(|v| v == who).expect("a member");
            set[index] = account("replacement", 0, 0);
        });
    }

    /// Joins a set one short of full. The guards' two reads are misses, which
    /// is the only way they let the call through.
    #[benchmark]
    fn register_validator() {
        seed_set::<T>();
        pallet_network_validator::ActiveValidatorSet::<T>::mutate(|set| {
            set.pop();
        });
        let who: T::AccountId = account("newcomer", 0, 0);
        T::endow_account(&who, BENCH_ENDOWMENT);
        let stake = <T as pallet_network_validator::Config>::MinStake::get();

        #[extrinsic_call]
        _(RawOrigin::Signed(who.clone()), stake);

        assert!(pallet_network_validator::Validators::<T>::contains_key(
            &who
        ));
    }

    #[benchmark]
    fn request_exit() {
        let (_, member) = last_member::<T>();

        #[extrinsic_call]
        _(RawOrigin::Signed(member.clone()));

        assert!(!pallet_network_validator::ActiveValidatorSet::<T>::get().contains(&member));
    }

    #[benchmark]
    fn withdraw_unbonded() {
        let (_, member) = last_member::<T>();
        replace_in_set::<T>(&member);
        let now = frame_system::Pallet::<T>::block_number();
        set_status::<T>(&member, ValidatorStatus::Exiting { available_at: now });
        pallet_network_validator::ValidatorHolds::<T>::insert(
            &member,
            ValidatorHold {
                open_disputes: 0,
                disputable_until: now,
            },
        );
        frame_system::Pallet::<T>::set_block_number(now.saturating_add(1u32.into()));

        #[extrinsic_call]
        _(RawOrigin::Signed(member.clone()));

        assert!(!pallet_network_validator::Validators::<T>::contains_key(
            &member
        ));
    }

    #[benchmark]
    fn suspend() {
        let (_, member) = last_member::<T>();

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            member.clone(),
        );

        assert!(!pallet_network_validator::ActiveValidatorSet::<T>::get().contains(&member));
    }

    #[benchmark]
    fn reinstate() {
        let (_, member) = last_member::<T>();
        set_status::<T>(&member, ValidatorStatus::Suspended);
        pallet_network_validator::ActiveValidatorSet::<T>::mutate(|set| {
            set.pop();
        });

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            member.clone(),
        );

        assert!(pallet_network_validator::ActiveValidatorSet::<T>::get().contains(&member));
    }

    /// The committee is drawn over the full set, and the submission is the
    /// last the round's evidence has room for.
    #[benchmark]
    fn submit_evidence() {
        let set = seed_set::<T>();
        let provider = provider::<T>();
        set_round::<T>(ROUND);
        let who = pallet_network_validator::Pallet::<T>::committee(&provider, ROUND)
            .pop()
            .expect("a committee is drawn");
        let others =
            <T as pallet_network_validator::Config>::MaxSubmissionsPerRound::get() as usize - 1;
        let entries: Vec<Submission<T::AccountId>> = set
            .iter()
            .filter(|validator| **validator != who)
            .take(others)
            .enumerate()
            .map(|(i, validator)| Submission {
                validator: validator.clone(),
                score_bps: 10_000,
                sample_count: u32::MAX,
                payload_hash: [i as u8; 32],
            })
            .collect();
        let entries: BoundedVec<
            Submission<T::AccountId>,
            <T as pallet_network_validator::Config>::MaxSubmissionsPerRound,
        > = entries.try_into().expect("one short of the bound");
        pallet_network_validator::Evidence::<T>::insert((&provider, ROUND, DIMENSION), entries);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(who),
            provider.clone(),
            ROUND,
            DIMENSION,
            10_000,
            u32::MAX,
            [0xff; 32],
        );

        assert_eq!(
            pallet_network_validator::Evidence::<T>::get((&provider, ROUND, DIMENSION)).len(),
            others + 1
        );
    }

    #[benchmark]
    fn close_round() {
        let set = seed_set::<T>();
        let provider = provider::<T>();
        // Two rounds on, a round closes without its whole committee.
        set_round::<T>(ROUND + 2);
        evidence::<T>(&provider, &set);
        for validator in submitters::<T>(&set) {
            pallet_network_validator::ValidatorHolds::<T>::insert(
                &validator,
                ValidatorHold::default(),
            );
        }
        pallet_network_validator::LatestClosedRound::<T>::insert(&provider, DIMENSION, 0);
        let old = ROUND - pallet_network_validator::Pallet::<T>::clearing_lag();
        stored_committee::<T>(&provider, old, &set);
        pallet_network_validator::Rounds::<T>::insert(
            (&provider, old, DIMENSION),
            RoundResult {
                score_bps: 9_000,
                previous_score_bps: 5_000,
                submissions: 1,
                committee_target: 1,
                closed_at: 0u32.into(),
                status: RoundStatus::Final,
            },
        );
        let caller = set[0].clone();

        #[extrinsic_call]
        _(
            RawOrigin::Signed(caller),
            provider.clone(),
            ROUND,
            DIMENSION,
        );

        assert!(pallet_network_validator::Rounds::<T>::contains_key((
            &provider, ROUND, DIMENSION
        )));
        assert!(pallet_storage::Days::<T>::get(&provider, day_of(ROUND))
            .is_some_and(|day| day.has_passed(ROUND)));
        assert!(
            !pallet_network_validator::RoundCommittee::<T>::contains_key((
                &provider, old, DIMENSION
            ))
        );
    }

    /// No stored committee (a round closed before committees were kept), so
    /// entitlement recomputes the draw: the heavier arm.
    #[benchmark]
    fn dispute_round() {
        let set = seed_set::<T>();
        let provider = provider::<T>();
        set_round::<T>(ROUND + 1);
        closed_round::<T>(&provider, &set, RoundStatus::Final, 0);
        let disputer = pallet_network_validator::Pallet::<T>::committee(&provider, ROUND)
            .pop()
            .expect("a committee is drawn");
        T::endow_account(&disputer, BENCH_ENDOWMENT);
        open_disputes::<T>(&disputer, None);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(disputer),
            provider.clone(),
            ROUND,
            DIMENSION,
        );

        assert!(pallet_network_validator::OpenDisputes::<T>::contains_key(
            &provider,
            (ROUND, DIMENSION)
        ));
    }

    /// Upheld: every submitter is slashed to zero and leaves the set.
    #[benchmark]
    fn resolve_dispute() {
        let set = seed_set::<T>();
        let provider = provider::<T>();
        set_round::<T>(ROUND + 1);
        closed_round::<T>(&provider, &set, RoundStatus::Disputed, 1);
        dispute::<T>(&provider);
        // What the dispute put back.
        <T as pallet_network_validator::Config>::ReputationUpdater::record_dimension_score(
            &provider, DIMENSION, 5_000,
        )
        .expect("recorded");

        let origin = <T as crate::Config>::governance_origin();

        #[extrinsic_call]
        _(
            origin as <T as frame_system::Config>::RuntimeOrigin,
            provider.clone(),
            ROUND,
            DIMENSION,
            true,
            Some(0),
        );

        // The ruling's score replaced it: the round is the newest one.
        assert_eq!(
            <T as pallet_network_validator::Config>::ReputationUpdater::dimension_score(
                &provider, DIMENSION
            ),
            0
        );
        assert!(!pallet_network_validator::OpenDisputes::<T>::contains_key(
            &provider,
            (ROUND, DIMENSION)
        ));
    }

    #[benchmark]
    fn expire_dispute() {
        let set = seed_set::<T>();
        let provider = provider::<T>();
        set_round::<T>(ROUND + 1);
        closed_round::<T>(&provider, &set, RoundStatus::Disputed, 1);
        dispute::<T>(&provider);
        let expires_at =
            pallet_network_validator::OpenDisputes::<T>::get(&provider, (ROUND, DIMENSION))
                .expect("open")
                .expires_at;
        frame_system::Pallet::<T>::set_block_number(expires_at);
        let caller: T::AccountId = account("caller", 0, 0);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(caller),
            provider.clone(),
            ROUND,
            DIMENSION,
        );

        assert!(!pallet_network_validator::OpenDisputes::<T>::contains_key(
            &provider,
            (ROUND, DIMENSION)
        ));
    }

    /// A closed round past its dispute window: the arm that removes two entries.
    #[benchmark]
    fn clear_round() {
        let set = seed_set::<T>();
        let provider = provider::<T>();
        set_round::<T>(ROUND + 1);
        closed_round::<T>(&provider, &set, RoundStatus::Final, 0);
        stored_committee::<T>(&provider, ROUND, &set);
        let closed_at = frame_system::Pallet::<T>::block_number();
        let window = <T as pallet_network_validator::Config>::DisputeWindow::get();
        frame_system::Pallet::<T>::set_block_number(
            closed_at.saturating_add(window).saturating_add(1u32.into()),
        );
        let caller: T::AccountId = account("caller", 0, 0);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(caller),
            provider.clone(),
            ROUND,
            DIMENSION,
        );

        assert!(
            !pallet_network_validator::RoundSubmitters::<T>::contains_key((
                &provider, ROUND, DIMENSION
            ))
        );
    }

    #[benchmark]
    fn set_service_address() {
        let (_, member) = last_member::<T>();
        let address: BoundedVec<_, _> = [b'a';
            pallet_network_validator::MAX_SERVICE_ADDRESS as usize]
            .to_vec()
            .try_into()
            .expect("at the bound");

        #[extrinsic_call]
        _(RawOrigin::Signed(member.clone()), address);

        assert!(pallet_network_validator::ServiceAddresses::<T>::contains_key(&member));
    }
}
