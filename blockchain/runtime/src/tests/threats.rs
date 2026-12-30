//! Threat tests (issue #36, ADR-049 Threat model): one per named threat,
//! against the runtime's real configuration, with validators bonded, admitted
//! and ruling through the real calls. Censorship has its own test in
//! `pallet-scheduling`.
//!
//! "Member" is a validator admitted to governance. Shares are of members for
//! governance, and of a round's committee for ratings.

use super::*;
use frame_support::{assert_noop, assert_ok, traits::Hooks};
use pallet_network_validator::{ScoreDimension, ValidatorStatus};

pub(super) const DIMENSION: ScoreDimension = ScoreDimension::Compute;

pub(super) fn id(n: u8) -> interface::AccountId {
    interface::AccountId::from([n; 32])
}

pub(super) fn signed(who: &interface::AccountId) -> RuntimeOrigin {
    RuntimeOrigin::signed(who.clone())
}

pub(super) fn chain(accounts: &[interface::AccountId]) -> sp_io::TestExternalities {
    rotation_ext(&accounts.iter().collect::<Vec<_>>())
}

pub(super) fn register(who: &interface::AccountId) {
    assert_ok!(NetworkValidator::register_validator(
        signed(who),
        MinValidatorStake::get()
    ));
}

fn admit(who: &interface::AccountId) {
    register(who);
    assert_ok!(Governance::admit_validator(
        governance_origin(),
        who.clone()
    ));
}

/// A provider must be on the registry before a round can score it.
pub(super) fn register_provider(who: &interface::AccountId) {
    assert_ok!(ProviderRegistry::register_provider(
        signed(who),
        <[u8; 32]>::from(who.clone())
    ));
}

fn remark() -> RuntimeCall {
    RuntimeCall::System(frame_system::Call::remark { remark: vec![] })
}

/// `proposer` puts `call` forward and `voters` approve it, stopping at the
/// vote that carries it.
fn propose(
    proposer: &interface::AccountId,
    voters: &[interface::AccountId],
    call: RuntimeCall,
) -> u32 {
    let proposal = pallet_governance::NextProposalId::<Runtime>::get();
    assert_ok!(Governance::propose(signed(proposer), Box::new(call)));
    for voter in voters {
        if approved_at(proposal).is_some() {
            break;
        }
        assert_ok!(Governance::vote(signed(voter), proposal, true));
    }
    proposal
}

/// The block from which `proposal` may run, if it is approved.
fn approved_at(proposal: u32) -> Option<u32> {
    match pallet_governance::Proposals::<Runtime>::get(proposal)?.status {
        pallet_governance::ProposalStatus::Approved { executable_at, .. } => Some(executable_at),
        pallet_governance::ProposalStatus::Voting => None,
    }
}

/// Waits out the timelock and runs `proposal`; its call must succeed.
fn execute(proposal: u32) {
    let executable_at = approved_at(proposal).expect("approved");
    System::set_block_number(executable_at.max(System::block_number()));
    System::reset_events();
    assert_ok!(Governance::execute(signed(&id(200)), proposal, Weight::MAX));
    assert!(System::events().iter().any(|record| matches!(
        record.event,
        RuntimeEvent::Governance(pallet_governance::Event::Executed { result: Ok(()), .. })
    )));
}

pub(super) fn start_round(round: u64) {
    let block = u32::try_from(round * ValidatorRoundLength::get()).unwrap();
    System::set_block_number(block);
    <NetworkValidator as Hooks<u32>>::on_initialize(block);
}

/// Each validator submits its score for `provider` in the round in progress.
fn submit(provider: &interface::AccountId, round: u64, scores: &[(interface::AccountId, u16)]) {
    for (validator, score) in scores {
        assert_ok!(NetworkValidator::submit_evidence(
            signed(validator),
            provider.clone(),
            round,
            DIMENSION,
            *score,
            10,
            <[u8; 32]>::from(validator.clone()),
        ));
    }
}

fn close(provider: &interface::AccountId, round: u64, caller: &interface::AccountId) {
    close_at(provider, round, round + 1, caller);
}

fn close_at(
    provider: &interface::AccountId,
    round: u64,
    current: u64,
    caller: &interface::AccountId,
) {
    start_round(current);
    assert_ok!(NetworkValidator::close_round(
        signed(caller),
        provider.clone(),
        round,
        DIMENSION
    ));
}

fn score(provider: &interface::AccountId) -> u16 {
    <ScoringReputationUpdater as pallet_network_validator::ReputationUpdater<
        interface::AccountId,
    >>::dimension_score(provider, DIMENSION)
}

fn stake(who: &interface::AccountId) -> u64 {
    pallet_network_validator::Validators::<Runtime>::get(who)
        .expect("registered")
        .stake
}

fn upheld(provider: &interface::AccountId, round: u64) -> RuntimeCall {
    RuntimeCall::NetworkValidator(pallet_network_validator::Call::resolve_dispute {
        provider: provider.clone(),
        round,
        dimension: DIMENSION,
        uphold: true,
        corrected_score_bps: Some(2_000),
    })
}

/// Sybil. The attacker bonds as many validators as it can pay for, many times
/// the number of members.
///
/// Must hold: none of them has a say in governance until two thirds of the
/// members admit it. They add nothing to any tally and cannot admit each
/// other.
///
/// It holds at every share of the validator set.
#[test]
fn sybil_validators_get_no_say_in_governance() {
    let members: Vec<_> = (1..=3).map(id).collect();
    let sybils: Vec<_> = (10..50).map(id).collect();
    chain(&[members.clone(), sybils.clone()].concat()).execute_with(|| {
        members.iter().for_each(admit);
        sybils.iter().for_each(register);
        for sybil in &sybils {
            assert_eq!(Balances::reserved_balance(sybil), MinValidatorStake::get());
        }

        let next = pallet_governance::NextProposalId::<Runtime>::get();
        assert_eq!(Governance::electorate(next).len(), members.len());
        assert_noop!(
            Governance::propose(signed(&sybils[0]), Box::new(remark())),
            pallet_governance::Error::<Runtime>::NotAdmitted
        );
        let proposal = propose(&members[0], &[], remark());
        for sybil in &sybils {
            assert_noop!(
                Governance::vote(signed(sybil), proposal, true),
                pallet_governance::Error::<Runtime>::NotAdmitted
            );
            for origin in [signed(&sybils[0]), RuntimeOrigin::root()] {
                assert_noop!(
                    Governance::admit_validator(origin, sybil.clone()),
                    frame::deps::sp_runtime::traits::BadOrigin
                );
            }
        }
        // Two of three members still carry it, among 43 validators.
        for member in &members[..2] {
            assert_ok!(Governance::vote(signed(member), proposal, true));
        }
        assert!(approved_at(proposal).is_some());
    });
}

/// Collusion. Four of a committee's five validators agree a score with the
/// provider they rate.
///
/// Must hold: the fifth can contest it, which withdraws the score at once; the
/// colluders cannot rule on it; and if two thirds of governance agree, every
/// colluder is slashed and the fifth is not.
///
/// Colluders holding most of a committee set its score (the accepted gap of
/// ADR-018). The remedy is lost when they hold every seat and the provider is
/// theirs, since nobody else may dispute, or when more than a third of the
/// members will not rule.
#[test]
fn a_colluding_committee_is_undone_by_one_honest_member() {
    let committee: Vec<_> = (1..=5).map(id).collect();
    let (colluders, honest) = (&committee[..4], &committee[4]);
    let members: Vec<_> = (61..=63).map(id).collect();
    let provider = id(50);
    let accounts = [&committee[..], &members, core::slice::from_ref(&provider)].concat();
    chain(&accounts).execute_with(|| {
        register_provider(&provider);
        committee.iter().for_each(register);

        start_round(1);
        let fair: Vec<_> = committee.iter().map(|v| (v.clone(), 2_000)).collect();
        submit(&provider, 1, &fair);
        close(&provider, 1, honest);
        assert_eq!(score(&provider), 2_000);

        // Round 2 has started, so later registrations are not on its committee.
        members.iter().for_each(admit);
        let mut agreed: Vec<_> = colluders.iter().map(|v| (v.clone(), 10_000)).collect();
        agreed.push((honest.clone(), 2_000));
        submit(&provider, 2, &agreed);
        close(&provider, 2, honest);
        assert_eq!(score(&provider), 10_000);

        assert_ok!(NetworkValidator::dispute_round(
            signed(honest),
            provider.clone(),
            2,
            DIMENSION
        ));
        assert_eq!(score(&provider), 2_000);
        assert_noop!(
            NetworkValidator::resolve_dispute(
                signed(&colluders[0]),
                provider.clone(),
                2,
                DIMENSION,
                false,
                None
            ),
            frame::deps::sp_runtime::traits::BadOrigin
        );

        execute(propose(&members[0], &members, upheld(&provider, 2)));
        assert_eq!(score(&provider), 2_000);
        // Every colluder pays, and the one who reported the ruled score does
        // not (ADR-018 Amendment 2).
        let slashed = MinValidatorStake::get() - ValidatorSlashAmount::get();
        assert!(colluders.iter().all(|v| stake(v) == slashed));
        assert_eq!(stake(honest), MinValidatorStake::get());
    });
}

/// A ruling waits out the timelock, and rounds go on meanwhile: once a newer
/// one has closed, its score stays (ADR-018 Amendment 3). The submitters of the
/// round are slashed all the same.
#[test]
fn a_ruling_leaves_the_score_of_a_round_closed_while_it_waited() {
    let committee: Vec<_> = (1..=5).map(id).collect();
    let members: Vec<_> = (61..=63).map(id).collect();
    let provider = id(50);
    let accounts = [&committee[..], &members, core::slice::from_ref(&provider)].concat();
    chain(&accounts).execute_with(|| {
        register_provider(&provider);
        committee.iter().for_each(register);
        start_round(1);
        members.iter().for_each(admit);
        let all = |seats: &[interface::AccountId], score| -> Vec<_> {
            seats.iter().map(|v| (v.clone(), score)).collect()
        };
        submit(&provider, 1, &all(&committee, 10_000));
        close(&provider, 1, &committee[0]);
        assert_ok!(NetworkValidator::dispute_round(
            signed(&provider),
            provider.clone(),
            1,
            DIMENSION
        ));
        let proposal = propose(&members[0], &members, upheld(&provider, 1));

        // The members are validators too, and may sit on this committee.
        let seats = NetworkValidator::committee(&provider, 2);
        submit(&provider, 2, &all(&seats, 7_000));
        close(&provider, 2, &committee[0]);
        assert_eq!(score(&provider), 7_000);

        execute(proposal);
        assert_eq!(score(&provider), 7_000);
        let slashed = MinValidatorStake::get() - ValidatorSlashAmount::get();
        assert!(committee.iter().all(|v| stake(v) == slashed));
    });
}

/// Bribery. A provider pays four of a committee's five validators, and they ask
/// to leave as soon as the round closes.
///
/// Must hold: a submitter cannot take its bond out while its round is
/// under dispute, even once unbonding has run, so the bribe is exposed to the
/// slash.
///
/// The hold applies to every submitter, however many were paid. The
/// slash needs two thirds of the members: with more than a third of them bought
/// too, or silent, the dispute lapses, the score returns and the bond is
/// released whole.
#[test]
fn a_bribed_validator_cannot_leave_with_its_bond_before_the_ruling() {
    for honest_members in [3, 1] {
        let committee: Vec<_> = (1..=5).map(id).collect();
        let (bribed, honest) = (&committee[..4], &committee[4]);
        let members: Vec<_> = (61..=63).map(id).collect();
        let provider = id(50);
        let accounts = [&committee[..], &members, core::slice::from_ref(&provider)].concat();
        chain(&accounts).execute_with(|| {
            register_provider(&provider);
            committee.iter().for_each(register);
            start_round(1);
            members.iter().for_each(admit);
            let mut paid: Vec<_> = bribed.iter().map(|v| (v.clone(), 10_000)).collect();
            paid.push((honest.clone(), 2_000));
            submit(&provider, 1, &paid);
            close(&provider, 1, honest);
            let counted = &bribed[0];
            assert_ok!(NetworkValidator::request_exit(signed(counted)));
            assert_ok!(NetworkValidator::dispute_round(
                signed(honest),
                provider.clone(),
                1,
                DIMENSION
            ));
            let disputed_at = System::block_number();
            let proposal = propose(
                &members[0],
                &members[..honest_members],
                upheld(&provider, 1),
            );

            System::set_block_number(disputed_at + ValidatorUnbondingPeriod::get());
            assert_noop!(
                NetworkValidator::withdraw_unbonded(signed(counted)),
                pallet_network_validator::Error::<Runtime>::StakeHeldByDispute
            );
            let funds = Balances::free_balance(counted) + Balances::reserved_balance(counted);

            let lost = if honest_members == 3 {
                execute(proposal);
                assert_eq!(score(&provider), 2_000);
                ValidatorSlashAmount::get()
            } else {
                // One approval of three: nothing to execute.
                assert_eq!(approved_at(proposal), None);
                System::set_block_number(disputed_at + ValidatorDisputeResolutionPeriod::get());
                assert_ok!(NetworkValidator::expire_dispute(
                    signed(honest),
                    provider.clone(),
                    1,
                    DIMENSION
                ));
                assert_eq!(score(&provider), 10_000);
                0
            };
            assert_ok!(NetworkValidator::withdraw_unbonded(signed(counted)));
            assert_eq!(Balances::free_balance(counted), funds - lost);
        });
    }
}

/// Key compromise. A thief holds the key of one of three members.
///
/// Must hold: an owner who rotates first leaves the thief with nothing. A thief
/// who rotates first locks the owner out (a limit ADR-049 Amendment 6 states),
/// but cannot pass anything alone. Once the other members suspend the identity,
/// its standing approvals no longer count, and it has no say in governance and
/// does no ratings work.
///
/// The others can suspend while the thief holds at most a third of the members'
/// keys. Above a third, nothing passes without the thief; at two thirds the
/// thief governs.
#[test]
fn a_stolen_validator_key_decides_nothing() {
    let (stolen, victim) = key_pair(1);
    let (owners_new, owners_new_account) = key_pair(2);
    let (thiefs_new, thiefs_new_account) = key_pair(3);
    let others = [id(61), id(62)];
    let accounts = [victim.clone(), others[0].clone(), others[1].clone()];

    chain(&accounts).execute_with(|| {
        accounts.iter().for_each(admit);
        let rotation = rotate_call(&victim, &owners_new, &owners_new_account);
        assert_ok!(apply_signed(&stolen, rotation).unwrap());
        assert_eq!(
            apply_signed(&stolen, remark()),
            Err(custom(pallet_keys::ROTATED_IDENTITY))
        );
        assert_eq!(stake(&victim), MinValidatorStake::get());
        assert!(pallet_governance::Members::<Runtime>::contains_key(&victim));
    });

    chain(&accounts).execute_with(|| {
        accounts.iter().for_each(admit);
        let rotation = rotate_call(&victim, &thiefs_new, &thiefs_new_account);
        assert_ok!(apply_signed(&stolen, rotation).unwrap());
        let too_late = rotate_call(&victim, &owners_new, &owners_new_account);
        assert_eq!(
            apply_signed(&stolen, too_late),
            Err(custom(pallet_keys::ROTATED_IDENTITY))
        );
        let as_victim = |call: RuntimeCall| {
            Keys::act_as(signed(&thiefs_new_account), victim.clone(), Box::new(call))
        };

        // Alone: one approval of three.
        let admit_accomplice = RuntimeCall::Governance(pallet_governance::Call::admit_validator {
            validator: thiefs_new_account.clone(),
        });
        let alone = propose(&victim, core::slice::from_ref(&victim), admit_accomplice);
        assert_eq!(approved_at(alone), None);

        // One honest member is fooled into a second approval, and the others
        // suspend the identity before it can run.
        let fooled = propose(&victim, &[victim.clone(), others[0].clone()], remark());
        let suspension = RuntimeCall::NetworkValidator(pallet_network_validator::Call::suspend {
            validator: victim.clone(),
        });
        let suspension = propose(&others[0], &others, suspension);
        execute(suspension);
        assert_noop!(
            Governance::execute(signed(&id(200)), fooled, Weight::MAX),
            pallet_governance::Error::<Runtime>::ThresholdNoLongerMet
        );

        assert_eq!(
            pallet_network_validator::Validators::<Runtime>::get(&victim)
                .expect("registered")
                .status,
            ValidatorStatus::Suspended
        );
        let refused = |call: RuntimeCall| as_victim(call).expect_err("refused").error;
        for call in [
            RuntimeCall::Governance(pallet_governance::Call::propose {
                call: Box::new(remark()),
            }),
            RuntimeCall::Governance(pallet_governance::Call::vote {
                proposal_id: fooled,
                approve: true,
            }),
        ] {
            assert_eq!(
                refused(call),
                pallet_governance::Error::<Runtime>::NotActiveValidator.into()
            );
        }
        for call in [
            RuntimeCall::NetworkValidator(pallet_network_validator::Call::submit_evidence {
                provider: id(50),
                round: 0,
                dimension: DIMENSION,
                score_bps: 0,
                sample_count: 1,
                payload_hash: [0; 32],
            }),
            RuntimeCall::NetworkValidator(pallet_network_validator::Call::close_round {
                provider: id(50),
                round: 0,
                dimension: DIMENSION,
            }),
        ] {
            assert_eq!(
                refused(call),
                pallet_network_validator::Error::<Runtime>::NotAnActiveValidator.into()
            );
        }
    });
}

/// Governance capture. The attacker controls some of the members, for every
/// number it could hold, and votes its own Sybil in.
///
/// Must hold: below two thirds it carries nothing. Honest members carry a
/// proposal alone only while the attacker holds at most a third. A captured
/// vote still waits out the timelock in public, and whoever it admits cannot
/// vote on proposals already open.
///
/// From two thirds of the members the attacker governs: this is the accepted
/// gap of ADR-049, shown here and not prevented.
#[test]
fn governance_is_captured_from_two_thirds_and_no_less() {
    for members in [3_u8, 4, 6, 7] {
        for attackers in 1..=members {
            let everyone: Vec<_> = (1..=members).map(id).collect();
            let (captors, honest) = everyone.split_at(usize::from(attackers));
            let sybil = id(100);
            chain(&[everyone.clone(), vec![sybil.clone()]].concat()).execute_with(|| {
                everyone.iter().for_each(admit);
                register(&sybil);
                let admit_sybil =
                    RuntimeCall::Governance(pallet_governance::Call::admit_validator {
                        validator: sybil.clone(),
                    });

                let honest_passes = honest.first().is_some_and(|proposer| {
                    approved_at(propose(proposer, honest, remark())).is_some()
                });
                assert_eq!(honest_passes, 3 * attackers <= members);

                let older = propose(&captors[0], &[], remark());
                let capture = propose(&captors[0], captors, admit_sybil);
                let Some(executable_at) = approved_at(capture) else {
                    assert!(3 * u16::from(attackers) < 2 * u16::from(members));
                    return;
                };
                assert!(3 * u16::from(attackers) >= 2 * u16::from(members));
                assert_eq!(
                    executable_at,
                    System::block_number() + GovernanceExecutionDelay::get()
                );
                assert_noop!(
                    Governance::execute(signed(&id(200)), capture, Weight::MAX),
                    pallet_governance::Error::<Runtime>::TimelockActive
                );
                assert_noop!(
                    Governance::admit_validator(signed(&captors[0]), sybil.clone()),
                    frame::deps::sp_runtime::traits::BadOrigin
                );
                execute(capture);
                assert!(pallet_governance::Members::<Runtime>::contains_key(&sybil));
                assert!(!Governance::electorate(older).contains(&sybil));
            });
        }
    }
}

/// Evasion. A suspended validator asks to leave, takes its bond back and
/// registers again.
///
/// Must hold: leaving is never refused and costs nothing more, but the account
/// comes back suspended. It rates no provider, and only governance ends the
/// suspension.
///
/// The rule follows the account, not the person: a new account with a new bond
/// starts clean, as any newcomer does (ADR-018 Amendment 1).
#[test]
fn a_suspension_outlasts_leaving_and_returning() {
    let members: Vec<_> = (61..=63).map(id).collect();
    let target = id(1);
    chain(&[members.clone(), vec![target.clone()]].concat()).execute_with(|| {
        members.iter().for_each(admit);
        register(&target);
        let ruling =
            |call: pallet_network_validator::Call<Runtime>| RuntimeCall::NetworkValidator(call);
        let suspend = ruling(pallet_network_validator::Call::suspend {
            validator: target.clone(),
        });
        execute(propose(&members[0], &members, suspend));

        assert_ok!(NetworkValidator::request_exit(signed(&target)));
        System::set_block_number(System::block_number() + ValidatorUnbondingPeriod::get());
        assert_ok!(NetworkValidator::withdraw_unbonded(signed(&target)));
        assert_eq!(Balances::reserved_balance(&target), 0);

        register(&target);
        let status = || {
            pallet_network_validator::Validators::<Runtime>::get(&target)
                .expect("registered")
                .status
        };
        assert_eq!(status(), ValidatorStatus::Suspended);
        assert_noop!(
            NetworkValidator::submit_evidence(
                signed(&target),
                id(50),
                NetworkValidator::current_round().unwrap(),
                DIMENSION,
                5_000,
                10,
                [0; 32],
            ),
            pallet_network_validator::Error::<Runtime>::NotAnActiveValidator
        );
        assert_noop!(
            Governance::admit_validator(governance_origin(), target.clone()),
            pallet_governance::Error::<Runtime>::NotActiveValidator
        );

        let reinstate = ruling(pallet_network_validator::Call::reinstate {
            validator: target.clone(),
        });
        execute(propose(&members[0], &members, reinstate));
        assert_eq!(status(), ValidatorStatus::Active);
    });
}

/// Collusion with seats missing. Two of a committee's five validators agree a
/// score and two others are silent.
///
/// Must hold: the score stays where it was, or at the fifth's submission (ADR-011
/// Amendment 3); and two silent seats do not stop the other three.
#[test]
fn two_seats_do_not_set_a_score_when_others_are_silent() {
    let committee: Vec<_> = (1..=5).map(id).collect();
    let provider = id(50);
    let accounts = [&committee[..], core::slice::from_ref(&provider)].concat();
    let all = |seats: &[interface::AccountId], score: u16| -> Vec<_> {
        seats.iter().map(|v| (v.clone(), score)).collect()
    };
    // With seats missing, a round closes once it no longer takes evidence.
    let close_late = |round: u64| {
        start_round(round + 1);
        close_at(&provider, round, round + 2, &committee[2]);
    };
    chain(&accounts).execute_with(|| {
        register_provider(&provider);
        committee.iter().for_each(register);
        start_round(1);
        submit(&provider, 1, &all(&committee, 4_000));
        close(&provider, 1, &committee[4]);
        assert_eq!(score(&provider), 4_000);

        let split = [all(&committee[..2], 10_000), all(&committee[2..3], 4_000)].concat();
        submit(&provider, 2, &split);
        close_late(2);
        assert_eq!(score(&provider), 4_000);

        submit(&provider, 4, &all(&committee[2..], 2_000));
        close_late(4);
        assert_eq!(score(&provider), 2_000);
    });
}
