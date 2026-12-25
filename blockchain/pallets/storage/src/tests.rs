use crate::{
    self as pallet_storage, commitments::*, Buckets, Commitments, Days, Error, Event, HoldReason,
    HolderSource, Nodes, Proposals, RoundSource, SpanRanges, Spans,
};
use frame_support::{
    assert_noop, assert_ok, derive_impl, parameter_types,
    traits::{fungible::InspectHold, ConstU32, ConstU64},
    BoundedVec,
};
use sp_runtime::{traits::BadOrigin, BuildStorage};

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        BucketStorage: pallet_storage,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountData = pallet_balances::AccountData<u64>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type ExistentialDeposit = ConstU64<1>;
    type AccountStore = System;
}

parameter_types! {
    pub static Deposit: u64 = 10;
}

/// Accounts 100 to 199 are providers in good standing.
pub struct Providers;
impl HolderSource<u64> for Providers {
    fn may_hold(who: &u64) -> bool {
        (100..200).contains(who)
    }
}

parameter_types! {
    pub static SpanDeposit: u64 = 1;
    pub static CurrentRound: u64 = 0;
    pub static Seed: Option<[u8; 32]> = Some([0; 32]);
}

pub struct Rounds;
impl RoundSource for Rounds {
    fn current_round() -> u64 {
        CurrentRound::get()
    }
    /// The same for every window, and only for their first rounds.
    fn seed(round: u64) -> Option<[u8; 32]> {
        assert!(round.is_multiple_of(WINDOW_ROUNDS));
        Seed::get()
    }
}

impl pallet_storage::Config for Test {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type BucketDeposit = Deposit;
    type Holders = Providers;
    type CommitmentDeposit = Deposit;
    type SpanDeposit = SpanDeposit;
    type ProposalLifetime = ConstU64<LIFETIME>;
    type RetentionDays = ConstU64<RETENTION>;
    type MaxCommitmentsPerNode = ConstU32<2>;
    type Rounds = Rounds;
    type WeightInfo = ();
}

const TENANT: u64 = 1;
const OTHER: u64 = 2;
const BUCKET: [u8; 32] = [7; 32];
/// Blocks a proposal lives, and days a day record is kept.
const LIFETIME: u64 = 50;
const RETENTION: u64 = 2;

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(TENANT, 100), (OTHER, 100), (3, 5)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    let mut ext = sp_io::TestExternalities::new(storage);
    ext.execute_with(|| {
        System::set_block_number(1);
        Deposit::set(10);
        SpanDeposit::set(1);
        CurrentRound::set(0);
        Seed::set(Some([0; 32]));
    });
    ext
}

fn holders(accounts: &[u64]) -> BoundedVec<u64, ConstU32<3>> {
    accounts.to_vec().try_into().expect("at most three")
}

fn publish(who: u64, sequence: u64, blob: u8) -> frame_support::dispatch::DispatchResult {
    BucketStorage::set_manifest(
        RuntimeOrigin::signed(who),
        BUCKET,
        sequence,
        [blob; 16],
        [blob; 32],
        holders(&[100, 101, 102]),
    )
}

fn held(who: u64) -> u64 {
    Balances::balance_on_hold(&HoldReason::BucketDeposit.into(), &who)
}

#[test]
fn a_publication_records_the_pointer_and_holds_the_deposit_once() {
    new_test_ext().execute_with(|| {
        assert_ok!(publish(TENANT, 1, 1));
        System::set_block_number(5);
        assert_ok!(publish(TENANT, 2, 2));

        let pointer = Buckets::<Test>::get(TENANT, BUCKET).expect("recorded");
        assert_eq!(pointer.sequence, 2);
        assert_eq!(pointer.manifest_id, [2; 16]);
        assert_eq!(pointer.blob_id, [2; 32]);
        assert_eq!(pointer.holders.to_vec(), vec![100, 101, 102]);
        assert_eq!(pointer.updated_at, 5);
        assert_eq!(held(TENANT), 10);
        System::assert_last_event(
            Event::ManifestSet {
                tenant: TENANT,
                bucket_id: BUCKET,
                sequence: 2,
            }
            .into(),
        );
    });
}

#[test]
fn replayed_manifest_pointer_rejected() {
    new_test_ext().execute_with(|| {
        assert_noop!(publish(TENANT, 0, 1), Error::<Test>::StaleSequence);
        assert_noop!(publish(TENANT, 2, 1), Error::<Test>::StaleSequence);
        assert_ok!(publish(TENANT, 1, 1));
        assert_ok!(publish(TENANT, 2, 2));
        // The older pointer, a second writer on the same base, and a jump.
        assert_noop!(publish(TENANT, 1, 1), Error::<Test>::StaleSequence);
        assert_noop!(publish(TENANT, 2, 3), Error::<Test>::StaleSequence);
        assert_noop!(publish(TENANT, 4, 3), Error::<Test>::StaleSequence);
    });
}

#[test]
fn an_account_only_writes_its_own_buckets() {
    new_test_ext().execute_with(|| {
        assert_ok!(publish(TENANT, 1, 1));
        // The same bucket id under another account is another bucket.
        assert_ok!(publish(OTHER, 1, 9));
        assert_eq!(
            Buckets::<Test>::get(TENANT, BUCKET).unwrap().blob_id,
            [1; 32]
        );
        assert_noop!(
            BucketStorage::remove_bucket(RuntimeOrigin::signed(3), BUCKET),
            Error::<Test>::NoSuchBucket
        );
        assert_noop!(
            BucketStorage::remove_bucket(RuntimeOrigin::root(), BUCKET),
            BadOrigin
        );
        assert_noop!(
            BucketStorage::set_manifest(
                RuntimeOrigin::none(),
                BUCKET,
                2,
                [0; 16],
                [0; 32],
                holders(&[100, 101]),
            ),
            BadOrigin
        );
    });
}

#[test]
fn invalid_holders_are_refused() {
    new_test_ext().execute_with(|| {
        let set = |accounts: &[u64]| {
            BucketStorage::set_manifest(
                RuntimeOrigin::signed(TENANT),
                BUCKET,
                1,
                [0; 16],
                [0; 32],
                holders(accounts),
            )
        };
        assert_noop!(set(&[]), Error::<Test>::TooFewHolders);
        assert_noop!(set(&[100]), Error::<Test>::TooFewHolders);
        assert_noop!(set(&[100, 100]), Error::<Test>::DuplicateHolder);
        assert_noop!(set(&[100, 101, 100]), Error::<Test>::DuplicateHolder);
        assert_noop!(set(&[100, 5]), Error::<Test>::InvalidHolder);
        assert_ok!(set(&[100, 101]));
    });
}

#[test]
fn removal_releases_exactly_what_was_held() {
    new_test_ext().execute_with(|| {
        assert_ok!(publish(TENANT, 1, 1));
        // A later runtime raises the deposit: the old record keeps its own.
        Deposit::set(30);
        assert_ok!(BucketStorage::set_manifest(
            RuntimeOrigin::signed(TENANT),
            [8; 32],
            1,
            [0; 16],
            [0; 32],
            holders(&[100, 101]),
        ));
        assert_eq!(held(TENANT), 40);
        assert_ok!(BucketStorage::remove_bucket(
            RuntimeOrigin::signed(TENANT),
            BUCKET
        ));
        assert_eq!(held(TENANT), 30);
        assert!(Buckets::<Test>::get(TENANT, BUCKET).is_none());
        // The sequence restarts for a removed bucket (ADR-074, threat model).
        assert_ok!(publish(TENANT, 1, 2));
    });
}

#[test]
fn an_account_that_cannot_pay_the_deposit_publishes_nothing() {
    new_test_ext().execute_with(|| {
        assert!(publish(3, 1, 1).is_err());
        assert!(Buckets::<Test>::get(3, BUCKET).is_none());
        assert_eq!(held(3), 0);
    });
}

// ---------------------------------------------------------------------
// Commitments and challenge windows (ADR-080).
// ---------------------------------------------------------------------

const NODE: u64 = 100;

fn at_window(window: u64) {
    CurrentRound::set(first_round(window) + 1);
}

fn proposes(tenant: u64, node: u64, sequence: u64) -> frame_support::dispatch::DispatchResult {
    BucketStorage::propose_commitment(
        RuntimeOrigin::signed(tenant),
        node,
        sequence,
        [sequence as u8; 32],
        sequence * 100,
    )
}

fn accepts(node: u64, tenant: u64, sequence: u64) -> frame_support::dispatch::DispatchResult {
    BucketStorage::accept_commitment(
        RuntimeOrigin::signed(node),
        tenant,
        sequence,
        [sequence as u8; 32],
        sequence * 100,
    )
}

fn commits(tenant: u64, sequence: u64) {
    assert_ok!(proposes(tenant, NODE, sequence));
    assert_ok!(accepts(NODE, tenant, sequence));
}

fn ends(who: u64, tenant: u64) -> frame_support::dispatch::DispatchResult {
    BucketStorage::end_commitment(RuntimeOrigin::signed(who), NODE, tenant)
}

fn clears(tenant: u64) -> frame_support::dispatch::DispatchResult {
    BucketStorage::clear_commitment(RuntimeOrigin::signed(3), NODE, tenant)
}

fn committed(who: u64) -> u64 {
    Balances::balance_on_hold(&HoldReason::CommitmentDeposit.into(), &who)
}

/// The sequence of the terms in force between TENANT and NODE, read the way
/// the record's documentation says.
fn in_force(window: u64) -> Option<u64> {
    let commitment = Commitments::<Test>::get(NODE, TENANT)?;
    if commitment.ending.is_some_and(|ending| ending <= window) {
        return None;
    }
    [Some(commitment.current), commitment.previous]
        .into_iter()
        .flatten()
        .find(|terms| terms.from_window <= window)
        .map(|terms| terms.sequence)
}

#[test]
fn a_node_answers_only_for_what_it_accepted() {
    new_test_ext().execute_with(|| {
        at_window(5);
        assert_noop!(proposes(TENANT, 50, 1), Error::<Test>::InvalidNode);
        assert_noop!(
            BucketStorage::propose_commitment(RuntimeOrigin::signed(TENANT), NODE, 1, [1; 32], 0),
            Error::<Test>::EmptyCommitment
        );
        assert_noop!(proposes(TENANT, NODE, 2), Error::<Test>::StaleSequence);
        assert_ok!(proposes(TENANT, NODE, 1));
        assert_eq!(committed(TENANT), 12);
        assert!(!Commitments::<Test>::contains_key(NODE, TENANT));
        assert_eq!(Nodes::<Test>::get(NODE), NodeCommitments::default());

        // The node names all it checked; another proposal is not accepted.
        for (sequence, root, leaf_count) in
            [(2, [1; 32], 100), (1, [2; 32], 100), (1, [1; 32], 101)]
        {
            assert_noop!(
                BucketStorage::accept_commitment(
                    RuntimeOrigin::signed(NODE),
                    TENANT,
                    sequence,
                    root,
                    leaf_count
                ),
                Error::<Test>::ProposalChanged
            );
        }
        assert_noop!(accepts(101, TENANT, 1), Error::<Test>::NoSuchProposal);
        assert_noop!(accepts(50, TENANT, 1), Error::<Test>::InvalidNode);

        assert_ok!(accepts(NODE, TENANT, 1));
        assert!(!Proposals::<Test>::contains_key(NODE, TENANT));
        assert_eq!((in_force(5), in_force(6)), (None, Some(1)));
        assert_eq!(committed(TENANT), 12);
        System::assert_last_event(
            Event::CommitmentAccepted {
                tenant: TENANT,
                node: NODE,
                sequence: 1,
                from_window: 6,
            }
            .into(),
        );
        assert_noop!(accepts(NODE, TENANT, 1), Error::<Test>::NoSuchProposal);
    });
}

#[test]
fn a_replaced_commitment_stays_in_force_until_its_window_ends() {
    new_test_ext().execute_with(|| {
        at_window(5);
        commits(TENANT, 1);
        at_window(8);
        assert_noop!(proposes(TENANT, NODE, 1), Error::<Test>::StaleSequence);
        commits(TENANT, 2);
        assert_eq!((in_force(8), in_force(9)), (Some(1), Some(2)));
        // Replaced again before it applied: the first stays until window 9.
        commits(TENANT, 3);
        assert_eq!((in_force(8), in_force(9)), (Some(1), Some(3)));
        at_window(9);
        commits(TENANT, 4);
        assert_eq!((in_force(9), in_force(10)), (Some(3), Some(4)));
        assert_eq!(Nodes::<Test>::get(NODE).stored, 1);
    });
}

#[test]
fn either_side_ends_a_commitment_from_the_next_window() {
    for who in [TENANT, NODE] {
        new_test_ext().execute_with(|| {
            at_window(5);
            assert_noop!(ends(who, TENANT), Error::<Test>::NoSuchCommitment);
            commits(TENANT, 1);
            at_window(7);
            assert_noop!(ends(OTHER, TENANT), BadOrigin);
            assert_noop!(clears(TENANT), Error::<Test>::StillInForce);
            assert_ok!(ends(who, TENANT));
            assert_noop!(ends(who, TENANT), Error::<Test>::AlreadyEnded);
            assert_eq!((in_force(7), in_force(8)), (Some(1), None));
            assert!(Nodes::<Test>::get(NODE).in_force(7));
            assert!(!Nodes::<Test>::get(NODE).in_force(8));
            assert_noop!(clears(TENANT), Error::<Test>::StillInForce);
            assert_eq!(committed(TENANT), 12);

            at_window(8);
            assert_ok!(clears(TENANT));
            // Its two spans stay, each with its deposit.
            assert_eq!(committed(TENANT), 2);
            assert!(!Commitments::<Test>::contains_key(NODE, TENANT));
            // The window that just ended can still be closed and counted.
            assert!(Nodes::<Test>::get(NODE).in_force(7));
            assert_eq!(Nodes::<Test>::get(NODE).stored, 0);
            assert_noop!(clears(TENANT), Error::<Test>::NoSuchCommitment);
        });
    }
}

#[test]
fn an_ended_commitment_can_be_taken_up_again() {
    // In the window it was ended in: nothing is interrupted.
    new_test_ext().execute_with(|| {
        at_window(5);
        commits(TENANT, 1);
        at_window(7);
        assert_ok!(ends(TENANT, TENANT));
        commits(TENANT, 2);
        assert_eq!((in_force(7), in_force(8)), (Some(1), Some(2)));
        let node = Nodes::<Test>::get(NODE);
        assert_eq!((node.stored, node.active, node.since), (1, 1, Some(6)));
    });
    // Later: the terms before the gap do not come back.
    new_test_ext().execute_with(|| {
        at_window(5);
        commits(TENANT, 1);
        at_window(7);
        assert_ok!(ends(TENANT, TENANT));
        at_window(9);
        commits(TENANT, 2);
        assert_eq!((in_force(9), in_force(10)), (None, Some(2)));
        let node = Nodes::<Test>::get(NODE);
        assert_eq!((node.stored, node.active), (1, 1));
        assert_eq!((node.since, node.before), (Some(10), Some((6, 8))));
    });
}

/// What the pair's stored records say they hold.
fn recorded() -> u64 {
    let proposal = Proposals::<Test>::get(NODE, TENANT)
        .map_or(0, |found| found.deposit.record + 2 * found.deposit.span);
    let commitment =
        Commitments::<Test>::get(NODE, TENANT).map_or(0, |found| found.deposit + found.end_deposit);
    let spans: u64 = Spans::<Test>::iter_prefix_values((NODE, TENANT))
        .map(|span| span.deposit)
        .sum();
    proposal + commitment + spans
}

fn prunes(tenant: u64) -> frame_support::dispatch::DispatchResult {
    BucketStorage::prune_spans(RuntimeOrigin::signed(3), NODE, tenant)
        .map(|_| ())
        .map_err(|failed| failed.error)
}

#[test]
fn a_proposal_goes_back_whole_to_its_tenant() {
    new_test_ext().execute_with(|| {
        let withdraw = |who| BucketStorage::withdraw_proposal(RuntimeOrigin::signed(who), NODE);
        let reject = |who| BucketStorage::reject_proposal(RuntimeOrigin::signed(who), TENANT);
        let expire =
            || BucketStorage::remove_expired_proposal(RuntimeOrigin::signed(3), NODE, TENANT);
        assert_noop!(withdraw(TENANT), Error::<Test>::NoSuchProposal);
        assert_noop!(reject(NODE), Error::<Test>::NoSuchProposal);
        assert_noop!(expire(), Error::<Test>::NoSuchProposal);

        assert_ok!(proposes(TENANT, NODE, 1));
        // Replaced: the same deposit, whatever a new one would hold.
        Deposit::set(20);
        assert_ok!(proposes(TENANT, NODE, 1));
        assert_eq!(committed(TENANT), 12);
        assert_noop!(withdraw(OTHER), Error::<Test>::NoSuchProposal);
        assert_noop!(reject(101), Error::<Test>::NoSuchProposal);
        assert_ok!(withdraw(TENANT));
        assert_eq!(committed(TENANT), 0);

        assert_ok!(proposes(TENANT, NODE, 1));
        assert_eq!(committed(TENANT), 22);
        assert_ok!(reject(NODE));
        assert_eq!(committed(TENANT), 0);

        assert_ok!(proposes(TENANT, NODE, 1));
        System::set_block_number(LIFETIME);
        assert_noop!(expire(), Error::<Test>::ProposalNotExpired);
        System::set_block_number(LIFETIME + 1);
        assert_noop!(accepts(NODE, TENANT, 1), Error::<Test>::ProposalExpired);
        assert_ok!(expire());
        assert_eq!(committed(TENANT), 0);
        assert_eq!(Balances::free_balance(TENANT), 100);

        // No deposit, no proposal.
        assert!(proposes(3, NODE, 1).is_err());
        assert!(!Proposals::<Test>::contains_key(NODE, 3));
    });
}

#[test]
fn the_history_keeps_each_size_until_no_kept_day_needs_it() {
    new_test_ext().execute_with(|| {
        let sizes = || {
            let mut spans: Vec<_> = Spans::<Test>::iter_prefix((NODE, TENANT)).collect();
            spans.sort_by_key(|(index, _)| *index);
            spans
                .into_iter()
                .map(|(index, span)| (index, span.from_window, span.leaf_count))
                .collect::<Vec<_>>()
        };
        at_window(0);
        assert_noop!(prunes(TENANT), Error::<Test>::NothingToRemove);
        commits(TENANT, 1);
        at_window(1);
        // Another root of the same size writes nothing.
        assert_ok!(BucketStorage::propose_commitment(
            RuntimeOrigin::signed(TENANT),
            NODE,
            2,
            [9; 32],
            100
        ));
        assert_ok!(BucketStorage::accept_commitment(
            RuntimeOrigin::signed(NODE),
            TENANT,
            2,
            [9; 32],
            100
        ));
        assert_eq!(sizes(), [(0, 1, 100)]);
        // Two changes in one window leave one entry.
        at_window(4);
        commits(TENANT, 3);
        commits(TENANT, 4);
        assert_eq!(sizes(), [(0, 1, 100), (1, 5, 400)]);
        at_window(6);
        assert_ok!(ends(NODE, TENANT));
        at_window(7);
        assert_ok!(clears(TENANT));
        assert_eq!(sizes(), [(0, 1, 100), (1, 5, 400), (2, 7, 0)]);
        assert_eq!(committed(TENANT), 3);

        // Day 0 is kept through day RETENTION, and so is all of it.
        let day = DAY_ROUNDS / WINDOW_ROUNDS;
        at_window((RETENTION + 1) * day - 1);
        assert_noop!(prunes(TENANT), Error::<Test>::NothingToRemove);
        at_window((RETENTION + 1) * day);
        assert_ok!(prunes(TENANT));
        assert_eq!(sizes(), []);
        assert!(!SpanRanges::<Test>::contains_key(NODE, TENANT));
        assert_eq!(committed(TENANT), 0);
        System::assert_last_event(
            Event::SpansPruned {
                tenant: TENANT,
                node: NODE,
                removed: 3,
            }
            .into(),
        );
    });
}

#[test]
fn the_size_in_force_is_never_pruned() {
    new_test_ext().execute_with(|| {
        at_window(0);
        commits(TENANT, 1);
        // One change per window, more of them than one call removes.
        for sequence in 2..=20 {
            at_window(sequence);
            commits(TENANT, sequence);
        }
        assert_eq!(committed(TENANT), 10 + 1 + 20);
        at_window(1_000);
        assert_ok!(prunes(TENANT));
        assert_eq!(
            SpanRanges::<Test>::get(NODE, TENANT).map(|range| (range.first, range.next)),
            Some((crate::MAX_PRUNED_SPANS, 20))
        );
        assert_ok!(prunes(TENANT));
        assert_noop!(prunes(TENANT), Error::<Test>::NothingToRemove);
        let last = Spans::<Test>::get((NODE, TENANT, 19)).expect("kept");
        assert_eq!((last.from_window, last.leaf_count), (21, 2_000));
        assert_eq!(committed(TENANT), 10 + 1 + 1);
    });
}

/// Long random runs of every call, against a plain model: the money held is
/// what the records say, the history answers for every kept window, and
/// nothing is left once all is over.
#[test]
fn any_order_of_calls_keeps_the_books_and_the_history() {
    for seed in 0..12_u64 {
        new_test_ext().execute_with(|| {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut random = |below: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % below
            };
            let mut window = 0;
            // The size in force in each window so far, and from the next on.
            let mut past = vec![0_u64];
            let mut next = 0_u64;
            let day = DAY_ROUNDS / WINDOW_ROUNDS;
            at_window(0);
            for _ in 0..250 {
                let tenant = RuntimeOrigin::signed(TENANT);
                match random(12) {
                    0..=2 => {
                        let sequence = match (
                            Commitments::<Test>::get(NODE, TENANT),
                            Proposals::<Test>::get(NODE, TENANT),
                        ) {
                            (Some(found), _) => found.current.sequence + 1,
                            (None, Some(found)) => found.sequence,
                            (None, None) => 1,
                        };
                        SpanDeposit::set(random(3));
                        Deposit::set(random(15));
                        assert_ok!(BucketStorage::propose_commitment(
                            tenant,
                            NODE,
                            sequence,
                            [1; 32],
                            random(3) + 1
                        ));
                    }
                    3..=5 => {
                        if let Some(found) = Proposals::<Test>::get(NODE, TENANT) {
                            assert_ok!(BucketStorage::accept_commitment(
                                RuntimeOrigin::signed(NODE),
                                TENANT,
                                found.sequence,
                                found.root_hash,
                                found.leaf_count
                            ));
                            next = found.leaf_count;
                        }
                    }
                    6 => {
                        let _ = BucketStorage::withdraw_proposal(tenant, NODE);
                    }
                    7 => {
                        if ends(NODE, TENANT).is_ok() {
                            next = 0;
                        }
                    }
                    8 => {
                        let _ = clears(TENANT);
                    }
                    9 => {
                        let _ = prunes(TENANT);
                    }
                    _ => {
                        let steps = [1, 1, 1, 2, 60][random(5) as usize];
                        for _ in 0..steps {
                            window += 1;
                            past.push(next);
                        }
                        at_window(window);
                    }
                }

                assert_eq!(committed(TENANT), recorded(), "seed {seed}");
                let node = Nodes::<Test>::get(NODE);
                for asked in window.saturating_sub(1)..=window {
                    assert_eq!(node.in_force(asked), past[asked as usize] > 0);
                }
                let commitment = Commitments::<Test>::get(NODE, TENANT);
                assert_eq!(in_force(window).is_some(), past[window as usize] > 0);
                assert_eq!(node.stored, u32::from(commitment.is_some()));
                let spans: Vec<_> = Spans::<Test>::iter_prefix_values((NODE, TENANT)).collect();
                let range = SpanRanges::<Test>::get(NODE, TENANT).unwrap_or_default();
                assert_eq!(spans.len() as u32, range.next - range.first);
                for asked in (window / day).saturating_sub(RETENTION) * day..=window {
                    let size = spans
                        .iter()
                        .filter(|span| span.from_window <= asked)
                        .max_by_key(|span| span.from_window)
                        .map_or(0, |span| span.leaf_count);
                    assert_eq!(size, past[asked as usize], "seed {seed}, window {asked}");
                }
            }

            let _ = BucketStorage::withdraw_proposal(RuntimeOrigin::signed(TENANT), NODE);
            let _ = ends(NODE, TENANT);
            at_window(window + 1);
            let _ = clears(TENANT);
            at_window(window + (RETENTION + 2) * day);
            while prunes(TENANT).is_ok() {}
            assert!(!SpanRanges::<Test>::contains_key(NODE, TENANT));
            assert_eq!((committed(TENANT), recorded()), (0, 0));
            assert_eq!(Balances::free_balance(TENANT), 100);
        });
    }
}

#[test]
fn a_node_has_a_bounded_number_of_commitments() {
    new_test_ext().execute_with(|| {
        Deposit::set(1);
        SpanDeposit::set(0);
        at_window(1);
        commits(TENANT, 1);
        commits(OTHER, 1);
        assert_ok!(proposes(3, NODE, 1));
        assert_noop!(accepts(NODE, 3, 1), Error::<Test>::TooManyCommitments);
        // A replacement takes no place, and an ended one keeps its own until
        // it is cleared.
        commits(TENANT, 2);
        assert_ok!(ends(NODE, TENANT));
        at_window(2);
        assert_noop!(accepts(NODE, 3, 1), Error::<Test>::TooManyCommitments);
        assert_ok!(clears(TENANT));
        assert_ok!(accepts(NODE, 3, 1));
    });
}

/// The record of a node against the plain answer, over every sequence of
/// starts and ends of two tenants across a few windows.
#[test]
fn a_nodes_runs_answer_for_this_window_and_the_last() {
    // Each window: what tenant A does, then B: 0 nothing, 1 toggles, 2 twice.
    const WINDOWS: u32 = 5;
    for plan in 0..9_u32.pow(WINDOWS) {
        let mut record = NodeCommitments::default();
        let mut active = [false; 2];
        let mut history = Vec::new();
        for window in 0..u64::from(WINDOWS) {
            history.push(active.iter().any(|on| *on));
            let step = plan / 9_u32.pow(window as u32) % 9;
            for (tenant, toggles) in [(0, step % 3), (1, step / 3)] {
                for _ in 0..toggles {
                    active[tenant] = !active[tenant];
                    if active[tenant] {
                        record.start(window + 1);
                    } else {
                        record.end(window + 1);
                    }
                }
            }
            for asked in window.saturating_sub(1)..=window {
                assert_eq!(
                    record.in_force(asked),
                    history[asked as usize],
                    "plan {plan}, window {asked} asked in {window}"
                );
            }
        }
    }
}

/// Pinned so that validators and nodes can check their own computation.
#[test]
fn the_challenge_draw_is_the_documented_hash() {
    let node = [0x11_u8; 32];
    let seed = [0x22_u8; 32];
    let mut input = b"openinfra-storage-window-v1".to_vec();
    input.extend(node);
    input.extend(7_u64.to_le_bytes());
    input.extend(seed);
    let hash = sp_io::hashing::blake2_256(&input);
    let head = u64::from_le_bytes(hash[..8].try_into().unwrap());
    assert_eq!(is_drawn(&node, 7, &seed), head % 12 == 0);

    let drawn: Vec<u64> = (0..100).filter(|w| is_drawn(&node, *w, &seed)).collect();
    assert_eq!(drawn, [4, 8, 37, 57, 80]);
    // One window in 12, over enough of them to tell.
    let many = (0..12_000).filter(|w| is_drawn(&node, *w, &seed)).count();
    assert!((900..1_100).contains(&many), "{many}");
}

/// The first window from `from` on in which NODE is drawn.
fn drawn_window(from: u64) -> u64 {
    (from..)
        .find(|window| is_drawn(&NODE, *window, &[0; 32]))
        .unwrap()
}

#[test]
fn a_day_says_what_each_challenge_round_came_to() {
    new_test_ext().execute_with(|| {
        at_window(0);
        commits(TENANT, 1);
        let window = drawn_window(1);
        let round = first_round(window);
        at_window(window);
        let results = |round| {
            let day = Days::<Test>::get(NODE, day_of(round)).unwrap_or_default();
            (day.has_passed(round), day.has_failed(round))
        };

        for (score, submissions, expected) in [
            (5_001, 4, (true, false)),
            (4_999, 5, (false, true)),
            // Exactly half, or too few answers: neither.
            (5_000, 5, (false, false)),
            (0, 3, (false, false)),
            (10_000, 3, (false, false)),
        ] {
            Days::<Test>::remove(NODE, day_of(round));
            BucketStorage::round_closed(&NODE, round, score, submissions);
            assert_eq!(results(round), expected, "{score} from {submissions}");
            assert!(!BucketStorage::is_ordinary_round(&NODE, round + 2));
            assert!(BucketStorage::is_ordinary_round(&NODE, round + 3));
            assert!(BucketStorage::is_ordinary_round(&101, round));
        }

        BucketStorage::round_closed(&NODE, round, 10_000, 5);
        BucketStorage::round_closed(&NODE, round + 1, 0, 5);
        for (round, before) in [(round, (true, false)), (round + 1, (false, true))] {
            let disputed = || {
                Days::<Test>::get(NODE, day_of(round))
                    .unwrap()
                    .is_disputed(round)
            };
            for (overturned, corrected, expected) in [
                (false, None, before),
                (false, Some(5_000), before),
                (true, Some(5_001), (true, false)),
                (true, Some(4_999), (false, true)),
                (true, Some(5_000), (false, false)),
                (true, Some(0), (false, true)),
                (true, None, (false, false)),
            ] {
                let before = results(round);
                BucketStorage::round_disputed(&NODE, round);
                assert!(disputed());
                assert_eq!(results(round), before);
                BucketStorage::round_settled(&NODE, round, overturned, corrected);
                assert!(!disputed());
                assert_eq!(results(round), expected);
            }
            assert!(!BucketStorage::is_ordinary_round(&NODE, round));
        }
        // A dispute about a round that challenged nobody leaves no trace.
        let stored = Days::<Test>::get(NODE, day_of(round));
        BucketStorage::round_disputed(&NODE, round + 3);
        BucketStorage::round_disputed(&101, round);
        assert_eq!(Days::<Test>::get(NODE, day_of(round)), stored);
        assert_eq!(Days::<Test>::iter().count(), 1);
    });
}

#[test]
fn a_day_can_be_removed_once_it_is_no_longer_kept() {
    new_test_ext().execute_with(|| {
        at_window(0);
        commits(TENANT, 1);
        let round = first_round(drawn_window(1));
        CurrentRound::set(round);
        BucketStorage::round_closed(&NODE, round, 0, 5);
        let day = day_of(round);
        let remove = |day| BucketStorage::remove_day(RuntimeOrigin::signed(3), NODE, day);
        CurrentRound::set((day + RETENTION + 1) * DAY_ROUNDS - 1);
        assert_noop!(remove(day), Error::<Test>::NothingToRemove);
        assert!(BucketStorage::is_ordinary_round(&NODE, round + 3));

        CurrentRound::set((day + RETENTION + 1) * DAY_ROUNDS);
        // From here on nobody can tell which rounds of the day were ordinary.
        assert!(!BucketStorage::is_ordinary_round(&NODE, round + 3));
        assert_noop!(remove(day + 1), Error::<Test>::NothingToRemove);
        assert_ok!(remove(day));
        assert_noop!(remove(day), Error::<Test>::NothingToRemove);
        assert!(!BucketStorage::is_ordinary_round(&NODE, round));
    });
}

#[test]
fn only_a_drawn_window_with_a_commitment_in_force_counts() {
    new_test_ext().execute_with(|| {
        let window = drawn_window(1);
        let round = first_round(window);
        let closes = |round| {
            BucketStorage::round_closed(&NODE, round, 0, 5);
            Days::<Test>::iter().count()
        };
        // Nothing accepted, or accepted during the window.
        at_window(window);
        assert_eq!(closes(round), 0);
        commits(TENANT, 1);
        assert_eq!(closes(round), 0);
        // A window that was not drawn, and one whose seed is gone.
        let other = (window + 1..)
            .find(|w| !is_drawn(&NODE, *w, &[0; 32]))
            .unwrap();
        at_window(other);
        assert_eq!(closes(first_round(other)), 0);
        let next = drawn_window(other + 1);
        at_window(next);
        Seed::set(None);
        assert_eq!(closes(first_round(next)), 0);
        // Ending it now does not step out of the window.
        Seed::set(Some([0; 32]));
        assert_ok!(ends(NODE, TENANT));
        at_window(next + 1);
        assert_ok!(clears(TENANT));
        assert_eq!(closes(first_round(next) + 2), 1);
    });
}

/// The places a reader of the record looks at.
#[test]
fn a_days_bits_are_where_the_record_says() {
    let mut day = DayRecord::default();
    let first = 5 * DAY_ROUNDS;
    day.close(first, 10_000, 4);
    day.close(first + 9, 0, 4);
    day.dispute(first + DAY_ROUNDS - 1);
    assert_eq!(
        (day.passed[0], day.failed[1], day.disputed[35]),
        (1, 2, 128)
    );
    assert_eq!(day.challenged[0], 0b1001);
    let encoded = codec::Encode::encode(&day);
    assert_eq!(encoded.len(), 120);
    assert_eq!(
        (encoded[0], encoded[37], encoded[107], encoded[108]),
        (1, 2, 128, 9)
    );

    let mut full = DayRecord::default();
    for round in first..first + DAY_ROUNDS {
        assert_eq!((day_of(round), window_of(round) / 96), (5, 5));
        full.close(round, 10_000, 5);
        full.dispute(round);
        assert!(full.has_passed(round) && full.is_challenged(round));
    }
    assert_eq!(full.passed, [0xff; 36]);
    assert_eq!(full.disputed, [0xff; 36]);
    assert_eq!(full.challenged, [0xff; 12]);
    assert_eq!(full.failed, [0; 36]);
}
