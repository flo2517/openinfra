#![cfg_attr(not(feature = "std"), no_std)]
//! The on-chain pointer to a tenant's sealed bucket manifest (ADR-074).
//!
//! A tenant keeps the list of a bucket's objects in a manifest that only it
//! can open, stored on storage nodes. This pallet records, per tenant account
//! and opaque bucket identifier, which manifest is the current one: a
//! sequence number, the manifest's identifiers and the provider accounts that
//! hold it. No name, size or endpoint goes on chain.
//!
//! The sequence only moves forward by one, so an older pointer cannot be
//! replayed over a newer one, and two publications from the same base cannot
//! both succeed.
//!
//! A removed bucket id must not be used again: a new record starts at sequence
//! 1. A client keeps the highest sequence it saw for a bucket.
//!
//! # Commitments (ADR-080)
//!
//! A tenant and a storage node agree on what the node holds for the tenant:
//! one Merkle root and a leaf count per pair. The tenant proposes and the node
//! accepts, so a node never answers for data it did not check. Validators
//! challenge a node in some windows of rounds; this pallet says which, and
//! keeps for each node and day which of those rounds passed and failed. Every
//! change of a commitment applies from the next window, so nobody can step out
//! of a challenge that has started.
//!
//! A commitment's sizes over time stay readable after it is gone ([`Spans`]),
//! until [`Config::RetentionDays`] have passed. The tenant's deposits cover
//! each record it causes for as long as that record is stored.

pub use commitments::{DayRecord, NodeCommitments};
pub use pallet::*;

pub mod commitments;

// The tests are of a release's clock: some look for a window that draws nobody,
// which `fast-challenges` has none of.
#[cfg(all(test, not(feature = "fast-challenges")))]
mod tests;

use frame_support::weights::Weight;

/// The most nodes a manifest pointer names (ADR-068 §6: three copies).
pub const MAX_HOLDERS: u32 = 3;
/// The fewest, which is the write quorum of ADR-068 §6.
pub const MIN_HOLDERS: u32 = 2;

/// The most spans one [`Pallet::prune_spans`] removes.
pub const MAX_PRUNED_SPANS: u32 = 16;

/// Whether an account is a provider that may be named as holding a manifest.
pub trait HolderSource<AccountId> {
    fn may_hold(who: &AccountId) -> bool;
}

/// The validators' rounds (ADR-047 §1).
pub trait RoundSource {
    fn current_round() -> u64;
    /// The seed drawn at the round's first block. `None` once it is pruned,
    /// and for a round that never had one.
    fn seed(round: u64) -> Option<[u8; 32]>;
}

pub trait WeightInfo {
    fn set_manifest() -> Weight;
    fn remove_bucket() -> Weight;
    fn propose_commitment() -> Weight;
    fn withdraw_proposal() -> Weight;
    fn accept_commitment() -> Weight;
    fn end_commitment() -> Weight;
    fn clear_commitment() -> Weight;
    /// For the number of spans removed.
    fn prune_spans(n: u32) -> Weight;
    fn remove_day() -> Weight;
}

impl WeightInfo for () {
    fn set_manifest() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove_bucket() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn propose_commitment() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn withdraw_proposal() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn accept_commitment() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn end_commitment() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn clear_commitment() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn prune_spans(_: u32) -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove_day() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::{commitments::*, *};
    use frame_support::{
        pallet_prelude::*,
        traits::{
            fungible::{Inspect, MutateHold},
            tokens::Precision,
        },
    };
    use frame_system::pallet_prelude::*;
    use sp_runtime::traits::{BadOrigin, Saturating, Zero};

    const STORAGE_VERSION: StorageVersion = StorageVersion::new(0);

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Inspect<<T as frame_system::Config>::AccountId>>::Balance;

    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The refundable deposit for one bucket's record (ADR-046 §3).
        #[codec(index = 0)]
        BucketDeposit,
        /// The refundable deposits for a tenant's proposal, commitment and
        /// spans with one node (ADR-080 §2).
        #[codec(index = 1)]
        CommitmentDeposit,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// The currency the bucket deposit is held in.
        type Currency: MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        type RuntimeHoldReason: From<HoldReason>;
        /// Held once per bucket, released by [`Pallet::remove_bucket`].
        #[pallet::constant]
        type BucketDeposit: Get<BalanceOf<Self>>;
        /// Which accounts may be named as manifest holders.
        type Holders: HolderSource<Self::AccountId>;
        /// Held from the tenant per node it commits data with, released when
        /// the record goes.
        #[pallet::constant]
        type CommitmentDeposit: Get<BalanceOf<Self>>;
        /// Held from the tenant per entry of [`Spans`], released when the
        /// entry is pruned.
        #[pallet::constant]
        type SpanDeposit: Get<BalanceOf<Self>>;
        /// Blocks a node has to accept a proposal.
        #[pallet::constant]
        type ProposalLifetime: Get<BlockNumberFor<Self>>;
        /// Days a day record is kept, and the spans that were in force on it.
        #[pallet::constant]
        type RetentionDays: Get<u64>;
        /// The most commitments stored for one node, which bounds what one
        /// challenge asks of it.
        #[pallet::constant]
        type MaxCommitmentsPerNode: Get<u32>;
        type Rounds: RoundSource;
        type WeightInfo: WeightInfo;
    }

    /// The current manifest of one bucket.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct BucketPointer<T: Config> {
        /// 1 for the first publication, then one more each time.
        pub sequence: u64,
        /// Selects the manifest's data key, which only the tenant can derive.
        pub manifest_id: [u8; 16],
        /// The content address of the sealed manifest on the nodes.
        pub blob_id: [u8; 32],
        /// The providers that hold it.
        pub holders: BoundedVec<T::AccountId, ConstU32<MAX_HOLDERS>>,
        pub updated_at: BlockNumberFor<T>,
        /// What was held for this record, so that removal releases exactly
        /// that even after [`Config::BucketDeposit`] changes.
        pub deposit: BalanceOf<T>,
    }

    /// (tenant account, bucket id) -> the bucket's current manifest.
    #[pallet::storage]
    pub type Buckets<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        [u8; 32],
        BucketPointer<T>,
        OptionQuery,
    >;

    /// What a proposal holds, whatever the pair already has: enough for all
    /// that its acceptance may store. Acceptance returns what it did not need.
    #[derive(
        Clone,
        Copy,
        Encode,
        Decode,
        DecodeWithMemTracking,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct ProposalDeposit<Balance> {
        pub record: Balance,
        /// Held twice: for the span an acceptance writes, and for the one that
        /// ends the commitment, so that the node can always end it.
        pub span: Balance,
    }

    /// What a tenant asks a node to accept.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct Proposal<Balance, BlockNumber> {
        pub sequence: u64,
        /// The Merkle sum tree over the blobs the node holds for the tenant.
        pub root_hash: [u8; 32],
        /// The tree's leaves, over all its blobs.
        pub leaf_count: u64,
        pub deposit: ProposalDeposit<Balance>,
        /// The first block at which it can no longer be accepted.
        pub expires_at: BlockNumber,
    }

    /// One accepted root, and the window it applies from.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct Terms {
        pub sequence: u64,
        pub root_hash: [u8; 32],
        pub leaf_count: u64,
        pub from_window: u64,
    }

    /// What a node holds for a tenant. The terms in force in a window are the
    /// newest whose `from_window` is not after it, unless `ending` is not
    /// after it either.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct Commitment<Balance, BlockNumber> {
        pub current: Terms,
        /// The terms `current` replaces, in force until its first window.
        pub previous: Option<Terms>,
        /// The first window in which nothing is in force any more.
        pub ending: Option<u64>,
        pub deposit: Balance,
        /// Held for the span that will end the commitment. Zero once it has.
        pub end_deposit: Balance,
        pub accepted_at: BlockNumber,
    }

    /// (node, tenant) -> the terms the tenant proposes.
    #[pallet::storage]
    pub type Proposals<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        T::AccountId,
        Proposal<BalanceOf<T>, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// (node, tenant) -> what the node accepted. At most
    /// [`Config::MaxCommitmentsPerNode`] entries per node.
    #[pallet::storage]
    pub type Commitments<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        T::AccountId,
        Commitment<BalanceOf<T>, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// Per node: its number of commitments and when they were in force.
    #[pallet::storage]
    pub type Nodes<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, NodeCommitments, ValueQuery>;

    /// Since when a tenant's commitment with a node has a size.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct Span<Balance> {
        /// In force from this window until the next span's.
        pub from_window: u64,
        /// Zero: nothing is committed from this window on.
        pub leaf_count: u64,
        pub deposit: Balance,
    }

    /// Which entries of [`Spans`] a pair has: `first` to `next - 1`.
    #[derive(
        Clone,
        Copy,
        Default,
        Encode,
        Decode,
        DecodeWithMemTracking,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct SpanRange {
        pub first: u32,
        pub next: u32,
    }

    /// (node, tenant) -> the pair's spans. Absent when it has none.
    #[pallet::storage]
    pub type SpanRanges<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        T::AccountId,
        SpanRange,
        OptionQuery,
    >;

    /// (node, tenant, index) -> the history of what the node held for the
    /// tenant, one entry per change of size. It outlives the commitment:
    /// [`Pallet::prune_spans`] removes what no kept day needs.
    #[pallet::storage]
    pub type Spans<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Twox64Concat, u32>,
        ),
        Span<BalanceOf<T>>,
        OptionQuery,
    >;

    /// (node, day) -> that day's challenge rounds. A day is [`DAY_ROUNDS`]
    /// rounds, whenever they are closed. Absent if the node was not
    /// challenged, or once removed after [`Config::RetentionDays`].
    #[pallet::storage]
    pub type Days<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Twox64Concat,
        u64,
        DayRecord,
        OptionQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        ManifestSet {
            tenant: T::AccountId,
            bucket_id: [u8; 32],
            sequence: u64,
        },
        BucketRemoved {
            tenant: T::AccountId,
            bucket_id: [u8; 32],
        },
        CommitmentProposed {
            tenant: T::AccountId,
            node: T::AccountId,
            sequence: u64,
        },
        /// Withdrawn by its tenant, refused by its node, or expired.
        ProposalRemoved {
            tenant: T::AccountId,
            node: T::AccountId,
        },
        CommitmentAccepted {
            tenant: T::AccountId,
            node: T::AccountId,
            sequence: u64,
            from_window: u64,
        },
        CommitmentEnded {
            tenant: T::AccountId,
            node: T::AccountId,
            from_window: u64,
        },
        CommitmentCleared {
            tenant: T::AccountId,
            node: T::AccountId,
        },
        SpansPruned {
            tenant: T::AccountId,
            node: T::AccountId,
            removed: u32,
        },
        DayRemoved {
            node: T::AccountId,
            day: u64,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// The sequence is not the next one: another publication came first,
        /// or an old one is being replayed.
        StaleSequence,
        /// Fewer than two holders were named.
        TooFewHolders,
        /// A holder is named twice.
        DuplicateHolder,
        /// A holder is not a provider in good standing.
        InvalidHolder,
        /// The tenant has no record of this bucket.
        NoSuchBucket,
        /// The node is not a provider in good standing.
        InvalidNode,
        /// A commitment covers at least one leaf.
        EmptyCommitment,
        /// The tenant has no proposal pending with this node.
        NoSuchProposal,
        /// The pending proposal is not the one the node accepts.
        ProposalChanged,
        /// The node already has as many commitments as it may.
        TooManyCommitments,
        /// The node holds no commitment for this tenant.
        NoSuchCommitment,
        /// The commitment was already ended.
        AlreadyEnded,
        /// The commitment is still in force.
        StillInForce,
        /// The proposal expired: it can only be removed or replaced.
        ProposalExpired,
        /// The proposal has not expired.
        ProposalNotExpired,
        /// Nothing the call could remove is old enough.
        NothingToRemove,
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        /// Test builds only: see [`FAST_CHALLENGES_KEY`].
        #[cfg(feature = "fast-challenges")]
        fn on_initialize(_: BlockNumberFor<T>) -> Weight {
            frame_support::storage::unhashed::put(FAST_CHALLENGES_KEY, &true);
            T::DbWeight::get().writes(1)
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Makes a manifest the current one of the caller's bucket. `sequence`
        /// must be 1 for a new bucket and the stored sequence plus one
        /// otherwise. A new bucket holds the deposit.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::set_manifest())]
        pub fn set_manifest(
            origin: OriginFor<T>,
            bucket_id: [u8; 32],
            sequence: u64,
            manifest_id: [u8; 16],
            blob_id: [u8; 32],
            holders: BoundedVec<T::AccountId, ConstU32<MAX_HOLDERS>>,
        ) -> DispatchResult {
            let tenant = ensure_signed(origin)?;
            ensure!(
                holders.len() >= MIN_HOLDERS as usize,
                Error::<T>::TooFewHolders
            );
            for (position, holder) in holders.iter().enumerate() {
                ensure!(
                    holders.iter().take(position).all(|other| other != holder),
                    Error::<T>::DuplicateHolder
                );
                ensure!(T::Holders::may_hold(holder), Error::<T>::InvalidHolder);
            }

            let stored = Buckets::<T>::get(&tenant, bucket_id);
            let previous = stored.as_ref().map_or(0, |pointer| pointer.sequence);
            ensure!(
                previous.checked_add(1) == Some(sequence),
                Error::<T>::StaleSequence
            );
            let deposit = match stored {
                Some(pointer) => pointer.deposit,
                None => {
                    let deposit = T::BucketDeposit::get();
                    T::Currency::hold(&HoldReason::BucketDeposit.into(), &tenant, deposit)?;
                    deposit
                }
            };

            Buckets::<T>::insert(
                &tenant,
                bucket_id,
                BucketPointer {
                    sequence,
                    manifest_id,
                    blob_id,
                    holders,
                    updated_at: frame_system::Pallet::<T>::block_number(),
                    deposit,
                },
            );
            Self::deposit_event(Event::ManifestSet {
                tenant,
                bucket_id,
                sequence,
            });
            Ok(())
        }

        /// Removes the caller's record of a bucket and releases its deposit.
        /// The blobs on the nodes are the tenant's to delete.
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::remove_bucket())]
        pub fn remove_bucket(origin: OriginFor<T>, bucket_id: [u8; 32]) -> DispatchResult {
            let tenant = ensure_signed(origin)?;
            let pointer = Buckets::<T>::take(&tenant, bucket_id).ok_or(Error::<T>::NoSuchBucket)?;
            T::Currency::release(
                &HoldReason::BucketDeposit.into(),
                &tenant,
                pointer.deposit,
                Precision::BestEffort,
            )?;
            Self::deposit_event(Event::BucketRemoved { tenant, bucket_id });
            Ok(())
        }

        /// Proposes what `node` holds for the caller. `sequence` is 1 for a
        /// new pair and the accepted one plus one otherwise. It replaces the
        /// pending proposal, if any, and takes over its deposits. The node has
        /// [`Config::ProposalLifetime`] to accept it.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::propose_commitment())]
        pub fn propose_commitment(
            origin: OriginFor<T>,
            node: T::AccountId,
            sequence: u64,
            root_hash: [u8; 32],
            leaf_count: u64,
        ) -> DispatchResult {
            let tenant = ensure_signed(origin)?;
            ensure!(leaf_count > 0, Error::<T>::EmptyCommitment);
            ensure!(T::Holders::may_hold(&node), Error::<T>::InvalidNode);

            let pending = Proposals::<T>::get(&node, &tenant);
            let next = match (Commitments::<T>::get(&node, &tenant), &pending) {
                (Some(commitment), _) => commitment.current.sequence.checked_add(1),
                // The commitment it followed may have been cleared since.
                (None, Some(proposal)) => Some(proposal.sequence),
                (None, None) => Some(1),
            };
            ensure!(next == Some(sequence), Error::<T>::StaleSequence);
            let deposit = match pending {
                Some(proposal) => proposal.deposit,
                None => {
                    let deposit = ProposalDeposit {
                        record: T::CommitmentDeposit::get(),
                        span: T::SpanDeposit::get(),
                    };
                    T::Currency::hold(
                        &HoldReason::CommitmentDeposit.into(),
                        &tenant,
                        Self::total(&deposit),
                    )?;
                    deposit
                }
            };
            let expires_at = frame_system::Pallet::<T>::block_number()
                .saturating_add(T::ProposalLifetime::get());
            Proposals::<T>::insert(
                &node,
                &tenant,
                Proposal {
                    sequence,
                    root_hash,
                    leaf_count,
                    deposit,
                    expires_at,
                },
            );
            Self::deposit_event(Event::CommitmentProposed {
                tenant,
                node,
                sequence,
            });
            Ok(())
        }

        /// Takes back the caller's pending proposal, and what it holds.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::withdraw_proposal())]
        pub fn withdraw_proposal(origin: OriginFor<T>, node: T::AccountId) -> DispatchResult {
            let tenant = ensure_signed(origin)?;
            Self::remove_proposal(node, tenant)
        }

        /// The calling node refuses a tenant's pending proposal. What it holds
        /// goes back to the tenant.
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::withdraw_proposal())]
        pub fn reject_proposal(origin: OriginFor<T>, tenant: T::AccountId) -> DispatchResult {
            let node = ensure_signed(origin)?;
            Self::remove_proposal(node, tenant)
        }

        /// Removes a proposal that expired. Anyone may call it; what it holds
        /// goes back to the tenant.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::withdraw_proposal())]
        pub fn remove_expired_proposal(
            origin: OriginFor<T>,
            node: T::AccountId,
            tenant: T::AccountId,
        ) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            let proposal = Proposals::<T>::get(&node, &tenant).ok_or(Error::<T>::NoSuchProposal)?;
            ensure!(Self::has_expired(&proposal), Error::<T>::ProposalNotExpired);
            Self::remove_proposal(node, tenant)
        }

        /// The calling node accepts a tenant's proposal, after checking the
        /// root and the number of leaves against its own disk. The three values
        /// must be the proposal's: a proposal replaced in the meantime is not
        /// accepted. Applies from the next window; until then the terms in
        /// force stay so.
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::accept_commitment())]
        pub fn accept_commitment(
            origin: OriginFor<T>,
            tenant: T::AccountId,
            sequence: u64,
            root_hash: [u8; 32],
            leaf_count: u64,
        ) -> DispatchResult {
            let node = ensure_signed(origin)?;
            ensure!(T::Holders::may_hold(&node), Error::<T>::InvalidNode);
            let proposal =
                Proposals::<T>::take(&node, &tenant).ok_or(Error::<T>::NoSuchProposal)?;
            ensure!(
                proposal.sequence == sequence
                    && proposal.root_hash == root_hash
                    && proposal.leaf_count == leaf_count,
                Error::<T>::ProposalChanged
            );
            ensure!(!Self::has_expired(&proposal), Error::<T>::ProposalExpired);

            let window = window_of(T::Rounds::current_round());
            let from_window = window.saturating_add(1);
            let current = Terms {
                sequence,
                root_hash,
                leaf_count,
                from_window,
            };
            let accepted_at = frame_system::Pallet::<T>::block_number();
            let ProposalDeposit { record, span } = proposal.deposit;
            let mut unused = Self::write_span(&node, &tenant, from_window, leaf_count, span);
            let mut counts = Nodes::<T>::get(&node);
            let commitment = match Commitments::<T>::get(&node, &tenant) {
                None => {
                    ensure!(
                        counts.stored < T::MaxCommitmentsPerNode::get(),
                        Error::<T>::TooManyCommitments
                    );
                    counts.stored = counts.stored.saturating_add(1);
                    counts.start(from_window);
                    Commitment {
                        current,
                        previous: None,
                        ending: None,
                        deposit: record,
                        end_deposit: span,
                        accepted_at,
                    }
                }
                Some(old) => {
                    unused = unused.saturating_add(record);
                    let end_deposit = if old.ending.is_some() {
                        counts.start(from_window);
                        span
                    } else {
                        unused = unused.saturating_add(span);
                        old.end_deposit
                    };
                    let previous = if old.ending.is_some_and(|ending| ending <= window) {
                        // Nothing is in force in this window.
                        None
                    } else if old.current.from_window > window {
                        // Replaced before it ever applied.
                        old.previous
                    } else {
                        Some(old.current)
                    };
                    Commitment {
                        current,
                        previous,
                        ending: None,
                        deposit: old.deposit,
                        end_deposit,
                        accepted_at,
                    }
                }
            };
            Self::release(&tenant, unused)?;
            Nodes::<T>::insert(&node, counts);
            Commitments::<T>::insert(&node, &tenant, commitment);
            Self::deposit_event(Event::CommitmentAccepted {
                tenant,
                node,
                sequence,
                from_window,
            });
            Ok(())
        }

        /// Ends a commitment from the next window on. Signed by its tenant or
        /// its node. The record and its deposit stay until
        /// [`Pallet::clear_commitment`].
        #[pallet::call_index(7)]
        #[pallet::weight(T::WeightInfo::end_commitment())]
        pub fn end_commitment(
            origin: OriginFor<T>,
            node: T::AccountId,
            tenant: T::AccountId,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(who == node || who == tenant, BadOrigin);
            let from_window = window_of(T::Rounds::current_round()).saturating_add(1);
            let mut commitment =
                Commitments::<T>::get(&node, &tenant).ok_or(Error::<T>::NoSuchCommitment)?;
            ensure!(commitment.ending.is_none(), Error::<T>::AlreadyEnded);
            commitment.ending = Some(from_window);
            let unused = Self::write_span(&node, &tenant, from_window, 0, commitment.end_deposit);
            commitment.end_deposit = Zero::zero();
            Commitments::<T>::insert(&node, &tenant, commitment);
            Self::release(&tenant, unused)?;
            Nodes::<T>::mutate(&node, |counts| counts.end(from_window));
            Self::deposit_event(Event::CommitmentEnded {
                tenant,
                node,
                from_window,
            });
            Ok(())
        }

        /// Removes a commitment that is no longer in force and returns its
        /// deposit to the tenant. Anyone may call it.
        #[pallet::call_index(8)]
        #[pallet::weight(T::WeightInfo::clear_commitment())]
        pub fn clear_commitment(
            origin: OriginFor<T>,
            node: T::AccountId,
            tenant: T::AccountId,
        ) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            let commitment =
                Commitments::<T>::take(&node, &tenant).ok_or(Error::<T>::NoSuchCommitment)?;
            let window = window_of(T::Rounds::current_round());
            ensure!(
                commitment.ending.is_some_and(|ending| ending <= window),
                Error::<T>::StillInForce
            );
            Nodes::<T>::mutate(&node, |counts| {
                counts.stored = counts.stored.saturating_sub(1);
            });
            Self::release(&tenant, commitment.deposit)?;
            Self::deposit_event(Event::CommitmentCleared { tenant, node });
            Ok(())
        }

        /// Removes a pair's oldest spans, up to [`MAX_PRUNED_SPANS`], as long
        /// as no kept day needs them, and returns their deposits to the tenant.
        /// The size in force is never removed. Anyone may call it.
        #[pallet::call_index(9)]
        #[pallet::weight(T::WeightInfo::prune_spans(MAX_PRUNED_SPANS))]
        pub fn prune_spans(
            origin: OriginFor<T>,
            node: T::AccountId,
            tenant: T::AccountId,
        ) -> DispatchResultWithPostInfo {
            let _ = ensure_signed(origin)?;
            let mut range =
                SpanRanges::<T>::get(&node, &tenant).ok_or(Error::<T>::NothingToRemove)?;
            // Windows before this one belong to days that are no longer kept.
            let kept_from = first_window(Self::first_kept_day());
            let mut released = BalanceOf::<T>::zero();
            let mut removed = 0;
            while removed < MAX_PRUNED_SPANS {
                let Some(span) = Spans::<T>::get((&node, &tenant, range.first)) else {
                    break;
                };
                let after = range.first.saturating_add(1);
                let ended_at = match Spans::<T>::get((&node, &tenant, after)) {
                    Some(next) => next.from_window,
                    None if span.leaf_count == 0 => span.from_window,
                    None => break,
                };
                if ended_at > kept_from {
                    break;
                }
                Spans::<T>::remove((&node, &tenant, range.first));
                released = released.saturating_add(span.deposit);
                range.first = after;
                removed = removed.saturating_add(1);
            }
            ensure!(removed > 0, Error::<T>::NothingToRemove);
            if range.first == range.next {
                SpanRanges::<T>::remove(&node, &tenant);
            } else {
                SpanRanges::<T>::insert(&node, &tenant, range);
            }
            Self::release(&tenant, released)?;
            Self::deposit_event(Event::SpansPruned {
                tenant,
                node,
                removed,
            });
            Ok(Some(T::WeightInfo::prune_spans(removed)).into())
        }

        /// Removes a node's record of a day older than
        /// [`Config::RetentionDays`]. Anyone may call it.
        #[pallet::call_index(10)]
        #[pallet::weight(T::WeightInfo::remove_day())]
        pub fn remove_day(origin: OriginFor<T>, node: T::AccountId, day: u64) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            ensure!(
                day < Self::first_kept_day() && Days::<T>::take(&node, day).is_some(),
                Error::<T>::NothingToRemove
            );
            Self::deposit_event(Event::DayRemoved { node, day });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        fn total(deposit: &ProposalDeposit<BalanceOf<T>>) -> BalanceOf<T> {
            deposit
                .record
                .saturating_add(deposit.span)
                .saturating_add(deposit.span)
        }

        fn release(tenant: &T::AccountId, deposit: BalanceOf<T>) -> DispatchResult {
            if !deposit.is_zero() {
                T::Currency::release(
                    &HoldReason::CommitmentDeposit.into(),
                    tenant,
                    deposit,
                    Precision::BestEffort,
                )?;
            }
            Ok(())
        }

        fn has_expired(proposal: &Proposal<BalanceOf<T>, BlockNumberFor<T>>) -> bool {
            frame_system::Pallet::<T>::block_number() >= proposal.expires_at
        }

        fn remove_proposal(node: T::AccountId, tenant: T::AccountId) -> DispatchResult {
            let proposal =
                Proposals::<T>::take(&node, &tenant).ok_or(Error::<T>::NoSuchProposal)?;
            Self::release(&tenant, Self::total(&proposal.deposit))?;
            Self::deposit_event(Event::ProposalRemoved { tenant, node });
            Ok(())
        }

        /// Records the pair's size from `from_window` on, if it changes.
        /// Returns the part of `deposit` that no new entry needed.
        fn write_span(
            node: &T::AccountId,
            tenant: &T::AccountId,
            from_window: u64,
            leaf_count: u64,
            deposit: BalanceOf<T>,
        ) -> BalanceOf<T> {
            let mut range = SpanRanges::<T>::get(node, tenant).unwrap_or_default();
            if let Some(last) = range.next.checked_sub(1) {
                let key = (node, tenant, last);
                if let Some(mut span) = Spans::<T>::get(key) {
                    if span.leaf_count == leaf_count {
                        return deposit;
                    }
                    if span.from_window == from_window {
                        // It never applied.
                        span.leaf_count = leaf_count;
                        Spans::<T>::insert(key, span);
                        return deposit;
                    }
                }
            }
            Spans::<T>::insert(
                (node, tenant, range.next),
                Span {
                    from_window,
                    leaf_count,
                    deposit,
                },
            );
            range.next = range.next.saturating_add(1);
            SpanRanges::<T>::insert(node, tenant, range);
            Zero::zero()
        }

        /// The oldest day whose record cannot be removed yet.
        fn first_kept_day() -> u64 {
            day_of(T::Rounds::current_round()).saturating_sub(T::RetentionDays::get())
        }

        /// Whether `node` is challenged on its commitments in the window
        /// `round` belongs to. Exact for the current window and the one
        /// before it. A window whose first round has no seed challenges
        /// nobody.
        pub fn is_challenged(node: &T::AccountId, round: u64) -> bool {
            let window = window_of(round);
            Nodes::<T>::get(node).in_force(window)
                && T::Rounds::seed(first_round(window))
                    .is_some_and(|seed| is_drawn(node, window, &seed))
        }

        /// A `Storage` round of `node` closed: the day counts it if it was a
        /// challenge round.
        pub fn round_closed(node: &T::AccountId, round: u64, score_bps: u16, submissions: u32) {
            if Self::is_challenged(node, round) {
                Days::<T>::mutate(node, day_of(round), |day| {
                    day.get_or_insert_with(Default::default)
                        .close(round, score_bps, submissions)
                });
            }
        }

        /// A closed `Storage` round of `node` is under dispute.
        pub fn round_disputed(node: &T::AccountId, round: u64) {
            Self::update_challenge_round(node, round, |day| day.dispute(round));
        }

        /// A dispute is over. `overturned`: the round's result was wrong, and
        /// `corrected_score_bps` is what the ruling put in its place.
        pub fn round_settled(
            node: &T::AccountId,
            round: u64,
            overturned: bool,
            corrected_score_bps: Option<u16>,
        ) {
            Self::update_challenge_round(node, round, |day| {
                day.settle(round, overturned, corrected_score_bps)
            });
        }

        fn update_challenge_round(
            node: &T::AccountId,
            round: u64,
            change: impl FnOnce(&mut DayRecord),
        ) {
            if let Some(mut day) = Days::<T>::get(node, day_of(round)) {
                if day.is_challenged(round) {
                    change(&mut day);
                    Days::<T>::insert(node, day_of(round), day);
                }
            }
        }

        /// Whether a closed `Storage` round of `node` is known not to have been
        /// a challenge round. False once its day may have been removed.
        pub fn is_ordinary_round(node: &T::AccountId, round: u64) -> bool {
            let day = day_of(round);
            day >= Self::first_kept_day()
                && Days::<T>::get(node, day).is_none_or(|day| !day.is_challenged(round))
        }
    }
}
