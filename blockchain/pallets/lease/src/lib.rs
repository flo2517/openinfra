#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

/// First lease id reserved for on-chain scheduling's allocator;
/// `create_lease` accepts only ids below it.
pub const RESERVED_ID_BASE: u64 = 1u64 << 32;

use frame_support::{dispatch::DispatchResult, weights::Weight};

pub trait ProviderLookup<AccountId> {
    fn is_lease_eligible(provider: &AccountId) -> bool;
}

/// ADR-038 §4's terminal-transition hook (issue #252) + ADR-047 §4's
/// terminal-block registration + ADR-045 §4's delivery-locator removal
/// (issue #229 slice 2): what pallet-lease calls when a lease enters a
/// terminal state (Completed or Expired). The runtime bridges the four
/// methods to the pallets that own the facts -- the same
/// narrow-trait-per-concern discipline every other cross-pallet seam in
/// this codebase uses (pallet-scheduling's CapacityLedger/LeaseCreator,
/// pallet-escrow's LeaseExists): pallet-lease holds NO compile
/// dependency on pallet-scheduling or pallet-resource-market (it depends
/// on no other pallet at all -- the direction that keeps the dependency
/// graph acyclic, since pallet-scheduling already depends on this
/// crate's LeaseState), and the hook is an effect of a validated
/// transition, not a change to any call's signature or its
/// transition table (ADR-038 §4's constraint).
pub trait OnLeaseTerminal<AccountId, BlockNumber> {
    /// The on-chain scheduling record's reservation for `lease_id`: the
    /// provider the capacity was committed against, and the committed
    /// amounts (cpu millicores, ram MB, storage GB) -- read from
    /// pallet-scheduling's ScheduledLeases through the runtime bridge.
    /// `None` = the lease has no scheduling record (it never went
    /// through schedule_workload -- e.g. a direct create_lease from the
    /// custodial-bridge path): no on-chain capacity was ever committed
    /// for it (reserve_capacity is only ever called inside
    /// schedule_workload), so there is nothing to release -- the hook
    /// skips the release, a documented no-op and not an error.
    fn scheduled_reservation(lease_id: u64) -> Option<(AccountId, u32, u64, u64)>;

    /// Saturating release of `amounts` from `provider`'s committed
    /// capacity (pallet-resource-market's release_capacity, through the
    /// runtime bridge). Saturating so that even a hypothetical re-fire
    /// of the hook cannot drive the ledger negative or panic on drift.
    fn release(provider: &AccountId, cpu: u32, ram: u64, storage: u64);

    /// ADR-047 §4's terminal-block registration (pallet-scheduling's
    /// record_terminal_lease_block, through the runtime bridge): records
    /// `at` as the block at which `lease_id` became terminal,
    /// first-write-wins. Called on EVERY terminal transition, including
    /// for leases with no scheduling record -- the terminal block is a
    /// property of the lease, not of the scheduling path, and the entry
    /// is infallible (an always-Ok insert), so the DispatchResult is
    /// returned for fidelity to the entry it forwards to and ignored by
    /// the caller.
    fn record_terminal_block(lease_id: u64, at: BlockNumber) -> DispatchResult;

    /// ADR-045 §4's delivery-locator removal (issue #229 slice 2):
    /// deletes the lease's mailbox locators from pallet-scheduling's
    /// DeliveryLocators map, through the runtime bridge (the entry is
    /// pallet-scheduling's clear_delivery_locators). Called on EVERY
    /// terminal transition -- the ADR's "removed when the lease ends" --
    /// including for leases with no scheduling record and for leases
    /// scheduled without a delivery argument (the custodial v1 shape):
    /// the entry is an unconditional idempotent removal, so those are
    /// documented no-ops, and the hook stays uniform (one insertion
    /// point, three effects, no per-lease branching in the caller).
    fn clear_delivery(lease_id: u64);

    /// ADR-046 §3/§4 (issue #230): releases the lease's scheduling-side
    /// resources at terminalization -- its scheduling deposit (the hold
    /// pallet-scheduling placed on its consumer at schedule_workload)
    /// and its slot in the consumer's unconfirmed-lease set. Through the
    /// runtime bridge (the entry is pallet-scheduling's
    /// release_scheduling). Called on EVERY terminal transition, exactly
    /// like `clear_delivery`: leases with no scheduling record (the
    /// custodial-bridge path) and re-fires are documented no-ops, and
    /// the hook stays uniform (one insertion point, four effects, no
    /// per-lease branching in the caller). Abandonment covers the other
    /// scheduling-side end inside pallet-scheduling itself -- an
    /// abandoned lease never reaches a terminal arm here.
    fn release_scheduling(lease_id: u64);

    /// `lease_id` was closed before it ever started. Unlike the calls above,
    /// no work was done under it, so its escrow owes the provider nothing.
    fn closed_unstarted(lease_id: u64);
}

pub trait WeightInfo {
    fn create_lease() -> Weight;
    /// ADR-045 Amendment 2's signed lifecycle: each transition that used to
    /// ride the root-gated `update_lease_state` is its own call with its
    /// own weight method (the #253/ADR-038 §3 discipline).
    fn activate_lease() -> Weight;
    fn expire_lease() -> Weight;
    fn dispute_lease() -> Weight;
    fn resolve_lease_dispute() -> Weight;
    /// ADR-045 §5's consumer-signed stop (issue #229 slice 1): a new
    /// permissionless extrinsic, so per the #253/ADR-038 §3 discipline
    /// it carries its own weight method. The `()` default below keeps
    /// the pre-#253 stub shape; the runtime wires a derived weight and
    /// the `pallet-scheduling-benchmarks` crate's lease suite measures
    /// it (registered under `pallet_openinfra_lease`, which the Benchmarks
    /// CI job already runs).
    fn request_completion() -> Weight;
    fn close_unstarted_lease() -> Weight;
}

impl WeightInfo for () {
    fn create_lease() -> Weight {
        Weight::zero()
    }
    fn activate_lease() -> Weight {
        Weight::zero()
    }
    fn expire_lease() -> Weight {
        Weight::zero()
    }
    fn dispute_lease() -> Weight {
        Weight::zero()
    }
    fn resolve_lease_dispute() -> Weight {
        Weight::zero()
    }
    fn request_completion() -> Weight {
        Weight::zero()
    }
    fn close_unstarted_lease() -> Weight {
        Weight::zero()
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::{OnLeaseTerminal, ProviderLookup, WeightInfo, RESERVED_ID_BASE};
    use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
    use frame_support::sp_runtime::traits::Saturating;
    use frame_support::{
        ensure,
        pallet_prelude::*,
        traits::{EnsureOrigin, Get},
    };
    use frame_system::pallet_prelude::*;
    use scale_info::TypeInfo;

    pub type LeaseId = u64;

    #[derive(
        Clone,
        Copy,
        Debug,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        TypeInfo,
    )]
    pub enum LeaseState {
        Created,
        Active,
        Completed,
        Expired,
        Disputed,
    }

    /// Why a lease ended (ADR-045 Amendment 10). It decides no money: it is
    /// what a reader is told.
    #[derive(
        Clone,
        Copy,
        Debug,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        TypeInfo,
    )]
    pub enum EndReason {
        /// The tenant stopped it (`request_completion`).
        TenantStopped,
        /// The escrow accepted the provider's closing statement.
        ProviderClosed,
        /// Its term was over (`expire_lease`).
        TermOver,
        /// Governance ruled on its dispute (`resolve_lease_dispute`).
        GovernanceRuling,
        /// It never started: the tenant cancelled or closed it.
        CancelledBeforeStart,
        /// It never started, and another account ended it after the timeout.
        AbandonedBeforeStart,
    }

    /// What a transition's check decides.
    enum Next {
        Active,
        Disputed,
        /// `Completed`, or `Expired` for `EndReason::TermOver`.
        Ended(EndReason),
    }

    /// Why and when a lease ended.
    #[derive(
        Clone,
        Copy,
        Debug,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        TypeInfo,
    )]
    pub struct LeaseEnd<BlockNumber> {
        pub reason: EndReason,
        pub at: BlockNumber,
    }

    #[derive(
        Clone, Debug, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct Lease<T: Config> {
        pub provider: T::AccountId,
        pub consumer: T::AccountId,
        pub resource_hash: [u8; 32],
        pub start: BlockNumberFor<T>,
        pub end: BlockNumberFor<T>,
        pub state: LeaseState,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// ADR-045 Amendment 2: the only origin that can leave `Disputed`
        /// (`resolve_lease_dispute`). The runtime wires the governance
        /// origin (ADR-049 §2, the same one escrow's `DisputeOrigin` uses).
        /// Every other transition is authorized by a signature (the
        /// provider, the consumer, or anyone after the deadline); there is
        /// no root arm for a lease any more.
        type DisputeResolutionOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        type ProviderLookup: ProviderLookup<Self::AccountId>;
        /// ADR-038 §4's terminal-transition hook (issue #252): called on
        /// every transition into a terminal state (Completed or Expired)
        /// to release the lease's on-chain committed capacity and record
        /// its terminal block (ADR-047 §4). The runtime bridges it to
        /// pallet-scheduling's scheduling record + terminal-block entry
        /// and pallet-resource-market's release_capacity.
        type OnLeaseTerminal: OnLeaseTerminal<Self::AccountId, BlockNumberFor<Self>>;
        #[pallet::constant]
        type MaxDuration: Get<BlockNumberFor<Self>>;
        /// Blocks after which anyone may close a lease that never started.
        #[pallet::constant]
        type UnstartedTimeout: Get<BlockNumberFor<Self>>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn leases)]
    pub type Leases<T: Config> = StorageMap<_, Blake2_128Concat, LeaseId, Lease<T>, OptionQuery>;

    /// Why and when each ended lease ended, kept as long as the lease. Storage
    /// and not only an event: a node keeps it when it prunes the block. A lease
    /// that ended before version 45 has no entry.
    #[pallet::storage]
    pub type LeaseEnds<T: Config> =
        StorageMap<_, Blake2_128Concat, LeaseId, LeaseEnd<BlockNumberFor<T>>, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        LeaseCreated {
            lease_id: LeaseId,
            provider: T::AccountId,
            consumer: T::AccountId,
            end: BlockNumberFor<T>,
        },
        LeaseStateChanged {
            lease_id: LeaseId,
            old_state: LeaseState,
            new_state: LeaseState,
        },
        /// ADR-045 Amendment 2: the tenant opened a dispute; `reason_hash`
        /// is a commitment (never the reason itself, ADR-012 §3). Emitted
        /// next to the `LeaseStateChanged` of the same transition.
        LeaseDisputed {
            lease_id: LeaseId,
            reason_hash: [u8; 32],
        },
        /// A lease that never started was closed. It stays `Created`, its
        /// `end` is this block and it can no longer be activated.
        LeaseClosedUnstarted { lease_id: LeaseId },
    }

    #[pallet::error]
    pub enum Error<T> {
        LeaseAlreadyExists,
        LeaseNotFound,
        ProviderNotEligible,
        ZeroDuration,
        DurationTooLong,
        EndBlockOverflow,
        InvalidStateTransition,
        LeaseNotYetExpired,
        /// ADR-045 §5 (issue #229 slice 1): `request_completion` was
        /// signed by an account that is not the lease's `consumer`. The
        /// tenant stops ITS OWN workload (and, for a custodial lease, the
        /// bridge account IS the consumer, so it signs the same call).
        NotTheConsumer,
        /// ADR-045 Amendment 2: `activate_lease` was signed by an account
        /// that is not the lease's `provider`.
        NotTheProvider,
        /// ADR-045 Amendment 2: `activate_lease` at or after the lease's
        /// `end` -- a lease whose term is over can no longer start.
        LeaseEnded,
        /// Ids from `RESERVED_ID_BASE` upward belong to on-chain scheduling.
        LeaseIdReserved,
        /// Only the consumer may close an unstarted lease before
        /// `UnstartedTimeout`.
        UnstartedTimeoutNotElapsed,
    }

    impl<T: Config> Pallet<T> {
        /// ADR-038 §2's internal-only lease-creation entry point: the same
        /// logic `create_lease`'s extrinsic runs, reachable by other
        /// pallets (pallet-scheduling's schedule_workload calls it inside
        /// its own atomic dispatch) WITHOUT going through the public
        /// extrinsic -- mirroring pallet-reputation::set_dimension_score's
        /// internal-only shape, so pallet-lease remains the only writer of
        /// `Leases` regardless of what triggers a new one. The extrinsic
        /// below is a thin ensure_signed wrapper over this; its signature,
        /// storage, and transition table are unchanged (ADR-038 §2's
        /// "pallet-lease is not extended" constraint).
        pub fn create_lease_internal(
            consumer: T::AccountId,
            lease_id: LeaseId,
            provider: T::AccountId,
            resource_hash: [u8; 32],
            duration: BlockNumberFor<T>,
        ) -> DispatchResult {
            ensure!(
                !Leases::<T>::contains_key(lease_id),
                Error::<T>::LeaseAlreadyExists
            );
            ensure!(
                T::ProviderLookup::is_lease_eligible(&provider),
                Error::<T>::ProviderNotEligible
            );
            ensure!(!duration.is_zero(), Error::<T>::ZeroDuration);
            ensure!(
                duration <= T::MaxDuration::get(),
                Error::<T>::DurationTooLong
            );

            let start = frame_system::Pallet::<T>::block_number();
            let end = start
                .checked_add(&duration)
                .ok_or(Error::<T>::EndBlockOverflow)?;
            let lease = Lease::<T> {
                provider: provider.clone(),
                consumer: consumer.clone(),
                resource_hash,
                start,
                end,
                state: LeaseState::Created,
            };
            Leases::<T>::insert(lease_id, lease);
            Self::deposit_event(Event::LeaseCreated {
                lease_id,
                provider,
                consumer,
                end,
            });
            Ok(())
        }

        /// The one place a lease changes state: runs `check` (the per-call
        /// authorization and precondition, returning the new state), writes
        /// the state, fires `apply_terminal_effects` exactly once when the
        /// new state is terminal (Completed or Expired), and emits
        /// `LeaseStateChanged`. ADR-045 Amendment 2's table is the union of
        /// the `check`s of the calls that use it.
        fn transition(
            lease_id: LeaseId,
            check: impl FnOnce(&Lease<T>) -> Result<Next, DispatchError>,
        ) -> DispatchResult {
            Leases::<T>::try_mutate(lease_id, |maybe_lease| -> DispatchResult {
                let lease = maybe_lease.as_mut().ok_or(Error::<T>::LeaseNotFound)?;
                let old_state = lease.state;
                let next = check(lease)?;
                let new_state = match next {
                    Next::Active => LeaseState::Active,
                    Next::Disputed => LeaseState::Disputed,
                    Next::Ended(EndReason::TermOver) => LeaseState::Expired,
                    Next::Ended(_) => LeaseState::Completed,
                };
                lease.state = new_state;
                if let Next::Ended(reason) = next {
                    Self::record_end(lease_id, reason);
                    Self::apply_terminal_effects(lease_id);
                }
                Self::deposit_event(Event::LeaseStateChanged {
                    lease_id,
                    old_state,
                    new_state,
                });
                Ok(())
            })
        }

        /// ADR-038 §4's release hook + ADR-047 §4's terminal-block
        /// registration + ADR-045 §4's delivery-locator removal (issue
        /// #229 slice 2) + ADR-046 §3/§4's scheduling-deposit and
        /// pending-slot release (issue #230): the effects every
        /// transition into a terminal state (Completed or Expired)
        /// carries. Within the current
        /// transition table those are exactly the
        /// Active -> Completed, Active -> Expired, and Disputed ->
        /// Completed arms; the hook keys on the NEW state being terminal
        /// rather than on the (old, new) pair, so any future arm added
        /// to the table that lands in a terminal state fires it too --
        /// and no exit from a terminal state exists, so a lease becomes
        /// terminal exactly once. Internal-only entry point, mirroring
        /// create_lease_internal's shape: `transition`'s terminal
        /// arms call it; no public surface and no other pallet reaches it
        /// directly, and it changes no signature, no call encoding, and
        /// no transition table (ADR-038 §4's constraint: the hook is an
        /// effect of the transition, not a change to it).
        ///
        /// Effects, in order:
        /// 1. Release the lease's on-chain committed capacity -- the
        ///    scheduling record's amounts, released against the
        ///    record's provider (the one reserve_capacity charged; for
        ///    scheduled leases it is always the lease's own provider,
        ///    schedule_workload creating both atomically). A lease with
        ///    NO scheduling record releases nothing: no on-chain
        ///    capacity was ever committed for it (reserve_capacity is
        ///    only called inside schedule_workload), so the release is a
        ///    documented no-op, not an error and not a panic.
        /// 2. Record the block at which the lease became terminal
        ///    (ADR-047 §4's duration input for settle_provider_reward),
        ///    on EVERY terminal transition including record-less leases:
        ///    the terminal block is a property of the lease, the entry
        ///    is first-write-wins and infallible, and the write is
        ///    inert-but-uniform for leases no settlement will ever read.
        /// 3. Remove the lease's ADR-045 §4 delivery locators (mailbox
        ///    endpoints schedule_workload stored per lease), on EVERY
        ///    terminal transition and uniformly -- including for
        ///    record-less leases and for leases scheduled with the empty
        ///    (custodial v1) delivery argument: the removal is an
        ///    idempotent unconditional kill, so those are documented
        ///    no-ops and the caller stays branch-free. The ADR's
        ///    "removed when the lease ends"; the scheduling-side end
        ///    (abandon_unstarted_lease) removes them directly in
        ///    pallet-scheduling, since an abandoned lease never reaches
        ///    a terminal arm here.
        /// 4. Release the lease's ADR-046 §3 scheduling deposit and its
        ///    ADR-046 §4 pending slot (issue #230), on EVERY terminal
        ///    transition and uniformly -- the ADR's "released when the
        ///    lease reaches a terminal state, is completed, or is
        ///    abandoned" covers this arm for the terminal/completed
        ///    cases; abandonment covers the third in pallet-scheduling
        ///    itself. Record-less leases and re-fires are documented
        ///    no-ops (pallet-scheduling's release_scheduling is an
        ///    idempotent release-by-record-lookup).
        ///
        /// All four effects are individually idempotent (saturating
        /// release, first-write-wins record, unconditional removal,
        /// release-by-record-lookup), so even a hypothetical re-fire of
        /// this entry cannot corrupt the ledger, move a recorded block,
        /// resurrect a locator, or release a deposit twice.
        pub fn apply_terminal_effects(lease_id: LeaseId) {
            let at = frame_system::Pallet::<T>::block_number();
            if let Some((provider, cpu, ram, storage)) =
                T::OnLeaseTerminal::scheduled_reservation(lease_id)
            {
                T::OnLeaseTerminal::release(&provider, cpu, ram, storage);
            }
            // Infallible by construction (first-write-wins insert); the
            // DispatchResult is deliberately ignored.
            let _ = T::OnLeaseTerminal::record_terminal_block(lease_id, at);
            // ADR-045 §4 (issue #229 slice 2): the locators die with the
            // lease. Infallible by construction (unconditional removal);
            // no result to ignore.
            T::OnLeaseTerminal::clear_delivery(lease_id);
            // ADR-046 §3/§4 (issue #230): the deposit and the pending
            // slot die with the lease's scheduling-side life. Infallible
            // by construction (release-by-record-lookup, BestEffort
            // unhold -- see pallet-scheduling's release_deposit for why
            // BestEffort is the honest precision on a lifecycle path);
            // no result to ignore.
            T::OnLeaseTerminal::release_scheduling(lease_id);
        }

        /// The provider's closing statement was accepted by the escrow
        /// (ADR-029 Amendment 2): an `Active` lease moves to `Completed`
        /// through the same transition and terminal effects as every other.
        /// Does nothing for a lease in any other state, and never fails, so it
        /// cannot block the closing. Not a call: only the escrow reaches it.
        pub fn complete_on_closing(lease_id: LeaseId) {
            // The one refusal of the check is "not Active": nothing to do then.
            let _ = Self::transition(lease_id, |lease| {
                ensure!(
                    lease.state == LeaseState::Active,
                    Error::<T>::InvalidStateTransition
                );
                Ok(Next::Ended(EndReason::ProviderClosed))
            });
        }

        /// Ends the term of a lease that never started, so that
        /// `activate_lease` refuses it (`LeaseEnded`). Called when its
        /// scheduling record is abandoned (ADR-045 Amendment 2: after that
        /// there is no lease left to activate). A no-op unless `Created`;
        /// the record itself is kept, as every lease record is.
        pub fn close_unstarted(lease_id: LeaseId, reason: EndReason) {
            let now = frame_system::Pallet::<T>::block_number();
            Leases::<T>::mutate_extant(lease_id, |lease| {
                if lease.state == LeaseState::Created {
                    lease.end = lease.end.min(now);
                    Self::record_end(lease_id, reason);
                }
            });
        }

        /// The first reason stays: a lease ends once.
        fn record_end(lease_id: LeaseId, reason: EndReason) {
            LeaseEnds::<T>::mutate(lease_id, |end| {
                end.get_or_insert(LeaseEnd {
                    reason,
                    at: frame_system::Pallet::<T>::block_number(),
                });
            });
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::create_lease())]
        pub fn create_lease(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            provider: T::AccountId,
            resource_hash: [u8; 32],
            duration: BlockNumberFor<T>,
        ) -> DispatchResult {
            let consumer = ensure_signed(origin)?;
            ensure!(lease_id < RESERVED_ID_BASE, Error::<T>::LeaseIdReserved);
            Self::create_lease_internal(consumer, lease_id, provider, resource_hash, duration)
        }

        // call_index 1 is RETIRED (ADR-045 Amendment 2): it was the root-gated
        // `update_lease_state`, removed together with `Config::LeaseOrigin`.
        // The index is never reused, so a stale encoded call can never be
        // read as one of the signed calls below.

        /// ADR-045 Amendment 2: the lease's PROVIDER starts it
        /// (`Created -> Active`), by its own signature. The provider is the
        /// only party that knows whether the workload runs; it carries the
        /// same trust as `confirm_deployed_by_provider` (ADR-044). Refused
        /// for any other signer (the consumer and root included), for a
        /// lease that is not `Created`, and at or after `end`.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::activate_lease())]
        pub fn activate_lease(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            Self::transition(lease_id, |lease| {
                ensure!(lease.provider == caller, Error::<T>::NotTheProvider);
                ensure!(
                    lease.state == LeaseState::Created,
                    Error::<T>::InvalidStateTransition
                );
                ensure!(
                    frame_system::Pallet::<T>::block_number() < lease.end,
                    Error::<T>::LeaseEnded
                );
                Ok(Next::Active)
            })
        }

        /// ADR-045 Amendment 2: anyone records that an `Active` lease's term
        /// is over (`Active -> Expired`), and since ADR-029 Amendment 2 §5 a
        /// `Disputed` one too (`Disputed -> Expired`), so a hold flag that
        /// nobody adjudicates does not keep the provider's capacity for ever.
        /// After its end a lease dispute has no effect: the lease expires like
        /// any other. Permissionless because it decides nothing: the deadline is fixed at creation and the pallet refuses
        /// the move before `end`. It stays a signed call, so the caller pays
        /// the fee and there is no unsigned surface.
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::expire_lease())]
        pub fn expire_lease(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            let _ = ensure_signed(origin)?;
            Self::transition(lease_id, |lease| {
                ensure!(
                    matches!(lease.state, LeaseState::Active | LeaseState::Disputed),
                    Error::<T>::InvalidStateTransition
                );
                ensure!(
                    frame_system::Pallet::<T>::block_number() >= lease.end,
                    Error::<T>::LeaseNotYetExpired
                );
                Ok(Next::Ended(EndReason::TermOver))
            })
        }

        /// ADR-045 Amendment 2: the lease's CONSUMER opens a dispute
        /// (`Active -> Disputed`). `reason_hash` is a commitment, emitted in
        /// `LeaseDisputed`. `Disputed` is a hold flag, not the money
        /// decision: the tenant's recourse over funds stays the escrow's
        /// `dispute_escrow`.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::dispute_lease())]
        pub fn dispute_lease(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            reason_hash: [u8; 32],
        ) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            Self::transition(lease_id, |lease| {
                ensure!(lease.consumer == caller, Error::<T>::NotTheConsumer);
                ensure!(
                    lease.state == LeaseState::Active,
                    Error::<T>::InvalidStateTransition
                );
                Ok(Next::Disputed)
            })?;
            Self::deposit_event(Event::LeaseDisputed {
                lease_id,
                reason_hash,
            });
            Ok(())
        }

        /// ADR-045 Amendment 2: an adjudication (`Disputed -> Completed`) goes
        /// to governance (ADR-049 §2), never to a party that is in the dispute.
        /// Before the lease's end, the only other exit is the consumer giving
        /// up its dispute (`request_completion`).
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::resolve_lease_dispute())]
        pub fn resolve_lease_dispute(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            T::DisputeResolutionOrigin::ensure_origin(origin)?;
            Self::transition(lease_id, |lease| {
                ensure!(
                    lease.state == LeaseState::Disputed,
                    Error::<T>::InvalidStateTransition
                );
                Ok(Next::Ended(EndReason::GovernanceRuling))
            })
        }

        /// ADR-045 §5's consumer-signed stop (issue #229 slice 1, ADR-043
        /// kill-test row K5): the tenant stops its OWN workload. The
        /// signer must be the lease's `consumer` -- for a tenant-signed
        /// schedule_workload that is the tenant's own account (ADR-045
        /// §1: the signer IS the identity), and nobody else -- not the
        /// provider, not a Portal, not the bridge -- may complete it.
        /// A custodial lease's consumer is the bridge account, which signs
        /// the same call (ADR-045 Amendment 2: no root path remains).
        ///
        /// A `Disputed` lease can be completed too (ADR-029 Amendment 2 §5):
        /// the tenant gives up its dispute. The flag decides no money, and
        /// without this a tenant that disputed a dead provider could not stop
        /// paying before the lease's end.
        ///
        /// Effects: an `Active` or `Disputed` lease moves to `Completed` through the
        /// SAME terminal arm as every other transition into `Completed` (ADR-045 §5: "it
        /// moves an `Active` lease to `Completed`"), firing issue #252's
        /// `apply_terminal_effects` -- the lease's committed capacity is
        /// released, its terminal block recorded (ADR-047 §4), and its
        /// ADR-045 §4 delivery locators removed (issue #229 slice 2) --
        /// and emitting the SAME `LeaseStateChanged` event, so every
        /// reader (indexers, the Agent's ADR-044 §6 terminal-state watch)
        /// keeps working unchanged: the stop reaches the provider with no
        /// Control Plane involved.
        ///
        /// Judgment calls, named in the PR:
        /// - `Active` or `Disputed`. A `Created` lease has not started; its
        ///   un-started path is ADR-038's permissionless
        ///   `abandon_unstarted_lease` after DeploymentTimeout (ADR-045
        ///   §3's fail-closed delivery story).
        /// - Strict transition, NO replay-Ok: a second call on an
        ///   already-`Completed` lease is `InvalidStateTransition`, not
        ///   an idempotent no-op. The deploy-confirmation marker's
        ///   replay-Ok convention guards a MARKER write; here the state
        ///   write's terminal effects already ran once, and a second
        ///   "completion" would be a lie the event history would carry.
        ///   A tenant retrying after a lost response reads the finalized
        ///   state (the same answer the event gave) instead of a second
        ///   transition.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::request_completion())]
        pub fn request_completion(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            Self::transition(lease_id, |lease| {
                ensure!(lease.consumer == caller, Error::<T>::NotTheConsumer);
                ensure!(
                    matches!(lease.state, LeaseState::Active | LeaseState::Disputed),
                    Error::<T>::InvalidStateTransition
                );
                Ok(Next::Ended(EndReason::TenantStopped))
            })
        }

        /// ADR-045 Amendment 11: closes a lease of `create_lease` that never
        /// started. Its consumer may at any time, anyone once it is
        /// `UnstartedTimeout` blocks old. The lease keeps its state, as an
        /// abandoned or cancelled scheduled lease does, so the escrow still
        /// reads it as never started, and what the consumer reserved there
        /// goes back at once.
        ///
        /// A lease of the scheduling pallet has its own two calls, which also
        /// settle its deposit and its capacity.
        #[pallet::call_index(7)]
        #[pallet::weight(T::WeightInfo::close_unstarted_lease())]
        pub fn close_unstarted_lease(origin: OriginFor<T>, lease_id: LeaseId) -> DispatchResult {
            let caller = ensure_signed(origin)?;
            ensure!(lease_id < RESERVED_ID_BASE, Error::<T>::LeaseIdReserved);
            let lease = Leases::<T>::get(lease_id).ok_or(Error::<T>::LeaseNotFound)?;
            ensure!(
                lease.state == LeaseState::Created,
                Error::<T>::InvalidStateTransition
            );
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(now < lease.end, Error::<T>::LeaseEnded);
            ensure!(
                lease.consumer == caller
                    || now >= lease.start.saturating_add(T::UnstartedTimeout::get()),
                Error::<T>::UnstartedTimeoutNotElapsed
            );
            Self::close_unstarted(
                lease_id,
                if lease.consumer == caller {
                    EndReason::CancelledBeforeStart
                } else {
                    EndReason::AbandonedBeforeStart
                },
            );
            T::OnLeaseTerminal::closed_unstarted(lease_id);
            Self::deposit_event(Event::LeaseClosedUnstarted { lease_id });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
