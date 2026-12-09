#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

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
/// transition, not a change to `update_lease_state`'s signature or its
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
}

pub trait WeightInfo {
    fn create_lease() -> Weight;
    fn update_lease_state() -> Weight;
    /// ADR-045 §5's consumer-signed stop (issue #229 slice 1): a new
    /// permissionless extrinsic, so per the #253/ADR-038 §3 discipline
    /// it carries its own weight method. The `()` default below keeps
    /// the pre-#253 stub shape; the runtime wires a derived weight and
    /// the `pallet-scheduling-benchmarks` crate's lease suite measures
    /// it (registered under `pallet_openinfra_lease`, which the Benchmarks
    /// CI job already runs).
    fn request_completion() -> Weight;
}

impl WeightInfo for () {
    fn create_lease() -> Weight {
        Weight::zero()
    }
    fn update_lease_state() -> Weight {
        Weight::zero()
    }
    fn request_completion() -> Weight {
        Weight::zero()
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::{OnLeaseTerminal, ProviderLookup, WeightInfo};
    use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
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
        type LeaseOrigin: EnsureOrigin<Self::RuntimeOrigin>;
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
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn leases)]
    pub type Leases<T: Config> = StorageMap<_, Blake2_128Concat, LeaseId, Lease<T>, OptionQuery>;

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
        /// tenant stops ITS OWN workload; the root-gated
        /// `update_lease_state` remains the custodial path's lever.
        NotTheConsumer,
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
        /// create_lease_internal's shape: `update_lease_state`'s terminal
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
            Self::create_lease_internal(consumer, lease_id, provider, resource_hash, duration)
        }

        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::update_lease_state())]
        pub fn update_lease_state(
            origin: OriginFor<T>,
            lease_id: LeaseId,
            new_state: LeaseState,
        ) -> DispatchResult {
            T::LeaseOrigin::ensure_origin(origin)?;
            Leases::<T>::try_mutate(lease_id, |maybe_lease| -> DispatchResult {
                let lease = maybe_lease.as_mut().ok_or(Error::<T>::LeaseNotFound)?;
                let old_state = lease.state;
                ensure!(
                    matches!(
                        (old_state, new_state),
                        (LeaseState::Created, LeaseState::Active)
                            | (LeaseState::Active, LeaseState::Completed)
                            | (LeaseState::Active, LeaseState::Expired)
                            | (LeaseState::Active, LeaseState::Disputed)
                            | (LeaseState::Disputed, LeaseState::Completed)
                    ),
                    Error::<T>::InvalidStateTransition
                );
                if new_state == LeaseState::Expired {
                    ensure!(
                        frame_system::Pallet::<T>::block_number() >= lease.end,
                        Error::<T>::LeaseNotYetExpired
                    );
                }
                lease.state = new_state;
                // ADR-038 §4's hook (issue #252): every transition into
                // a terminal state releases the lease's committed
                // capacity, records its terminal block (ADR-047 §4), and
                // removes its ADR-045 §4 delivery locators (issue #229
                // slice 2). Keyed on the new state being terminal --
                // within this table exactly the Active -> Completed,
                // Active -> Expired, and Disputed -> Completed arms;
                // Created -> Active and Active -> Disputed are not
                // terminal and fire nothing. The table itself above is
                // unchanged.
                if matches!(new_state, LeaseState::Completed | LeaseState::Expired) {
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

        /// ADR-045 §5's consumer-signed stop (issue #229 slice 1, ADR-043
        /// kill-test row K5): the tenant stops its OWN workload. The
        /// signer must be the lease's `consumer` -- for a tenant-signed
        /// schedule_workload that is the tenant's own account (ADR-045
        /// §1: the signer IS the identity), and nobody else -- not the
        /// provider, not a Portal, not the bridge -- may complete it.
        /// The root-gated `update_lease_state` remains for the custodial
        /// path (ADR-045 §5's last sentence).
        ///
        /// Effects: an `Active` lease moves to `Completed` through the
        /// SAME terminal arm as `update_lease_state`'s (ADR-045 §5: "it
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
        /// - `Active` ONLY. A `Created` lease has not started; its
        ///   un-started path is ADR-038's permissionless
        ///   `abandon_unstarted_lease` after DeploymentTimeout (ADR-045
        ///   §3's fail-closed delivery story), and a `Disputed` lease's
        ///   only exit is root-gated (ADR-047). Extending this call to
        ///   either state would widen ADR-045 §5's prescription without
        ///   an ADR asking for it.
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
            Leases::<T>::try_mutate(lease_id, |maybe_lease| -> DispatchResult {
                let lease = maybe_lease.as_mut().ok_or(Error::<T>::LeaseNotFound)?;
                ensure!(lease.consumer == caller, Error::<T>::NotTheConsumer);
                ensure!(
                    lease.state == LeaseState::Active,
                    Error::<T>::InvalidStateTransition
                );
                let old_state = lease.state;
                lease.state = LeaseState::Completed;
                // The same terminal arm update_lease_state runs: release
                // the committed capacity + record the terminal block
                // (issue #252's hook, ADR-047 §4's duration input) +
                // remove the ADR-045 §4 delivery locators (issue #229
                // slice 2).
                Self::apply_terminal_effects(lease_id);
                Self::deposit_event(Event::LeaseStateChanged {
                    lease_id,
                    old_state,
                    new_state: LeaseState::Completed,
                });
                Ok(())
            })
        }
    }
}

#[cfg(test)]
mod tests;
