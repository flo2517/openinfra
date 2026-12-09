#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

use frame_support::weights::Weight;

pub trait WeightInfo {
    fn announce_offer() -> Weight;
    fn remove_offer() -> Weight;
    fn announce_offer_for() -> Weight;
    fn remove_offer_for() -> Weight;
    fn declare_offer_attributes() -> Weight;
    fn declare_offer_attributes_for() -> Weight;
}

impl WeightInfo for () {
    fn announce_offer() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove_offer() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn announce_offer_for() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn remove_offer_for() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    // Flat stubs, matching this pallet's pre-existing WeightInfo-for-()
    // pattern: real benchmarks for this pallet are a known pre-existing
    // gap ADR-038 §3 explicitly declines to fix retroactively here. The
    // two new calls are O(1) storage mutations, so the flat figure is not
    // a load-bearing guess the way an O(N) scheduling weight would be.
    fn declare_offer_attributes() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn declare_offer_attributes_for() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::WeightInfo;
    use frame_support::{
        pallet_prelude::*,
        traits::{EnsureOrigin, StorageVersion},
    };
    use frame_system::pallet_prelude::*;
    use pallet_provider_registry::ProviderInspector;
    use pallet_scheduling::SchedulableMirror;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type ProviderRegistry: ProviderInspector<Self::AccountId>;
        /// Origin for announce_offer_for/remove_offer_for: the Control
        /// Plane bridge publishing on a provider's behalf, since the
        /// Provider Agent never talks to the chain directly (AGENTS.md).
        /// Same delegation shape as pallet-provider-registry's
        /// RegistrationOrigin/register_provider_for (ADR-009) -- self-
        /// service announce_offer/remove_offer stay available for a
        /// future provider that does hold its own chain key.
        type AnnounceOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// ADR-038 §3's mirror-maintenance seam: every announce/remove
        /// notifies pallet-scheduling to recompute the provider's
        /// membership in its bounded SchedulableProviders set. The `()`
        /// default keeps mocks and non-scheduling runtimes working
        /// unchanged; a runtime that wires on-chain scheduling bridges
        /// it to pallet-scheduling::on_eligibility_changed.
        type SchedulableMirror: SchedulableMirror<Self::AccountId>;
        #[pallet::constant]
        type MaxCapabilitiesLen: Get<u32>;
        /// Bound on the declared availability-zone name (ADR-038 §4's
        /// proposed 64, wired as a runtime parameter_types! constant).
        /// Empty = undeclared, matching Candidate.Zone's existing ""
        /// convention.
        #[pallet::constant]
        type MaxZoneLen: Get<u32>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// The pallet's on-chain storage version. 1 = `ResourceOffer` carries
    /// ADR-038 §4's `zone` + `virtualization_capable` fields; the runtime
    /// crate's `MigrateResourceOfferAttributes` (a `VersionedMigration<0,1>`)
    /// gates on this so the legacy-shape rewrite runs exactly once per
    /// chain and can never re-run over offers whose attributes were
    /// declared in between (PR #218 review M2).
    const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct ResourceOffer<T: Config> {
        pub cpu: u32,
        pub ram: u64,
        pub storage: u64,
        pub capabilities: BoundedVec<u8, T::MaxCapabilitiesLen>,
        /// ADR-026's availability zone, moved on-chain by ADR-038 §4 so a
        /// scheduling decision can depend on it and stay reproducible from
        /// finalized state alone. Empty = undeclared (no existing bound to
        /// mirror: zone was heartbeat-only until now).
        pub zone: BoundedVec<u8, T::MaxZoneLen>,
        /// ADR-033 §7's fail-closed VM capability: false-by-default,
        /// matching ResourceCapability's proto3-default convention --
        /// "unset" and "explicitly false" are deliberately
        /// indistinguishable, so an offer that never declared VM
        /// capability can never satisfy a requires-VM workload.
        pub virtualization_capable: bool,
    }

    /// A provider's running on-chain capacity commitment (ADR-038 §4):
    /// the sum of everything currently reserved against its offer by
    /// lease-creating decisions. Available capacity is
    /// `Offers[p] - Committed[p]`, a pure checked-subtraction function of
    /// two already-on-chain values -- never a cached or heartbeat-sourced
    /// figure.
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Default,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct CapacityCommitment {
        pub cpu: u32,
        pub ram: u64,
        pub storage: u64,
    }

    #[pallet::storage]
    #[pallet::getter(fn offers)]
    pub type Offers<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, ResourceOffer<T>, OptionQuery>;

    /// ADR-038 §4's capacity ledger: what has been committed against each
    /// offer since genesis (or the last release). ValueQuery: a provider
    /// with no commitments reads as zero, not as "unknown".
    #[pallet::storage]
    #[pallet::getter(fn committed)]
    pub type Committed<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, CapacityCommitment, ValueQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        ResourceAnnounced {
            provider: T::AccountId,
        },
        ResourceRemoved {
            provider: T::AccountId,
        },
        /// The provider's offer gained/updated its declared zone and VM
        /// capability (ADR-038 §4 moving both on-chain).
        ResourceAttributesDeclared {
            provider: T::AccountId,
        },
        /// `amounts` were committed against the provider's offer by a
        /// lease-creating decision (ADR-038 §4's reserve_capacity).
        CapacityReserved {
            provider: T::AccountId,
            cpu: u32,
            ram: u64,
            storage: u64,
        },
        /// `amounts` were released back (lease completed/expired/abandoned,
        /// ADR-038 §4's release_capacity). Saturating: a release can never
        /// legitimately exceed what was reserved but must not panic if
        /// bookkeeping ever drifts.
        CapacityReleased {
            provider: T::AccountId,
            cpu: u32,
            ram: u64,
            storage: u64,
        },
        /// The provider's offer was removed while capacity was still
        /// committed against it: the ledger was cleared with the offer
        /// (do_remove's ADR-038 §4 cleanup). Amounts are what the
        /// clearing removed, for the audit trail.
        CapacityCleared {
            provider: T::AccountId,
            cpu: u32,
            ram: u64,
            storage: u64,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        ProviderNotActive,
        InvalidResources,
        OfferNotFound,
        /// reserve_capacity would push the committed total past the
        /// offer's declared total (ADR-038 §4: checked-add that errors,
        /// never saturates -- silently under-reserving capacity is a
        /// correctness bug, not a bounded display value).
        CapacityExceeded,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::announce_offer())]
        pub fn announce_offer(
            origin: OriginFor<T>,
            cpu: u32,
            ram: u64,
            storage: u64,
            capabilities: BoundedVec<u8, T::MaxCapabilitiesLen>,
        ) -> DispatchResult {
            let provider = ensure_signed(origin)?;
            Self::do_announce(provider, cpu, ram, storage, capabilities)
        }

        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::remove_offer())]
        pub fn remove_offer(origin: OriginFor<T>) -> DispatchResult {
            let provider = ensure_signed(origin)?;
            Self::do_remove(provider)
        }

        /// Publish or replace `provider`'s offer on its behalf. See
        /// Config::AnnounceOrigin's doc comment for why this exists
        /// alongside the self-service call above.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::announce_offer_for())]
        #[allow(clippy::too_many_arguments)]
        pub fn announce_offer_for(
            origin: OriginFor<T>,
            provider: T::AccountId,
            cpu: u32,
            ram: u64,
            storage: u64,
            capabilities: BoundedVec<u8, T::MaxCapabilitiesLen>,
        ) -> DispatchResult {
            T::AnnounceOrigin::ensure_origin(origin)?;
            Self::do_announce(provider, cpu, ram, storage, capabilities)
        }

        /// Withdraw `provider`'s offer on its behalf (e.g. the provider
        /// went stale/inactive or deregistered).
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::remove_offer_for())]
        pub fn remove_offer_for(origin: OriginFor<T>, provider: T::AccountId) -> DispatchResult {
            T::AnnounceOrigin::ensure_origin(origin)?;
            Self::do_remove(provider)
        }

        /// Declare this offer's availability zone (ADR-026) and VM
        /// capability (ADR-033 §7) on-chain, per ADR-038 §4: both facts
        /// must be finalized-state-readable for on-chain scheduling to be
        /// reproducible by any observer, so they move from
        /// heartbeat-only to here. Self-service variant for a provider
        /// that holds its own chain key; the Control Plane bridge uses
        /// declare_offer_attributes_for (same delegation shape as
        /// announce_offer/announce_offer_for, since the Provider Agent
        /// never talks to the chain directly -- AGENTS.md).
        ///
        /// Requires an existing offer: these attributes decorate an
        /// offer, they do not create one. An offer with no declared zone
        /// reads as empty ("" convention), never as a neutral default
        /// that could satisfy a zone constraint.
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::declare_offer_attributes())]
        pub fn declare_offer_attributes(
            origin: OriginFor<T>,
            zone: BoundedVec<u8, T::MaxZoneLen>,
            virtualization_capable: bool,
        ) -> DispatchResult {
            let provider = ensure_signed(origin)?;
            Self::do_declare_attributes(provider, zone, virtualization_capable)
        }

        /// Publish `provider`'s offer attributes on its behalf. See
        /// Config::AnnounceOrigin's doc comment for why this exists
        /// alongside the self-service call above.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::declare_offer_attributes_for())]
        pub fn declare_offer_attributes_for(
            origin: OriginFor<T>,
            provider: T::AccountId,
            zone: BoundedVec<u8, T::MaxZoneLen>,
            virtualization_capable: bool,
        ) -> DispatchResult {
            T::AnnounceOrigin::ensure_origin(origin)?;
            Self::do_declare_attributes(provider, zone, virtualization_capable)
        }
    }

    impl<T: Config> Pallet<T> {
        fn do_announce(
            provider: T::AccountId,
            cpu: u32,
            ram: u64,
            storage: u64,
            capabilities: BoundedVec<u8, T::MaxCapabilitiesLen>,
        ) -> DispatchResult {
            ensure!(
                T::ProviderRegistry::is_active(&provider),
                Error::<T>::ProviderNotActive
            );
            ensure!(
                cpu > 0 && ram > 0 && storage > 0,
                Error::<T>::InvalidResources
            );
            // Replacing an offer PRESERVES its declared attributes
            // (zone, VM capability): those are declared via
            // declare_offer_attributes[_for], not re-sent on every
            // capacity update. Wiping them here would force the bridge to
            // re-declare attributes on every heartbeat sync and would open
            // a race where an attribute silently clears between two
            // calls. A brand-new offer starts with the fail-closed
            // defaults (empty zone, not virtualization-capable).
            //
            // The Committed ledger is likewise preserved across a
            // replacement (PR #218 review M3): silently re-baselining it
            // would forgive commitments that still back live leases. If
            // a replacement shrinks the offer below what is committed,
            // available capacity goes negative by checked subtraction and
            // scheduling must exclude the provider until releases bring
            // it back -- the honest consequence of shrinking an offer you
            // have already promised, not a corruption to paper over.
            let (zone, virtualization_capable) = match Offers::<T>::get(&provider) {
                Some(existing) => (existing.zone, existing.virtualization_capable),
                None => (Default::default(), false),
            };
            Offers::<T>::insert(
                &provider,
                ResourceOffer::<T> {
                    cpu,
                    ram,
                    storage,
                    capabilities,
                    zone,
                    virtualization_capable,
                },
            );
            // ADR-038 §3: a new or replaced offer is an eligibility fact
            // change -- notify the scheduling mirror. A loud failure here
            // (mirror at its bound) reverts the whole announce: the
            // alternative, committing an offer nobody can schedule, is the
            // silent-drop this design refuses.
            T::SchedulableMirror::on_eligibility_changed(&provider)?;
            Self::deposit_event(Event::ResourceAnnounced { provider });
            Ok(())
        }

        fn do_remove(provider: T::AccountId) -> DispatchResult {
            ensure!(
                Offers::<T>::contains_key(&provider),
                Error::<T>::OfferNotFound
            );
            Offers::<T>::remove(&provider);
            // ADR-038 §4's ledger must not outlive the offer it accounts
            // against (PR #218 review M3): with no offer, `Committed` is
            // an orphan that would leak forever -- no lease hook can
            // release capacity against a nonexistent offer, and
            // available = Offers - Committed is undefined without the
            // offer anyway. Clearing it here makes withdrawal complete.
            // The on-chain ledger cannot enforce lease release itself
            // (leases live in pallet-lease/off-chain), so this is the
            // honest cleanup point: a provider withdrawing its offer
            // forfeits any commitments against it, loudly (event) rather
            // than silently leaking them.
            let committed = Committed::<T>::get(&provider);
            if committed.cpu != 0 || committed.ram != 0 || committed.storage != 0 {
                Committed::<T>::remove(&provider);
                Self::deposit_event(Event::CapacityCleared {
                    provider: provider.clone(),
                    cpu: committed.cpu,
                    ram: committed.ram,
                    storage: committed.storage,
                });
            }
            Self::deposit_event(Event::ResourceRemoved {
                provider: provider.clone(),
            });
            // ADR-038 §3: the offer is gone -> the provider is no longer
            // a candidate; the mirror recomputes membership (and this is
            // the cleanup point for its committed ledger, see above).
            T::SchedulableMirror::on_eligibility_changed(&provider)?;
            Ok(())
        }

        fn do_declare_attributes(
            provider: T::AccountId,
            zone: BoundedVec<u8, T::MaxZoneLen>,
            virtualization_capable: bool,
        ) -> DispatchResult {
            Offers::<T>::try_mutate(&provider, |maybe_offer| -> DispatchResult {
                let offer = maybe_offer.as_mut().ok_or(Error::<T>::OfferNotFound)?;
                offer.zone = zone;
                offer.virtualization_capable = virtualization_capable;
                Ok(())
            })?;
            Self::deposit_event(Event::ResourceAttributesDeclared { provider });
            Ok(())
        }

        /// ADR-038 §4's internal capacity-ledger entry points -- NOT
        /// extrinsics (mirroring pallet-reputation's set_dimension_score
        /// internal-only shape): pallet-scheduling calls reserve_capacity
        /// inside schedule_workload's atomic dispatch, and
        /// release_capacity inside abandon_unstarted_lease (unstarted
        /// leases) and inside pallet-lease's terminal-transition hook
        /// (ADR-038 §4, issue #252: every transition into Completed or
        /// Expired releases the lease's committed capacity through
        /// pallet-lease's OnLeaseTerminal seam). No public surface can
        /// touch the ledger directly.
        ///
        /// History: ADR-038 §4 marked this hook "(new, required)" and it
        /// did not exist until issue #252 landed it -- until then a lease
        /// that completed or expired on-chain did NOT release its
        /// committed capacity (only abandon_unstarted_lease and
        /// remove_offer freed the ledger), driving providers toward
        /// permanent NoEligibleProvider. That leak is now closed; the
        /// flag-on prerequisite it was (see pallet-scheduling's
        /// OnChainSchedulingEnabled doc) still also requires issue #253's
        /// measured weights.
        ///
        /// Checked-add against the offer's declared totals, erroring (not
        /// saturating) on would-exceed: silently under-reserving capacity
        /// is a correctness bug, not a bounded display value like
        /// reputation.
        pub fn reserve_capacity(
            provider: &T::AccountId,
            amounts: &CapacityCommitment,
        ) -> DispatchResult {
            let offer = Offers::<T>::get(provider).ok_or(Error::<T>::OfferNotFound)?;
            let current = Committed::<T>::get(provider);
            let new_cpu = current
                .cpu
                .checked_add(amounts.cpu)
                .ok_or(Error::<T>::CapacityExceeded)?;
            ensure!(new_cpu <= offer.cpu, Error::<T>::CapacityExceeded);
            let new_ram = current
                .ram
                .checked_add(amounts.ram)
                .ok_or(Error::<T>::CapacityExceeded)?;
            ensure!(new_ram <= offer.ram, Error::<T>::CapacityExceeded);
            let new_storage = current
                .storage
                .checked_add(amounts.storage)
                .ok_or(Error::<T>::CapacityExceeded)?;
            ensure!(new_storage <= offer.storage, Error::<T>::CapacityExceeded);
            Committed::<T>::insert(
                provider,
                CapacityCommitment {
                    cpu: new_cpu,
                    ram: new_ram,
                    storage: new_storage,
                },
            );
            Self::deposit_event(Event::CapacityReserved {
                provider: provider.clone(),
                cpu: amounts.cpu,
                ram: amounts.ram,
                storage: amounts.storage,
            });
            Ok(())
        }

        /// ADR-038 §4: saturating-sub. A release can never legitimately
        /// exceed what was reserved, but bookkeeping must not panic if it
        /// ever drifts -- excess releases clamp at zero instead. Emits no
        /// event when there is nothing to release (a zero release is a
        /// no-op, not an audit entry).
        ///
        /// Callers: abandon_unstarted_lease (unstarted leases) and
        /// pallet-lease's terminal-transition hook (issue #252, ADR-038
        /// §4): every transition into Completed or Expired releases the
        /// lease's committed amounts through pallet-lease's
        /// OnLeaseTerminal seam, via the runtime bridge.
        pub fn release_capacity(provider: &T::AccountId, amounts: &CapacityCommitment) {
            let current = Committed::<T>::get(provider);
            let released = CapacityCommitment {
                cpu: current.cpu.min(amounts.cpu),
                ram: current.ram.min(amounts.ram),
                storage: current.storage.min(amounts.storage),
            };
            if released.cpu == 0 && released.ram == 0 && released.storage == 0 {
                return;
            }
            Committed::<T>::insert(
                provider,
                CapacityCommitment {
                    cpu: current.cpu.saturating_sub(amounts.cpu),
                    ram: current.ram.saturating_sub(amounts.ram),
                    storage: current.storage.saturating_sub(amounts.storage),
                },
            );
            Self::deposit_event(Event::CapacityReleased {
                provider: provider.clone(),
                cpu: released.cpu,
                ram: released.ram,
                storage: released.storage,
            });
        }
    }
}

#[cfg(test)]
mod tests;
