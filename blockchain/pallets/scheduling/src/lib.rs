#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use pallet::*;

use frame_support::{dispatch::DispatchResult, weights::Weight};
// OQ6's confirmation gate (issue #228 Phase A follow-up) reads the
// lease's on-chain state through the LeaseCreator seam. The seam's value
// type is pallet-lease's OWN LeaseState -- the real enum, not a mirror
// copy, so a variant added upstream can never silently desynchronize the
// gate. This is the one compile dependency scheduling holds on another
// pallet (the owner's OQ6 spec names the type); it is acyclic --
// pallet-lease depends on no other pallet -- and it follows the
// workspace precedent of pallet-escrow depending on pallet-provider-
// registry's concrete types.
use pallet_openinfra_lease::{EndReason, LeaseState};

pub trait WeightInfo {
    /// Weight of one placement that scans `candidates` providers.
    fn schedule_workload(candidates: u32) -> Weight;
    /// Weight of a replica group of `n` replicas carrying `delivery_locators`
    /// locators in total (ADR-038 Amendments 1 and 2), each replica scanning
    /// `candidates` providers.
    fn schedule_replica_group(n: u32, delivery_locators: u32, candidates: u32) -> Weight;
    fn abandon_unstarted_lease() -> Weight;
    fn cancel_unstarted_lease() -> Weight;
    fn confirm_deployed() -> Weight;
    fn set_on_chain_scheduling() -> Weight;
    fn confirm_deployed_by_provider() -> Weight;
}

// Flat stubs -- the workspace's existing pattern (pallet-resource-market
// ships `type WeightInfo = ()` today, and the mock tests here keep it).
// The OpenInfra runtime does NOT use (): it wires SchedulingWeightInfo --
// the MEASURED ADR-038 §3 O(N) weights (issue #253 landed: the
// frame_benchmarking suite in `pallet-scheduling-benchmarks` + its
// `Blockchain / Benchmarks` CI job produced them; the runtime's wiring
// comment names the run and the fitted constants). #253 was a PREREQUISITE
// for flipping ADR-038 §8's flag: extrinsics are feeless today (no
// pallet-transaction-payment), so weights are the only block-stuffing
// defense.
impl WeightInfo for () {
    fn schedule_workload(candidates: u32) -> Weight {
        Weight::from_parts(10_000, 0)
            .saturating_add(Weight::from_parts(100, 0).saturating_mul(u64::from(candidates)))
    }
    fn schedule_replica_group(n: u32, delivery_locators: u32, candidates: u32) -> Weight {
        Self::schedule_workload(candidates)
            .saturating_mul(u64::from(n))
            .saturating_add(
                Weight::from_parts(1_000, 0).saturating_mul(u64::from(delivery_locators)),
            )
    }
    fn abandon_unstarted_lease() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn cancel_unstarted_lease() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn confirm_deployed() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn set_on_chain_scheduling() -> Weight {
        Weight::from_parts(10_000, 0)
    }
    fn confirm_deployed_by_provider() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

// --- ADR-038 §2/§4's narrow seams -------------------------------------
//
// Every cross-pallet fact schedule_workload needs arrives through one of
// these traits, bridged in the runtime -- the same narrow-trait-per-concern
// discipline pallet-escrow's LeaseExists and pallet-provider-registry's
// EscrowPayerInspector already use. Scheduling's storage shapes can
// evolve without touching the bridging crates. The one named exception:
// the LeaseCreator seam's state getter returns pallet-lease's own
// LeaseState (OQ6's confirmation gate -- issue #228 Phase A follow-up),
// a deliberate compile dependency over a mirror copy that could drift.

/// The candidate facts ADR-038 §4 moved on-chain: the declared zone and
/// VM capability (both fail-closed when undeclared) plus the AVAILABLE
/// capacity (declared total minus the committed ledger -- a checked
/// subtraction performed by the resource-market side, never a wrapped
/// number). `None` means "no offer": not a candidate, full stop.
/// The tuple is (zone bytes, virtualization_capable, available cpu
/// millicores, available ram MB, available storage GB).
pub trait CandidateSource<AccountId> {
    fn candidate_info(provider: &AccountId) -> Option<(alloc::vec::Vec<u8>, bool, u32, u64, u64)>;
    /// Whether the provider has an offer, however much of it is reserved.
    fn has_offer(provider: &AccountId) -> bool;
    /// ADR-054: offered GPUs not yet reserved. The default is fail-closed.
    fn available_gpus(_provider: &AccountId) -> u8 {
        0
    }
}

/// ADR-038 §4's capacity ledger, as pallet-resource-market exposes it
/// internally: reserve is checked-add-that-errors past the offer's
/// declared totals; release is saturating. schedule_workload calls reserve
/// inside its own atomic dispatch; abandon_unstarted_lease calls release.
pub trait CapacityLedger<AccountId> {
    fn reserve(provider: &AccountId, cpu: u32, ram: u64, storage: u64) -> DispatchResult;
    fn release(provider: &AccountId, cpu: u32, ram: u64, storage: u64);
    fn reserve_gpus(provider: &AccountId, count: u8) -> DispatchResult;
    fn release_gpus(provider: &AccountId, count: u8);
}

/// The reputation seam. The vector is the on-chain
/// [compute, storage, network, availability, reliability] order of
/// pallet-reputation's ReputationVector -- the same five dimensions, in the
/// same order, as rank.go's ReputationVector. `None` = no record yet: the
/// caller applies the default-vector convention (a provider with no record
/// is not scored as zero -- rank.go's HasReputation handling). max_score /
/// default_score mirror the runtime's MaxReputation/DefaultReputation
/// constants -- the same keep-in-sync-by-hand pair rank.go already carries
/// (its NewRanker constructor parameters exist for exactly this).
pub trait ReputationSource<AccountId> {
    fn reputation_vector(provider: &AccountId) -> Option<[u32; 5]>;
    fn max_score() -> u32;
    fn default_score() -> u32;
}

/// Eligibility is `ProviderStatus::Active` (bonded per ADR-036, not
/// suspended) -- the coarse, slow-changing, consensus-readable fact
/// ADR-038 §1 names. Liveness is deliberately NOT here: a chain node has
/// no network path to a Provider Agent, and "heartbeated recently" is not
/// a consensus fact (ADR-038 §1's named, accepted gap -- issue #62's
/// follow-up concern).
pub trait EligibilitySource<AccountId> {
    fn is_active(provider: &AccountId) -> bool;
}

/// ADR-045 §3's v2 eligibility fact (issue #229 slice 1): whether the
/// provider has published a hybrid encryption key
/// (pallet-provider-registry's `set_encryption_key`). Consulted ONLY
/// for `spec_version == SPEC_VERSION_V2` requests: a provider without a
/// key cannot receive the tenant's encrypted spec envelope, so the chain
/// must not select it for a tenant-signed (v2) workload -- ADR-045 §3:
/// "A provider without an encryption key is not eligible for
/// tenant-signed (v2) workloads; the custodial v1 path is unaffected."
///
/// The `()` default answers false -- fail-closed: a runtime that does
/// not wire the seam cannot schedule v2 workloads at all. v1 never
/// consults it, so the custodial path is untouched by the default.
pub trait EncryptionKeySource<AccountId> {
    fn has_encryption_key(provider: &AccountId) -> bool;
}

impl<AccountId> EncryptionKeySource<AccountId> for () {
    fn has_encryption_key(_: &AccountId) -> bool {
        false
    }
}

/// The lease seam (ADR-038 §2): pallet-lease's internal, non-extrinsic
/// creation entry point, an existence probe (the lease-id allocator skips
/// occupied ids), and -- since OQ6's hardening (issue #228 Phase A
/// follow-up, ADR-047 §4's duration input) -- a state getter both
/// deploy-confirmation writers gate on. pallet-lease remains the ONLY
/// writer of `Leases` regardless of what triggers a new one; the public
/// create_lease extrinsic is untouched.
pub trait LeaseCreator<AccountId, BlockNumber> {
    fn create_lease(
        consumer: AccountId,
        lease_id: u64,
        provider: AccountId,
        resource_hash: [u8; 32],
        duration: BlockNumber,
    ) -> DispatchResult;
    fn lease_exists(lease_id: u64) -> bool;
    /// The lease's on-chain state as pallet-lease records it, for the
    /// deploy-confirmation gate (`ensure_lease_confirmable` below).
    /// `None` = no lease record exists: the gate FAILS CLOSED on it -- a
    /// scheduling record without a lease record is an inconsistency, not
    /// a confirmable lease (in production it cannot arise:
    /// schedule_workload creates both atomically, and pallet-lease never
    /// removes a lease).
    fn lease_state(lease_id: u64) -> Option<LeaseState>;
    /// Ends the term of a lease that never started (ADR-045 Amendment 2:
    /// after abandonment there is no lease left to activate). A no-op for
    /// a lease in any other state. `reason` is what the lease's end record says.
    fn close_unstarted_lease(lease_id: u64, reason: EndReason);
    /// The provider gives up a started lease whose deployment it never
    /// confirmed (ADR-045 Amendment 13): it ends like any lease the provider
    /// closes, so nothing more is billed on it.
    fn close_started_lease(lease_id: u64);
    /// The tenant cancelled this unstarted lease (ADR-045 Amendment 7):
    /// cleanup beyond what abandonment does, such as closing its escrow.
    /// Required, so that no runtime cancels a lease and keeps the tenant's
    /// money locked.
    fn lease_cancelled(lease_id: u64);
}

/// The mirror-maintenance seam (ADR-038 §3): pallet-resource-market and
/// pallet-provider-registry notify scheduling when an eligibility fact
/// changes, through this trait -- scheduling never reaches into their
/// storage, and they hold no dependency on this crate (the runtime bridges
/// it, the codebase's established direction). The `()` impl is the
/// permissive default for mocks and for runtimes that do not wire
/// scheduling.
pub trait SchedulableMirror<AccountId> {
    fn on_eligibility_changed(provider: &AccountId) -> DispatchResult;
}

impl<AccountId> SchedulableMirror<AccountId> for () {
    fn on_eligibility_changed(_provider: &AccountId) -> DispatchResult {
        Ok(())
    }
}

/// The wiring for runtimes that INCLUDE pallet-scheduling: the pallet
/// itself answers the mirror notifications -- on_eligibility_changed is
/// the idempotent membership recompute ADR-038 §3 asks for. Runtimes that
/// include the notifying pallets WITHOUT scheduling use the `()` default
/// above.
impl<T: pallet::Config> SchedulableMirror<T::AccountId> for pallet::Pallet<T> {
    fn on_eligibility_changed(provider: &T::AccountId) -> DispatchResult {
        pallet::Pallet::<T>::on_eligibility_changed(provider)
    }
}

#[cfg(test)]
mod tests;

#[frame_support::pallet]
#[allow(clippy::too_many_arguments)]
pub mod pallet {
    use super::{
        CandidateSource, CapacityLedger, EligibilitySource, EncryptionKeySource, EndReason,
        LeaseCreator, LeaseState, ReputationSource, WeightInfo,
    };
    use alloc::vec::Vec;
    use codec::Encode;
    use frame_support::{
        dispatch::{DispatchErrorWithPostInfo, DispatchResultWithPostInfo, Pays, PostDispatchInfo},
        ensure,
        pallet_prelude::*,
        sp_runtime::traits::{SaturatedConversion, Saturating, Zero},
        traits::{
            tokens::{fungible::MutateHold, Fortitude, Precision},
            ConstU32, EnsureOrigin, Get,
        },
        Blake2_256, StorageHasher,
    };
    use frame_system::pallet_prelude::*;

    // --- ADR-038 §5's integer-only shapes ---------------------------------

    /// schedule_workload's requirements (ADR-038 §5): integer-only, floats
    /// never cross into the runtime. The Control Plane performs the
    /// float->millicores conversion at the boundary -- exactly where rank.go's
    /// cpuMillicores() already sits today, moved one layer lower.
    #[derive(
        Clone,
        Copy,
        Decode,
        DecodeWithMemTracking,
        Encode,
        Eq,
        MaxEncodedLen,
        PartialEq,
        Debug,
        TypeInfo,
    )]
    pub struct BoundedRequirements {
        pub cpu_millicores: u32,
        pub ram_mb: u64,
        pub storage_gb: u64,
        /// ADR-054: whole GPUs, 0 = none. A provider without that many
        /// free GPUs is not a candidate.
        pub gpu_count: u8,
    }

    /// schedule_workload's constraints (ADR-038 §5). `required_zone` empty =
    /// no zone constraint; `min_reputation_bps` 0..=10_000, 0 = no floor, on
    /// the same basis-point convention globalBps already uses; `requires_vm`
    /// fail-closed (an offer that never declared VM capability cannot satisfy
    /// it). max_latency_ms/max_price are dropped at the Control-Plane boundary
    /// -- never enforced anywhere, ADR-038 §1's honest gap, not renamed here.
    ///
    /// Scale note for the Control-Plane boundary: the floor is in BASIS
    /// POINTS (0..=10_000 -- the output scale of globalBps), NOT on rank.go's
    /// MinReputation 0..MaxReputationScore scale. The CP converts
    /// (score * 10_000 / MaxReputation) when it builds the call; that
    /// conversion lands with SchedulingRegistrar.
    ///
    /// Clone/Debug/PartialEq/Eq are MANUAL impls below, not derives: the
    /// derives would attach `T: Clone`-style bounds to the Config type
    /// parameter, and the call macro requires these traits unconditionally
    /// on every extrinsic argument. The fields' own impls (BoundedVec over
    /// u8, u16, bool) are unconditional in the bound type, so the manual
    /// impls carry no T bound either.
    #[derive(Decode, DecodeWithMemTracking, Encode, MaxEncodedLen, TypeInfo)]
    #[scale_info(skip_type_params(T))]
    pub struct BoundedConstraints<T: Config> {
        pub required_zone: BoundedVec<u8, T::MaxZoneLen>,
        pub min_reputation_bps: u16,
        pub requires_vm: bool,
    }

    impl<T: Config> Clone for BoundedConstraints<T> {
        fn clone(&self) -> Self {
            Self {
                required_zone: self.required_zone.clone(),
                min_reputation_bps: self.min_reputation_bps,
                requires_vm: self.requires_vm,
            }
        }
    }

    impl<T: Config> PartialEq for BoundedConstraints<T> {
        fn eq(&self, other: &Self) -> bool {
            self.required_zone == other.required_zone
                && self.min_reputation_bps == other.min_reputation_bps
                && self.requires_vm == other.requires_vm
        }
    }

    impl<T: Config> Eq for BoundedConstraints<T> {}

    impl<T: Config> core::fmt::Debug for BoundedConstraints<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            f.debug_struct("BoundedConstraints")
                .field("required_zone", &self.required_zone)
                .field("min_reputation_bps", &self.min_reputation_bps)
                .field("requires_vm", &self.requires_vm)
                .finish()
        }
    }

    /// One workload profile's fixed-point weights (basis points; the
    /// resource/reputation pair sums to 10_000, the five reputation dimensions
    /// sum to 10_000). Exact structural port of rank.go's ProfileWeights.
    #[derive(Clone, Copy, Decode, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo)]
    pub struct ProfileWeights {
        pub resource_bps: u32,
        pub reputation_bps: u32,
        pub compute_bps: u32,
        pub storage_bps: u32,
        pub network_bps: u32,
        pub availability_bps: u32,
        pub reliability_bps: u32,
    }

    // shared.proto's WorkloadProfile values (WORKLOAD_PROFILE_UNSPECIFIED=0 ..
    // LATENCY_SENSITIVE=4). The Control Plane maps the proto enum to this u8
    // at the same boundary as the float conversion; the runtime never sees the
    // proto.
    pub const PROFILE_UNSPECIFIED: u8 = 0;
    pub const PROFILE_COMPUTE_INTENSIVE: u8 = 1;
    pub const PROFILE_MEMORY_INTENSIVE: u8 = 2;
    pub const PROFILE_STORAGE_INTENSIVE: u8 = 3;
    pub const PROFILE_LATENCY_SENSITIVE: u8 = 4;

    /// schedule_workload's spec-commitment version (ADR-045 §2/§3, issue
    /// #229 slice 1). The workload_id_hash itself CANNOT reveal the
    /// version -- it is a one-way commitment (sha256 of the salted spec
    /// for v2, of the definition+image for v1) -- so the caller declares
    /// which path it submits on, and the chain applies the matching
    /// eligibility rule:
    ///
    /// - `SPEC_VERSION_V1` (1): the custodial path. workload_id_hash is
    ///   the `openinfra-resource-v1` commitment the Control Plane
    ///   computes (worker.go's canonicalResourceHash); no encryption key
    ///   is required of the chosen provider (ADR-045 §3: "the custodial
    ///   v1 path is unaffected").
    /// - `SPEC_VERSION_V2` (2): the tenant-signed path. workload_id_hash
    ///   is the tenant's salted `openinfra-spec-v2` commitment (ADR-045
    ///   §2); the chosen provider MUST have published an encryption key
    ///   ([`EncryptionKeySource`]), or the scan excludes it.
    ///
    /// Any other value is [`Error::InvalidSpecVersion`]: eligibility is
    /// a safety property, not a scoring preference, so unlike the
    /// `profile` argument's rank.go fallback row there is NO silent
    /// fallback -- an undeclared version would silently downgrade the v2
    /// key gate. Judgment call, named in the PR (ADR-045 fixes the
    /// requirement, not the on-chain signal that carries it).
    pub const SPEC_VERSION_V1: u8 = 1;
    pub const SPEC_VERSION_V2: u8 = 2;

    /// ADR-045 §4's delivery bounds (issue #229 slice 2), settled by the
    /// ADR's acceptance: "`delivery` holds at most two locators of 128
    /// bytes". Crate-level constants, NOT Config knobs -- the same judgment
    /// [`PROFILE_WEIGHTS`] makes: an ADR-settled bound is strictly stronger
    /// than a runtime-tunable one, and growing it is an ADR change, not a
    /// governance flip.
    pub const MAX_DELIVERY_LOCATORS: u32 = 2;
    pub const MAX_DELIVERY_LOCATOR_LEN: usize = 128;

    /// schedule_workload's bounded `delivery` argument (ADR-045 §4, issue
    /// #229 slice 2): up to [`MAX_DELIVERY_LOCATORS`] mailbox locators,
    /// each exactly [`MAX_DELIVERY_LOCATOR_LEN`] bytes.
    ///
    /// A locator names a PUBLIC service endpoint (a mailbox, ADR-045 §4)
    /// -- never a person or a home address (ADR-012 §3's one-way rule);
    /// the chain stores it as opaque bounded bytes and validates no
    /// content beyond the bound. Locators shorter than the bound are
    /// zero-padded by the caller: the fixed-array element makes ">128
    /// bytes" unrepresentable at the type level (a wire-level bound
    /// violation fails SCALE decoding before dispatch, so there is no
    /// dispatchable error for it -- the same convention the call's
    /// argument bounds use repo-wide).
    ///
    /// OPTIONAL in substance, PRESENT in shape: the custodial v1 path
    /// has no mailbox, so an EMPTY argument is the "no delivery" value
    /// (v1 intact -- an empty argument writes nothing, see
    /// [`DeliveryLocators`]). No `Option` wrapper: the empty vector IS
    /// the None case, one less encoding layer and one less ambiguous
    /// state. Judgment call, named in the PR (ADR-045 §4 says the call
    /// "gains a bounded delivery argument" without prescribing the
    /// empty encoding).
    pub type BoundedDelivery =
        BoundedVec<[u8; MAX_DELIVERY_LOCATOR_LEN], ConstU32<MAX_DELIVERY_LOCATORS>>;

    /// The scoring table, indexed by the profile u8 above -- an exact port of
    /// rank.go's DefaultProfileWeights plus its fallbackWeights, values
    /// unchanged. Judgment call (named in the slice's PR): ADR-038 §1 says
    /// "ProfileWeights becomes parameter_types! constants"; a crate-level const
    /// table is strictly stronger than what the ADR asks (not even
    /// runtime-tunable), and matches rank.go's own stated philosophy -- weights
    /// "documented per profile rather than tuned at runtime, so a placement
    /// decision's weights are always the ones committed to source control".
    /// The Go/Rust keep-in-sync obligation is guarded by the parity contract
    /// test ADR-038 §7 requires.
    pub const PROFILE_WEIGHTS: [ProfileWeights; 5] = [
        // Index 0 -- UNSPECIFIED, and the fallback for any profile value this
        // table does not know (rank.go's fallbackWeights: a future profile
        // added to the enum without a matching entry must still rank sanely,
        // not divide by an unweighted zero).
        ProfileWeights {
            resource_bps: 5000,
            reputation_bps: 5000,
            compute_bps: 2000,
            storage_bps: 2000,
            network_bps: 2000,
            availability_bps: 2500,
            reliability_bps: 1500,
        },
        // 1 -- COMPUTE_INTENSIVE
        ProfileWeights {
            resource_bps: 6000,
            reputation_bps: 4000,
            compute_bps: 5000,
            storage_bps: 500,
            network_bps: 500,
            availability_bps: 3000,
            reliability_bps: 1000,
        },
        // 2 -- MEMORY_INTENSIVE
        ProfileWeights {
            resource_bps: 6000,
            reputation_bps: 4000,
            compute_bps: 2000,
            storage_bps: 1000,
            network_bps: 500,
            availability_bps: 3500,
            reliability_bps: 3000,
        },
        // 3 -- STORAGE_INTENSIVE
        ProfileWeights {
            resource_bps: 6000,
            reputation_bps: 4000,
            compute_bps: 500,
            storage_bps: 5000,
            network_bps: 500,
            availability_bps: 3000,
            reliability_bps: 1000,
        },
        // 4 -- LATENCY_SENSITIVE
        ProfileWeights {
            resource_bps: 5000,
            reputation_bps: 5000,
            compute_bps: 1000,
            storage_bps: 500,
            network_bps: 5000,
            availability_bps: 2500,
            reliability_bps: 1000,
        },
    ];

    /// A provider's committed capacity, as schedule_workload reserved it --
    /// what abandon_unstarted_lease releases, and what makes the reservation
    /// auditable after the fact.
    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct SchedulingRecord<T: Config> {
        pub workload_id_hash: [u8; 32],
        pub provider: T::AccountId,
        pub cpu: u32,
        pub ram: u64,
        pub storage: u64,
        pub scheduled_at: BlockNumberFor<T>,
    }

    /// The lease-id space on-chain scheduling allocates from starts here.
    /// Manually-created leases (the Control Plane's Postgres sequence, or any
    /// direct create_lease caller) pick their own ids from the low range;
    /// partitioning the spaces makes collisions between the two paths a
    /// deliberate act rather than an accident. Judgment call (named in the
    /// PR): ADR-038 §2 does not specify lease-id allocation for
    /// schedule_workload -- this is the implementation-level resolution.
    pub const LEASE_ID_SPACE_BASE: u64 = pallet_openinfra_lease::RESERVED_ID_BASE;

    /// The bound on the occupied-id skip loop in lease-id allocation. The loop
    /// is bounded because runtime code may not iterate an unbounded set
    /// (blockchain/AGENTS.md); exhaustion is astronomically unlikely inside a
    /// partitioned 2^32-wide space and fails loudly when it does.
    pub const LEASE_ID_SKIP_LIMIT: u64 = 1024;

    /// The balance type this pallet's currency moves -- the deposit
    /// constants ([`Config::SchedulingDeposit`]) are denominated in it.
    pub type BalanceOf<T> =
        <<T as Config>::Currency as frame_support::traits::tokens::fungible::Inspect<
            <T as frame_system::Config>::AccountId,
        >>::Balance;

    /// A reason for the pallet placing a hold on funds (ADR-046 §3, issue
    /// #230). `construct_runtime!` folds this into the runtime's
    /// `RuntimeHoldReason` (the `From` impl the runtime's derived enum
    /// carries), so the deposit is tagged distinctly from bonds and
    /// escrow reservations -- ADR-046 §3's "a dedicated hold reason,
    /// never `Currency::reserve`".
    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The per-lease [`SchedulingDeposit`](Config::SchedulingDeposit):
        /// held from the caller at schedule_workload, released when the
        /// lease reaches a terminal state, is completed, or is abandoned
        /// (ADR-046 §3's release list, verbatim).
        #[codec(index = 0)]
        SchedulingDeposit,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type Eligibility: EligibilitySource<Self::AccountId>;
        /// ADR-045 §3's v2 eligibility fact (issue #229 slice 1): the
        /// runtime bridges this to pallet-provider-registry's
        /// `EncryptionKeys` map. Only `SPEC_VERSION_V2` requests consult
        /// it; see the trait's doc for the fail-closed `()` default.
        type EncryptionKey: EncryptionKeySource<Self::AccountId>;
        type CandidateSource: CandidateSource<Self::AccountId>;
        type CapacityLedger: CapacityLedger<Self::AccountId>;
        type Reputation: ReputationSource<Self::AccountId>;
        type LeaseCreator: LeaseCreator<Self::AccountId, BlockNumberFor<Self>>;
        /// ADR-038 §8's rollback flag origin: the on-chain scheduling
        /// master switch and the deploy-confirmation report (a trusted
        /// relayer stating an Agent-confirmed deployment -- the same trust
        /// boundary pallet-lease's LeaseOrigin already carries for lease
        /// transitions). schedule_workload itself is deliberately
        /// permissionless (ADR-038 §2): the chain, not the caller, picks
        /// the provider.
        type SchedulingModeOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// ADR-038 §3's bounded candidate mirror capacity (proposed 1024).
        #[pallet::constant]
        type MaxSchedulableProviders: Get<u32>;
        #[pallet::constant]
        type MaxZoneLen: Get<u32>;
        /// ADR-038 §2's abandon window: blocks after scheduling before an
        /// unconfirmed lease's capacity may be released.
        #[pallet::constant]
        type DeploymentTimeout: Get<BlockNumberFor<Self>>;
        /// ADR-045 Amendment 7: a tenant cancelling an unstarted lease fewer
        /// than this many blocks after scheduling loses `SchedulingDeposit`.
        #[pallet::constant]
        type CancelFeeWindow: Get<BlockNumberFor<Self>>;
        /// ADR-046 §3 (issue #230): the currency the per-lease scheduling
        /// deposit is held in -- [`MutateHold`] only, never
        /// `Currency::reserve` (the ADR's words: a plain reserve would be
        /// indistinguishable from bonds and escrow). The runtime wires
        /// pallet-balances, whose holds are tagged per
        /// [`HoldReason`]; the ADR-036 §5 role guards read bookkeeping
        /// maps (ProviderBonds / PayerOpenEscrowCount / Validators), not
        /// the reserved balance, so they ignore held deposits -- verified
        /// for this runtime's wiring (see the runtime's own guard tests).
        type Currency: MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        /// The overarching hold reason (the runtime's derived
        /// `RuntimeHoldReason`): the pallet's [`HoldReason`] folds into it
        /// through the `construct_runtime!`-generated `From` impl.
        type RuntimeHoldReason: From<HoldReason>;
        /// ADR-046 §3's fixed part of the per-lease scheduling deposit:
        /// held from the caller at schedule_workload, released when the
        /// lease reaches a terminal state, is completed, or is abandoned.
        /// ADR-046 §6: set at implementation, documented next to the
        /// runtime's economic constants -- 10 = 1% of MinProviderStake,
        /// the per-lease floor.
        #[pallet::constant]
        type SchedulingDeposit: Get<BalanceOf<Self>>;
        /// ADR-046 §3's per-byte part of the scheduling deposit, priced
        /// per 100 bytes of the `delivery` argument's SCALE encoding
        /// (integer-only, AGENTS.md: a fraction-per-byte constant is not
        /// representable; the ceiling division rounds any non-empty
        /// delivery up to the next whole 100-byte step). An EMPTY
        /// delivery (the custodial v1 shape) pays the fixed part only --
        /// the per-byte part exists to cover ADR-045's locators.
        #[pallet::constant]
        type SchedulingDepositPerHundredBytes: Get<BalanceOf<Self>>;
        /// ADR-046 §4's per-account bound on unconfirmed scheduled
        /// leases (proposed 16): the Sybil cost grows linearly with the
        /// attack's size because every account must be funded for fees
        /// and deposits; this bound caps how many leases one account can
        /// keep in the unconfirmed queue at once.
        #[pallet::constant]
        type MaxPendingPerConsumer: Get<u32>;
        /// ADR-038 Amendment 1 / ADR-056 §4 Phase 1: the most replicas one
        /// `schedule_replica_group` call may place. Also bounds the stored
        /// group record and the group's event payload.
        #[pallet::constant]
        type MaxReplicasPerGroup: Get<u32>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    /// ADR-038 Amendment 1: the stored group record.
    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct ScheduledGroup<T: Config> {
        /// Blake2-256 of every argument that follows the group commitment,
        /// SCALE-encoded in call order. A replay must match it, so no term of
        /// the group can change under a commitment already used. The record
        /// is permanent, so it keeps this hash and not the deliveries.
        pub request_hash: [u8; 32],
        pub workload_id_hashes: BoundedVec<[u8; 32], T::MaxReplicasPerGroup>,
        pub lease_ids: BoundedVec<u64, T::MaxReplicasPerGroup>,
    }

    /// The forward idempotency index's value: the lease the chain decided
    /// for a workload_id_hash, and the consumer that submitted it. The
    /// consumer rides in the PERMANENT forward index -- not only in
    /// SchedulingRecord, which abandon_unstarted_lease removes -- so the
    /// replay contract (same consumer: Ok no-op; different consumer:
    /// WorkloadIdTaken) stays answerable for the index's whole life.
    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct ScheduledWorkload<T: Config> {
        pub lease_id: u64,
        pub consumer: T::AccountId,
    }

    /// ADR-038 §2's idempotency key: workload_id_hash (the canonical
    /// resource hash the Control Plane already computes -- sha256 of the
    /// workload definition commitment) -> the lease the chain decided and
    /// the consumer that submitted it. The key names one workload
    /// commitment exactly once, and only its consumer may replay it.
    #[pallet::storage]
    #[pallet::getter(fn scheduled_workload)]
    pub type ScheduledWorkloads<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], ScheduledWorkload<T>, OptionQuery>;

    /// ADR-038 Amendment 1: one record per consumer and group commitment, the
    /// idempotency key of `schedule_replica_group`. A replay of the same
    /// request is an Ok no-op. The consumer is part of the key, so nobody can
    /// use up another consumer's commitment by submitting it first.
    #[pallet::storage]
    pub type ScheduledGroups<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        [u8; 32],
        ScheduledGroup<T>,
        OptionQuery,
    >;

    /// The reverse index: lease -> its scheduling record. One-shot per
    /// lease (abandon removes it); the forward index above is permanent
    /// (a workload is scheduled exactly once, by definition -- ADR-038 §2).
    #[pallet::storage]
    #[pallet::getter(fn scheduled_lease)]
    pub type ScheduledLeases<T: Config> =
        StorageMap<_, Blake2_128Concat, u64, SchedulingRecord<T>, OptionQuery>;

    /// Whole GPUs reserved for a scheduled lease (ADR-054). Absent = 0. The
    /// Agent reads it so a delivered spec cannot ask for more than the chain
    /// reserved.
    #[pallet::storage]
    #[pallet::getter(fn scheduled_gpus)]
    pub type ScheduledGpus<T: Config> = StorageMap<_, Blake2_128Concat, u64, u8, ValueQuery>;

    /// ADR-045 §4's per-lease delivery locators (issue #229 slice 2):
    /// schedule_workload's `delivery` argument, stored per lease and
    /// removed when the workload ends.
    ///
    /// A SEPARATE map, not a [`SchedulingRecord`] field: (a) no stored
    /// record changes shape, so no storage migration rides this addition
    /// (the #248/#249 lesson -- a widened record without a version gate
    /// decodes unsafely); (b) the record must SURVIVE terminalization
    /// (settle_provider_reward reads it -- terminalization releases the
    /// hook's effects but never removes the record), so a locator stored
    /// inside it could not be "removed when the lease ends" without
    /// rewriting a record settlement reads; (c) the Agent's poll surface
    /// (ADR-044 Phase B) is one dedicated map lookup, keyed exactly like
    /// the sibling lease maps.
    ///
    /// ABSENT = no delivery: an empty `delivery` argument (the custodial
    /// v1 shape) writes NOTHING -- the v1 path's storage footprint is
    /// byte-identical to before this argument existed. Removal happens
    /// at BOTH ends of a workload's on-chain life: issue #252's terminal
    /// hook (Completed/Expired -- the ADR's "removed when the lease
    /// ends", via the runtime's LeaseTerminalBridge) and
    /// abandon_unstarted_lease (the scheduling-side end: an abandoned
    /// lease is `Created` forever -- the transition table has no terminal
    /// arm out of Created -- so a hook-only removal would orphan its
    /// locators permanently). Both paths go through
    /// [`Pallet::clear_delivery_locators`], which is idempotent.
    #[pallet::storage]
    #[pallet::getter(fn delivery_locators)]
    pub type DeliveryLocators<T: Config> =
        StorageMap<_, Blake2_128Concat, u64, BoundedDelivery, OptionQuery>;

    /// ADR-038 §3's bounded, enumerable mirror of the eligible-provider
    /// set -- the O(N) scan surface schedule_workload iterates. Maintained
    /// on every offer announce/remove and eligibility status change via
    /// on_eligibility_changed, mirroring network-validator's
    /// ActiveValidatorSet pattern (the precedent ADR-038 §3 names).
    #[pallet::storage]
    #[pallet::getter(fn schedulable_providers)]
    pub type SchedulableProviders<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxSchedulableProviders>, ValueQuery>;

    /// ADR-038 §8's rollback flag. Default OFF: the off-chain scheduler
    /// stays operable for one release behind it; root flips it on only
    /// once the on-chain path is proven. A flip is a governance act, not
    /// an automatic one.
    ///
    /// PREREQUISITES before root flips this on -- a governance act with
    /// real consequences, not an experiment toggle:
    /// - Issue #252's release hook: LANDED. pallet-lease's OnLeaseTerminal
    ///   hook (Active -> Completed, Active -> Expired, and Disputed ->
    ///   Completed) releases the lease's committed capacity into
    ///   pallet-resource-market and records its terminal block here
    ///   (ADR-047 §4). Without it, every completed or expired on-chain
    ///   lease leaked its committed capacity permanently (only
    ///   abandon_unstarted_lease released), driving
    ///   providers toward permanent NoEligibleProvider.
    /// - Issue #253: LANDED -- the frame_benchmarking suite
    ///   (`pallet-scheduling-benchmarks`) + its `Blockchain / Benchmarks`
    ///   CI job + the MEASURED weights (`SchedulingWeightInfo` in the
    ///   runtime, wired from the CI run's fitted analysis: base + N x
    ///   per_candidate, reads 9 + 4n -- the production per-candidate read
    ///   set) replaced the derivation #250 shipped. Together with #252's
    ///   hook (#272, merged), both prerequisites are satisfied at merge;
    ///   the flag stays OFF until the owner flips it -- a governance act,
    ///   not an automatic one.
    #[pallet::storage]
    #[pallet::getter(fn on_chain_scheduling_enabled)]
    pub type OnChainSchedulingEnabled<T: Config> = StorageValue<_, bool, ValueQuery>;

    /// The deploy-confirmed marker (ADR-038 §2's abandon precondition).
    /// 0 = unconfirmed (ValueQuery default). Written by confirm_deployed
    /// from the trusted-relayer origin -- the resolution of ADR §2's
    /// "deploy-confirmed marker (§7 defines exactly what marks it
    /// confirmed)" reference, which §7 never actually defines: no chain-side
    /// deploy-confirmation signal exists today (the Agent never talks to
    /// the chain), so the marker is a root-gated report of the
    /// Agent-confirmed deployment the Control Plane already requires before
    /// RUNNING (AGENTS.md). A false report is publicly falsifiable on-chain
    /// state -- the same trust class as pallet-lease's root-wrapped
    /// transitions, not a new one. Judgment call, named in the PR.
    ///
    /// Since ADR-044 §2 (issue #228 Phase A) the marker has TWO writers:
    /// confirm_deployed (the trusted relayer, kept for one release) and
    /// confirm_deployed_by_provider (the scheduled provider itself). Both
    /// write this same marker and emit the same DeployConfirmed event, so
    /// every existing reader keeps working unchanged.
    #[pallet::storage]
    #[pallet::getter(fn deploy_confirmation)]
    pub type DeployConfirmations<T: Config> =
        StorageMap<_, Blake2_128Concat, u64, BlockNumberFor<T>, ValueQuery>;

    /// ADR-047 §4's duration input: the block at which each lease became
    /// terminal (Completed or Expired). §4's reward duration runs "from
    /// the deploy-confirmation block to the block the lease became
    /// terminal (the lease records that block; a small storage addition)"
    /// -- this map is that addition, kept in pallet-scheduling next to
    /// the scheduling records settle_provider_reward reads.
    ///
    /// The writer is issue #252's hook (landed): pallet-lease's
    /// update_lease_state, at the Active/Disputed -> Completed/Expired
    /// transitions, calls record_terminal_lease_block below through its
    /// OnLeaseTerminal seam -- the same single insertion point that also
    /// calls release_capacity. The entry stays idempotent (first-write-
    /// wins) so a hypothetical re-fire cannot move a recorded block.
    /// Leases with no scheduling record (never scheduled on-chain) get
    /// their terminal block recorded too: the block is a property of the
    /// lease, and the write is inert for leases no settlement will read.
    #[pallet::storage]
    #[pallet::getter(fn terminal_lease_block)]
    pub type TerminalLeaseBlocks<T: Config> =
        StorageMap<_, Blake2_128Concat, u64, BlockNumberFor<T>, OptionQuery>;

    /// The on-chain scheduling lease-id allocator's cursor. Lazily
    /// initialized to LEASE_ID_SPACE_BASE on first use (0 = unset).
    #[pallet::storage]
    #[pallet::getter(fn next_lease_id)]
    pub type NextLeaseId<T: Config> = StorageValue<_, u64, ValueQuery>;

    /// ADR-046 §4 (issue #230): the consumer's unconfirmed scheduled
    /// leases -- the bounded set schedule_workload's per-account cap
    /// counts. A lease enters at its FIRST (non-replay) submission and
    /// leaves at any of its three ends: deploy-confirmation (either
    /// writer -- "unconfirmed" is this codebase's DeployConfirmations
    /// marker), abandonment, or terminalization (the #252 hook's new
    /// fourth effect, through the runtime bridge's
    /// `release_scheduling`). Removal is by value from a bounded set, so
    /// every end is idempotent and a double-end cannot underflow anyone.
    ///
    /// A `BoundedVec` rather than a bare counter: the cap check and the
    /// set are the same storage item (no second source of truth to
    /// drift), and removal-by-value is self-correcting where a counter
    /// would need per-end exactness. Empty set = the key is removed
    /// (storage hygiene: an account that scheduled and finished every
    /// lease leaves nothing behind).
    #[pallet::storage]
    #[pallet::getter(fn pending_leases)]
    pub type PendingLeases<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<u64, T::MaxPendingPerConsumer>,
        ValueQuery,
    >;

    /// ADR-046 §3 (issue #230): the per-lease scheduling deposit amount,
    /// held from the caller under [`HoldReason::SchedulingDeposit`]. The
    /// hold itself is per-(reason, account) in pallet-balances -- several
    /// leases' deposits aggregate into one hold entry -- so the per-lease
    /// amounts live here, keyed by lease, and each lease's release
    /// unholds exactly its own recorded amount. Removed at the same three
    /// ends as the [`PendingLeases`] entry's deposit-relevant two
    /// (terminalization and abandonment -- confirmation does NOT release
    /// a deposit: the lease's state outlives the confirmation, ADR-046
    /// §3's release list is "terminal state, completed, or abandoned").
    #[pallet::storage]
    #[pallet::getter(fn scheduling_deposit)]
    pub type SchedulingDeposits<T: Config> =
        StorageMap<_, Blake2_128Concat, u64, BalanceOf<T>, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        /// The chain decided: `provider` runs `workload_id_hash` under the
        /// new lease, with a committed-capacity reservation of the
        /// requirements. total_bps is the winning score -- any observer
        /// recomputing the pure function against this block's finalized
        /// state derives the identical figure (ADR-038 §2's
        /// reproducibility claim, made auditable).
        ///
        /// `delivery` (ADR-045 §4, issue #229 slice 2) is the bounded
        /// mailbox-locator argument as submitted -- empty for the
        /// custodial v1 shape. Carrying it keeps the scheduling decision
        /// self-describing on-chain (an observer sees what delivery was
        /// committed without a storage read). Bounded by the type (at
        /// most 2 x 128 bytes + prefix) and public-endpoint-only by
        /// construction: a locator names a public service, never a
        /// person (ADR-012 §3's one-way rule). No decoder exists
        /// anywhere in the repository today (the Agent's pull watcher
        /// discovers the decision through the ScheduledLeases STORAGE
        /// map, deliberately not by walking events -- pull.rs's module
        /// doc), so the field addition breaks no consumer.
        WorkloadScheduled {
            who: T::AccountId,
            workload_id_hash: [u8; 32],
            lease_id: u64,
            provider: T::AccountId,
            total_bps: u32,
            delivery: BoundedDelivery,
        },
        /// ADR-038 Amendment 1: a replica group was placed. `lease_ids` is
        /// in replica-index order; each replica also emitted its own
        /// `WorkloadScheduled`.
        ReplicaGroupScheduled {
            who: T::AccountId,
            group_commitment: [u8; 32],
            lease_ids: Vec<u64>,
        },
        /// An unconfirmed lease past DeploymentTimeout had its committed
        /// capacity released (the orchestrator's MarkFailed path is the
        /// intended caller -- ADR-038 §2).
        LeaseAbandoned {
            lease_id: u64,
            provider: T::AccountId,
            cpu: u32,
            ram: u64,
            storage: u64,
        },
        /// The tenant cancelled a lease that had not started (ADR-045
        /// Amendment 7). `deposit_burned` is zero after `CancelFeeWindow`.
        LeaseCancelled {
            lease_id: u64,
            consumer: T::AccountId,
            provider: T::AccountId,
            deposit_burned: BalanceOf<T>,
        },
        /// A deployment the Agent authoritatively confirmed, reported by
        /// the trusted relayer origin. Blocks abandon_unstarted_lease for
        /// this lease.
        DeployConfirmed {
            lease_id: u64,
            at: BlockNumberFor<T>,
        },
        /// ADR-038 §8's rollback flag moved.
        OnChainSchedulingToggled { enabled: bool },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// The rollback flag is off: on-chain scheduling is not
        /// authoritative yet (ADR-038 §8).
        OnChainSchedulingDisabled,
        /// No candidate in the bounded set is Active, satisfies every hard
        /// constraint, and has sufficient available capacity (ADR-038 §2's
        /// NoEligibleProvider -- the on-chain analog of today's NO_CAPACITY
        /// retry path). Nothing was committed.
        NoEligibleProvider,
        /// The lease has no scheduling record (unknown, or already
        /// abandoned -- abandonment is one-shot).
        UnknownLease,
        /// The workload_id_hash already belongs to a lease submitted by a
        /// DIFFERENT consumer: ADR-038 §2's idempotency key names one
        /// workload commitment exactly once, so only its consumer may
        /// replay it. A different caller is not retrying its own
        /// submission -- it would be claiming a decision the chain made
        /// for someone else, which the permissionless model forbids.
        WorkloadIdTaken,
        /// The lease's deployment was confirmed; its capacity is no longer
        /// abandonable.
        AlreadyDeployConfirmed,
        /// DeploymentTimeout has not elapsed since scheduling.
        DeploymentTimeoutNotElapsed,
        /// The bounded mirror is full: a new eligible provider cannot be
        /// admitted. ADR-038 §3 names growth past the bound as out of
        /// scope (sharding / DHT discovery are later stages); the failure
        /// is loud rather than silently dropping the provider from
        /// schedulability.
        TooManySchedulableProviders,
        /// The lease-id allocator exhausted its bounded skip loop.
        /// Astronomically unlikely inside the partitioned id space; loud
        /// rather than unbounded.
        LeaseIdAllocationFailed,
        /// min_reputation_bps above the 10_000 basis-point ceiling: a
        /// floor no vector can ever reach would be a silently-empty
        /// candidate set, so it is rejected as caller error.
        InvalidMinReputationBps,
        /// spec_version is neither [`SPEC_VERSION_V1`] nor
        /// [`SPEC_VERSION_V2`]: the chain applies the v2
        /// encryption-key eligibility only to declared v2 requests, and
        /// an undeclared version would silently downgrade that gate --
        /// fail-closed rejection, no fallback row (see the constants'
        /// doc for why the `profile` argument's fallback convention does
        /// not apply here).
        InvalidSpecVersion,
        /// The signer of confirm_deployed_by_provider is not the provider
        /// named in the lease's scheduling record (ADR-044 §2): only the
        /// scheduled provider itself may report its own deployment.
        NotTheScheduledProvider,
        /// OQ6's confirmation gate (issue #228 Phase A follow-up;
        /// ADR-047 §4's duration input): the lease's on-chain state is
        /// terminal -- Completed or Expired -- or no lease record exists
        /// to prove aliveness (the gate fails closed on absence). The
        /// deploy-confirmation marker feeds settle_provider_reward's
        /// eligibility, and §4's reward duration runs FROM the
        /// confirmation block TO the block the lease became terminal, so
        /// a marker written after (or without a provable) terminalization
        /// would make that duration meaningless -- and would let a
        /// provider retroactively manufacture deployment evidence for a
        /// lease it let die. A Created lease is refused too
        /// (LeaseNotStarted). Disputed is NOT terminal (pallet-lease's only
        /// exit from it is Completed), and what gates settlement of a
        /// disputed lease is ADR-047 Amendment 1's payment conditions --
        /// not the marker. Refusing to confirm Disputed leases would
        /// hand any LeaseOrigin holder a permanent reward-denial vector:
        /// move Active -> Disputed before the provider's confirmation
        /// lands, and since Disputed -> Completed is the only exit and
        /// Completed is terminal, the provider could never write the
        /// marker §4's eligibility requires -- even when the dispute
        /// resolution pays the provider.
        LeaseTerminalOrExpired,
        /// ADR-046 §4 (issue #230): the caller already has
        /// `MaxPendingPerConsumer` unconfirmed scheduled leases. The
        /// bound is per-account and fail-closed: wait for one of the
        /// pending leases to reach an end (confirmation, abandonment,
        /// terminalization) before scheduling another.
        TooManyPendingLeases,
        /// ADR-046 §3 (issue #230): the caller's free balance cannot
        /// cover the scheduling deposit's hold (the hold is Exact --
        /// an unfunded or under-funded account's schedule_workload is
        /// refused, which is the anti-spam half of the deposit: fees
        /// price block space, the deposit locks capital per lease). The
        /// hold's own TokenError detail is not part of this pallet's
        /// error space; the named refusal is.
        InsufficientDepositFunds,
        /// The lease is still `Created`: the provider activates it before
        /// confirming its deployment (see ensure_lease_confirmable).
        LeaseNotStarted,
        /// Only the tenant who scheduled the lease may cancel it.
        NotTheLeaseConsumer,
        /// Only a lease that is still `Created` can be cancelled: an active
        /// one is ended with `request_completion`.
        LeaseNotCancellable,
        /// ADR-038 Amendment 1: fewer distinct eligible providers than
        /// replicas. Refused whole, never a smaller group (ADR-056 Q2).
        InsufficientDistinctProviders,
        /// A replica group must name at least one replica.
        EmptyReplicaGroup,
        /// Two replicas of one group name the same workload hash.
        DuplicateReplicaHash,
        /// The caller already used this group commitment for a request that
        /// differs in at least one argument.
        GroupCommitmentTaken,
        /// The group's lease list exceeded MaxReplicasPerGroup. Unreachable
        /// once the input is bounded by the same constant; kept as a named
        /// refusal rather than a panic.
        ReplicaGroupBoundExceeded,
        /// A tenant-signed (v2) group needs exactly one delivery per replica.
        DeliveriesLengthMismatch,
        /// A replica of a tenant-signed (v2) group has a delivery with no
        /// locator, so its provider would have nowhere to fetch the spec.
        EmptyReplicaDelivery,
        /// A custodial (v1) group takes no delivery argument.
        CustodialGroupTakesNoDelivery,
        /// The lease is disputed: it ends with its term or with the ruling.
        LeaseDisputed,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// ADR-038 §2's single decision extrinsic: permissionless
        /// (ensure_signed -- the caller supplies inputs, the runtime
        /// computes the output as a pure function of those inputs plus
        /// finalized state; no argument lets a caller name, bias toward,
        /// or exclude a specific provider), idempotent on
        /// workload_id_hash for its submitting consumer (a replay by
        /// anyone else is WorkloadIdTaken -- the key names one commitment
        /// exactly once), and atomic (decision + capacity reservation +
        /// lease creation commit in one dispatch or not at all).
        ///
        /// Judgment call (ADR-038 §5's signature gap): the extrinsic
        /// carries a `profile: u8` selector (shared.proto's WorkloadProfile
        /// values) because the scoring function is profile-weighted and the
        /// ADR's BoundedRequirements/BoundedConstraints carry no profile --
        /// the runtime cannot recover it from workload_id_hash (one-way).
        /// The Control Plane maps the proto enum at the same boundary as
        /// the float conversion. An unknown profile value falls back to the
        /// fallback weight row (rank.go's documented convention), never an
        /// error.
        ///
        /// ADR-045 §1/§2 (issue #229 slice 1): the SIGNER of this
        /// extrinsic is the workload's identity -- a tenant that signs
        /// its own request becomes the lease's `consumer` (the runtime
        /// already records whoever signs; no identity change was needed,
        /// ADR-045 §1's "no runtime change"), and the custodial path
        /// keeps recording the bridge. The trailing `spec_version: u8`
        /// declares which commitment the hash is (see the
        /// SPEC_VERSION_V1/V2 constants): the hash itself is one-way and
        /// cannot reveal it, and v2 requests additionally require the
        /// chosen provider to have published an encryption key (ADR-045
        /// §3's eligibility). The salted v2 commitment itself
        /// (sha256("openinfra-spec-v2\0" || spec_bytes)) is computed
        /// OFF-chain by the tenant -- the chain only ever stores the
        /// 32-byte result, which flows unchanged into the lease's
        /// resource_hash (ADR-045 §2: no new storage field, and ADR-038
        /// §2's idempotency key keeps working -- a retry with the same
        /// bytes is the same request).
        ///
        /// ADR-045 §4 (issue #229 slice 2): the trailing `delivery`
        /// argument is the workload's bounded mailbox delivery -- up to
        /// [`MAX_DELIVERY_LOCATORS`] locators of [`MAX_DELIVERY_LOCATOR_LEN`]
        /// bytes each (see [`BoundedDelivery`]). An EMPTY argument is the
        /// custodial v1 shape: no mailbox, nothing stored, the v1 path's
        /// storage footprint byte-identical to before the argument
        /// existed. A non-empty argument is stored per lease in
        /// [`DeliveryLocators`] and removed when the workload ends (the
        /// #252 terminal hook and abandon_unstarted_lease -- see that
        /// map's doc). The argument is ORTHOGONAL to spec_version: the
        /// ADR ties delivery to the mailbox channel, not to the
        /// commitment version, and a v1 request carrying locators is
        /// stored exactly like a v2 one (judgment call, named in the
        /// PR). Idempotent replays ignore it (the replay check returns
        /// before any argument is read -- the FIRST submission's delivery
        /// is the one on record).
        ///
        /// ADR-046 Amendment 3: the call is declared, and its fee withdrawn,
        /// at the bound of the candidate set, and it pays for the candidates
        /// it scanned. A refusal pays the same way, and a replay scans none.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::schedule_workload(T::MaxSchedulableProviders::get()))]
        #[allow(clippy::too_many_arguments)]
        pub fn schedule_workload(
            origin: OriginFor<T>,
            workload_id_hash: [u8; 32],
            profile: u8,
            requirements: BoundedRequirements,
            constraints: BoundedConstraints<T>,
            duration: BlockNumberFor<T>,
            spec_version: u8,
            delivery: BoundedDelivery,
        ) -> DispatchResultWithPostInfo {
            let caller = ensure_signed(origin)?;
            let mut scanned = 0;
            let result = Self::place_workload(
                caller,
                workload_id_hash,
                profile,
                requirements,
                constraints,
                duration,
                spec_version,
                delivery,
                &mut scanned,
            );
            let post_info = Some(T::WeightInfo::schedule_workload(scanned)).into();
            match result {
                Ok(()) => Ok(post_info),
                Err(error) => Err(DispatchErrorWithPostInfo { post_info, error }),
            }
        }

        /// ADR-038 Amendment 1 (ADR-056 Phase 1): place a replica group, one
        /// lease per replica, each on a DISTINCT provider. All or nothing:
        /// fewer distinct eligible providers than replicas is refused, and no
        /// smaller group is ever created (ADR-056 Q2). Replicas are selected
        /// before any is committed, so a refusal writes nothing. The group
        /// commitment is the consumer's idempotency key: a replay with the
        /// same arguments is an Ok no-op, one with any other argument is
        /// refused.
        ///
        /// A custodial (v1) group carries no `deliveries`; a tenant-signed
        /// (v2) one carries one per replica, in replica order, none of them
        /// empty (Amendment 2).
        ///
        /// ADR-046 Amendment 3: the call is declared, and its fee withdrawn,
        /// at the bound of the candidate set, and it pays for the candidates
        /// each replica scanned. A refusal pays the same way, and a replay scans none.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::schedule_replica_group(
            workload_id_hashes.len() as u32,
            deliveries.iter().map(|d| d.len() as u32).sum(),
            T::MaxSchedulableProviders::get()
        ))]
        #[allow(clippy::too_many_arguments)]
        pub fn schedule_replica_group(
            origin: OriginFor<T>,
            group_commitment: [u8; 32],
            workload_id_hashes: BoundedVec<[u8; 32], T::MaxReplicasPerGroup>,
            deliveries: BoundedVec<BoundedDelivery, T::MaxReplicasPerGroup>,
            profile: u8,
            requirements: BoundedRequirements,
            constraints: BoundedConstraints<T>,
            duration: BlockNumberFor<T>,
            spec_version: u8,
        ) -> DispatchResultWithPostInfo {
            let caller = ensure_signed(origin)?;
            let replicas = workload_id_hashes.len() as u32;
            let locators = deliveries.iter().map(|d| d.len() as u32).sum();
            let mut scanned = 0;
            let result = Self::place_replica_group(
                caller,
                group_commitment,
                workload_id_hashes,
                deliveries,
                profile,
                requirements,
                constraints,
                duration,
                spec_version,
                &mut scanned,
            );
            let post_info = Some(T::WeightInfo::schedule_replica_group(
                replicas, locators, scanned,
            ))
            .into();
            match result {
                Ok(()) => Ok(post_info),
                Err(error) => Err(DispatchErrorWithPostInfo { post_info, error }),
            }
        }

        /// ADR-038 §2's capacity-release path for the "provider
        /// disappearing between decision and deployment" case: callable
        /// permissionlessly once DeploymentTimeout blocks have elapsed
        /// with the lease still short of a deploy-confirmed marker. The
        /// orchestrator's MarkFailed path (after RetryPolicy.MaxAttempts)
        /// is the intended caller. Releases exactly what was reserved;
        /// the forward idempotency index is permanent (a workload is
        /// scheduled exactly once).
        ///
        /// ADR-046 §2 (issue #230): a DUTY -- "Phase B provider failure
        /// report (ADR-044 §2): the lease's provider, refunded when it
        /// releases an unconfirmed lease the provider holds". The
        /// Phase B failure report IS this call: ADR-044 §2's write-set
        /// row 2 names it "shape settled at implementation; may reuse
        /// `abandon_unstarted_lease`'s release path", and the Agent's
        /// Phase B submitter (`agent-chain`'s abandon.rs) took exactly
        /// that reuse -- so the refund lands here, on the first success:
        /// `Pays::No` in the post-dispatch info refunds the up-front
        /// charge. The call is permissionless (any account may submit
        /// it), so the refund follows the CALLER, not exclusively the
        /// lease's provider -- the ADR row names the intended Phase B
        /// signer (the Agent, for its own leases); the spam economics
        /// hold regardless, because the one-shot record structure bounds
        /// the refund to one per lease: a repeat finds no record
        /// (`UnknownLease`) and keeps its fee, exactly as the ADR's
        /// "a duty that fails, or repeats one already recorded, keeps
        /// its fee" requires.
        ///
        /// ADR-046 §3/§4 (issue #230): abandonment is one of the
        /// deposit's two scheduling-side release ends -- the lease's
        /// deposit hold and its pending-set slot are released here (the
        /// terminal hook's `release_scheduling` covers the other end;
        /// the two cannot double-dip: an abandoned lease stays Created
        /// forever and can never terminalize, and a terminalized lease's
        /// record survives but its deposit is already gone).
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::abandon_unstarted_lease())]
        pub fn abandon_unstarted_lease(
            origin: OriginFor<T>,
            lease_id: u64,
        ) -> DispatchResultWithPostInfo {
            let caller = ensure_signed(origin)?;
            let record = ScheduledLeases::<T>::get(lease_id).ok_or(Error::<T>::UnknownLease)?;
            ensure!(
                DeployConfirmations::<T>::get(lease_id) == BlockNumberFor::<T>::zero(),
                Error::<T>::AlreadyDeployConfirmed
            );
            let now = frame_system::Pallet::<T>::block_number();
            // Saturating: an overflowing scheduled_at + timeout means the
            // window has not meaningfully elapsed; the safe direction is
            // "not yet", never a wraparound that would release capacity.
            ensure!(
                now >= record
                    .scheduled_at
                    .saturating_add(T::DeploymentTimeout::get()),
                Error::<T>::DeploymentTimeoutNotElapsed
            );

            // ADR-045 Amendment 13: a started lease is its provider's to give up,
            // and it ends. A disputed one waits for its end or for the ruling.
            match T::LeaseCreator::lease_state(lease_id) {
                Some(LeaseState::Active) => {
                    ensure!(
                        caller == record.provider,
                        Error::<T>::NotTheScheduledProvider
                    );
                    T::LeaseCreator::close_started_lease(lease_id);
                }
                Some(LeaseState::Disputed) => return Err(Error::<T>::LeaseDisputed.into()),
                _ => {}
            }
            Self::release_unstarted(lease_id, &record, EndReason::AbandonedBeforeStart);
            // ADR-046 §3/§4 (issue #230): the scheduling-side end of the
            // lease's life -- deposit released, pending slot freed. The
            // consumer lookup rides the record read above (the hash is
            // in hand; ScheduledWorkloads is the permanent index).
            if let Some(consumer) = Self::consumer_of_record(&record) {
                Self::release_deposit(&consumer, lease_id);
                Self::remove_pending(&consumer, lease_id);
            }
            Self::deposit_event(Event::LeaseAbandoned {
                lease_id,
                provider: record.provider,
                cpu: record.cpu,
                ram: record.ram,
                storage: record.storage,
            });
            // ADR-046 §2's duty refund: the first (and only) successful
            // release of this lease is free; every failed or repeated
            // attempt above returns Err and keeps its fee.
            Ok(PostDispatchInfo {
                actual_weight: None,
                pays_fee: Pays::No,
            })
        }

        /// ADR-045 Amendment 7: the tenant ends a lease that has not started,
        /// without waiting for `DeploymentTimeout`. Capacity, locators,
        /// the pending slot and any funded escrow are released at once, and the lease can no longer be activated.
        ///
        /// Fewer than `CancelFeeWindow` blocks after scheduling,
        /// `SchedulingDeposit` is burned from the held deposit (the per-byte
        /// part is returned). Later the provider is late, and the whole
        /// deposit is returned. The normal fee applies in both cases.
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::cancel_unstarted_lease())]
        pub fn cancel_unstarted_lease(origin: OriginFor<T>, lease_id: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let record = ScheduledLeases::<T>::get(lease_id).ok_or(Error::<T>::UnknownLease)?;
            ensure!(
                Self::consumer_of_record(&record).as_ref() == Some(&who),
                Error::<T>::NotTheLeaseConsumer
            );
            ensure!(
                T::LeaseCreator::lease_state(lease_id) == Some(LeaseState::Created),
                Error::<T>::LeaseNotCancellable
            );
            ensure!(
                DeployConfirmations::<T>::get(lease_id) == BlockNumberFor::<T>::zero(),
                Error::<T>::AlreadyDeployConfirmed
            );

            let now = frame_system::Pallet::<T>::block_number();
            let early = now
                < record
                    .scheduled_at
                    .saturating_add(T::CancelFeeWindow::get());

            Self::release_unstarted(lease_id, &record, EndReason::CancelledBeforeStart);
            T::LeaseCreator::lease_cancelled(lease_id);
            let deposit_burned = if early {
                Self::burn_base_deposit(&who, lease_id)?
            } else {
                Zero::zero()
            };
            Self::release_deposit(&who, lease_id);
            Self::remove_pending(&who, lease_id);
            Self::deposit_event(Event::LeaseCancelled {
                lease_id,
                consumer: who,
                provider: record.provider,
                deposit_burned,
            });
            Ok(())
        }

        /// The deploy-confirmed marker's relayer writer: the trusted relayer
        /// origin reports the Agent-confirmed deployment (see
        /// DeployConfirmations' doc comment for why this is a root-gated
        /// report rather than something the chain can observe by itself).
        /// ADR-044 §2 supersedes it with confirm_deployed_by_provider for
        /// the Phase A path; it is kept unchanged for one release, per the
        /// ADR's rollout plan.
        ///
        /// Idempotent: re-confirming an already-confirmed lease is an Ok
        /// no-op -- no second event, no state change, the marker keeps the
        /// FIRST confirmation's block. Uniform invariant with the stacked
        /// ADR-044 §2 provider-signed path (confirm_deployed_by_provider),
        /// which uses the same convention for the same marker. The replay
        /// check precedes OQ6's gate on purpose: once the marker exists,
        /// the call writes nothing, so the gate (which guards the WRITE)
        /// must not turn a post-terminalization retry into an error.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::confirm_deployed())]
        pub fn confirm_deployed(origin: OriginFor<T>, lease_id: u64) -> DispatchResult {
            T::SchedulingModeOrigin::ensure_origin(origin)?;
            let record = ScheduledLeases::<T>::get(lease_id).ok_or(Error::<T>::UnknownLease)?;
            // Idempotent no-op (the same convention schedule_workload uses
            // for replays): the marker keeps the FIRST confirmation's
            // block; a relayer retrying after a lost response never
            // double-reports.
            if DeployConfirmations::<T>::get(lease_id) != BlockNumberFor::<T>::zero() {
                return Ok(());
            }
            // OQ6's gate (issue #228 Phase A follow-up, ADR-047 §4): a
            // terminal or state-less lease is not confirmable -- the
            // marker may only record a deployment DURING the lease's
            // life, so §4's confirmation-to-terminal duration is
            // well-defined.
            Self::ensure_lease_confirmable(lease_id)?;
            let at = frame_system::Pallet::<T>::block_number();
            DeployConfirmations::<T>::insert(lease_id, at);
            // ADR-046 §4 (issue #230): a confirmed lease is no longer
            // unconfirmed -- its consumer's pending slot is freed (the
            // deposit is NOT released here: ADR-046 §3's release list is
            // terminal/completed/abandoned, and a confirmed lease's state
            // outlives the confirmation). This root-gated writer is not
            // one of ADR-046 §2's duties (the table names
            // confirm_deployed_by_provider), so it keeps its fee.
            if let Some(consumer) = Self::consumer_of_record(&record) {
                Self::remove_pending(&consumer, lease_id);
            }
            Self::deposit_event(Event::DeployConfirmed { lease_id, at });
            Ok(())
        }

        /// ADR-038 §8's rollback flag: root flips on-chain scheduling
        /// authoritative (or back off to the off-chain scheduler, which
        /// stays operable for one release behind the flag).
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::set_on_chain_scheduling())]
        pub fn set_on_chain_scheduling(origin: OriginFor<T>, enabled: bool) -> DispatchResult {
            T::SchedulingModeOrigin::ensure_origin(origin)?;
            OnChainSchedulingEnabled::<T>::set(enabled);
            Self::deposit_event(Event::OnChainSchedulingToggled { enabled });
            Ok(())
        }

        /// ADR-044 §2's provider-signed deployment confirmation (issue
        /// #228 Phase A): the Provider Agent reports its OWN deployment
        /// once it is locally RUNNING, instead of the Control Plane's
        /// relayer reporting it. Requires the signer to be the lease's
        /// scheduled provider -- nobody may confirm on another
        /// provider's behalf. Writes the SAME DeployConfirmations marker
        /// and emits the SAME DeployConfirmed event as the root-gated
        /// confirm_deployed, so every existing reader (the abandon
        /// precondition above, indexers, the orchestrator) keeps working
        /// unchanged.
        ///
        /// Idempotent (ADR-044 §6): a second call for an already-confirmed
        /// lease is an Ok no-op -- no state change, no second event -- so
        /// the Agent retrying after a lost response never double-reports.
        /// The replay check precedes OQ6's gate on purpose: once the
        /// marker exists, the call writes nothing, so the gate (which
        /// guards the WRITE) must not turn a post-terminalization retry
        /// into an error.
        ///
        /// OQ6's gate (issue #228 Phase A follow-up, ADR-047 §4): the
        /// lease must have started (Active or Disputed -- `Created` is
        /// refused with `LeaseNotStarted`; see ensure_lease_confirmable). A terminal or state-less lease is refused: the
        /// marker feeds settle_provider_reward's eligibility, and §4's
        /// duration runs FROM this marker's block TO the terminal block,
        /// so confirming after (or without provable) terminalization
        /// would make the reward duration meaningless and let a provider
        /// retroactively manufacture deployment evidence for a lease it
        /// let die.
        ///
        /// The Agent's write set is bounded by the leases it holds (at most
        /// one marker per lease), so the Agent is not a spam vector; who
        /// pays for these extrinsics is issue #230's decision (ADR-044
        /// §7), settled by ADR-046 §2/§5: the provider (Agent) pays the
        /// up-front charge like any signer, and this call -- the ADR's
        /// first duty row -- is refunded on its first success
        /// (`Pays::No` in the post-dispatch info). A failed attempt
        /// (NotTheScheduledProvider, UnknownLease, LeaseTerminalOrExpired)
        /// and a replay of an already-recorded confirmation keep their
        /// fee: "A duty that fails, or repeats one already recorded,
        /// keeps its fee" (ADR-046 §2).
        ///
        /// ADR-046 §4 (issue #230): the first confirmation also frees
        /// the lease's consumer pending slot (the lease is no longer
        /// unconfirmed); the deposit is NOT released here (§3's release
        /// list is terminal/completed/abandoned).
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::confirm_deployed_by_provider())]
        pub fn confirm_deployed_by_provider(
            origin: OriginFor<T>,
            lease_id: u64,
        ) -> DispatchResultWithPostInfo {
            let caller = ensure_signed(origin)?;
            let record = ScheduledLeases::<T>::get(lease_id).ok_or(Error::<T>::UnknownLease)?;
            ensure!(
                caller == record.provider,
                Error::<T>::NotTheScheduledProvider
            );
            // Idempotent no-op: a replay of an already-confirmed lease
            // returns Ok with no second event and no state change -- the
            // same convention schedule_workload uses for replays. The
            // marker keeps the FIRST confirmation's block. ADR-046 §2:
            // the replay keeps its fee (the default post-dispatch info).
            if DeployConfirmations::<T>::get(lease_id) != BlockNumberFor::<T>::zero() {
                return Ok(().into());
            }
            // OQ6's gate: same as the root path -- only a live lease is
            // confirmable, and both writers share the one marker.
            Self::ensure_lease_confirmable(lease_id)?;
            let at = frame_system::Pallet::<T>::block_number();
            DeployConfirmations::<T>::insert(lease_id, at);
            if let Some(consumer) = Self::consumer_of_record(&record) {
                Self::remove_pending(&consumer, lease_id);
            }
            Self::deposit_event(Event::DeployConfirmed { lease_id, at });
            // ADR-046 §2's duty refund: the FIRST confirmation of this
            // lease is free for the provider that recorded it.
            Ok(PostDispatchInfo {
                actual_weight: None,
                pays_fee: Pays::No,
            })
        }
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {}

    impl<T: Config> Pallet<T> {
        /// OQ6's confirmation gate (issue #228 Phase A follow-up;
        /// ADR-047 §4's duration input): the deploy-confirmation marker
        /// may only be WRITTEN once the lease has started and before it
        /// ends -- Active or Disputed.
        ///
        /// `Created` is refused: the marker records the deployment of a
        /// started lease. The provider activates first (`activate_lease`),
        /// then confirms.
        ///
        /// Completed and Expired are terminal (pallet-lease's transition
        /// table offers no exit from them), and a missing state record fails closed: a scheduling
        /// record without a lease record is an inconsistency, not a
        /// confirmable lease (it cannot arise in production --
        /// schedule_workload creates both atomically and pallet-lease
        /// never removes a lease -- but a corrupted state must not write
        /// the marker).
        ///
        /// Why Disputed stays confirmable (the OQ6 decision, documented
        /// here and on Error::LeaseTerminalOrExpired): Disputed is not
        /// terminal -- pallet-lease's only exit from it is Completed --
        /// so a confirmation written during a dispute still precedes the
        /// terminal block, keeping ADR-047 §4's duration well-defined;
        /// §4's own eligibility gate ("lease in a terminal state")
        /// already excludes Disputed leases from settlement, so allowing
        /// the marker cannot shortcut it; and what ultimately gates a
        /// disputed lease's reward is Amendment 1's payment conditions
        /// (tenant-paid escrow, closed dispute window, resolution paying
        /// the provider) -- the marker is not the mitigation, so refusing
        /// to confirm would add no safety. It would add a denial vector:
        /// any LeaseOrigin holder could move Active -> Disputed before
        /// the provider's confirmation lands, and since Disputed ->
        /// Completed is the only exit and Completed is terminal, the
        /// provider could then NEVER write the marker §4 requires -- even
        /// when the dispute resolution pays the provider ("settlement
        /// waits until it is resolved", Amendment 1).
        ///
        /// Ordering note: callers run this AFTER the idempotent no-op --
        /// a replay of an existing marker writes nothing, so the gate
        /// must not error on a retry that arrives after the lease
        /// terminalized (ADR-044 §6's restart safety, and the same
        /// replay-first convention #250 settled for confirm_deployed).
        fn ensure_lease_confirmable(lease_id: u64) -> Result<(), Error<T>> {
            match T::LeaseCreator::lease_state(lease_id) {
                Some(LeaseState::Active | LeaseState::Disputed) => Ok(()),
                Some(LeaseState::Created) => Err(Error::<T>::LeaseNotStarted),
                Some(LeaseState::Completed | LeaseState::Expired) | None => {
                    Err(Error::<T>::LeaseTerminalOrExpired)
                }
            }
        }

        /// ADR-047 §4's terminal-block registration entry: records the
        /// block at which `lease_id` became terminal (Completed or
        /// Expired) in TerminalLeaseBlocks -- §4's reward duration runs
        /// "from the deploy-confirmation block to the block the lease
        /// became terminal (the lease records that block; a small storage
        /// addition)".
        ///
        /// The writer is issue #252's hook (landed): pallet-lease's
        /// update_lease_state terminal arms call this entry through the
        /// OnLeaseTerminal seam -- the ONE insertion point that both
        /// releases the scheduling record's committed capacity
        /// (release_capacity) and calls this entry, so no second seam on
        /// the same arms exists. The hook asserts the transition
        /// happened inside pallet-lease's validated transition.
        ///
        /// Idempotent, first-write-wins: a lease becomes terminal exactly
        /// once (pallet-lease's transition table has no exit from a
        /// terminal state), and a hook re-fire after a partial failure
        /// must not move the recorded block -- the same convention the
        /// deploy-confirmation marker uses (the FIRST confirmation's
        /// block wins).
        ///
        /// Trust: like on_eligibility_changed below, this is a runtime-
        /// wiring entry point, not an extrinsic -- no permissionless
        /// caller exists. The caller asserts the transition happened;
        /// #252's hook makes that assertion inside pallet-lease's
        /// validated transition.
        pub fn record_terminal_lease_block(lease_id: u64, at: BlockNumberFor<T>) -> DispatchResult {
            if TerminalLeaseBlocks::<T>::contains_key(lease_id) {
                return Ok(());
            }
            TerminalLeaseBlocks::<T>::insert(lease_id, at);
            Ok(())
        }

        /// ADR-045 §4's delivery-locator removal (issue #229 slice 2):
        /// deletes `lease_id`'s [`DeliveryLocators`] entry. The writer is
        /// issue #252's hook like the entry above -- the runtime's
        /// LeaseTerminalBridge calls it from pallet-lease's
        /// `apply_terminal_effects` at every terminal transition, the
        /// ONE insertion point where a scheduled lease's locators die
        /// with the lease. (abandon_unstarted_lease removes them on the
        /// scheduling side directly -- the ADR's "removed when the lease
        /// ends" covers both ends of a workload's on-chain life; see the
        /// map's doc.)
        ///
        /// Idempotent by construction: an unconditional storage kill, so
        /// a re-fire, a lease that never had locators (the custodial v1
        /// shape -- absent = no delivery), or a lease with no scheduling
        /// record at all are all no-ops, never errors. Trust: like
        /// record_terminal_lease_block above, this is a runtime-wiring
        /// entry point, not an extrinsic -- no permissionless caller
        /// exists; the hook asserts the transition inside pallet-lease's
        /// validated transition.
        pub fn clear_delivery_locators(lease_id: u64) {
            DeliveryLocators::<T>::remove(lease_id);
        }

        /// ADR-046 §3/§4 (issue #230): the scheduling-side end of a
        /// lease's on-chain life reached through the #252 terminal hook
        /// -- releases the lease's scheduling deposit and frees its
        /// consumer's pending slot. The writer is the runtime's
        /// LeaseTerminalBridge (the ONE terminal insertion point, next
        /// to `clear_delivery_locators`); abandonment covers the other
        /// end inside `abandon_unstarted_lease` itself.
        ///
        /// Idempotent by construction: a lease with no scheduling record
        /// (the custodial-bridge path's shape -- never scheduled on
        /// chain, so no deposit was ever held and no pending slot ever
        /// taken), a lease whose deposit was already released, or a
        /// re-fire of the hook are all no-ops. The consumer lookup
        /// mirrors the abandonment path's: ScheduledLeases ->
        /// workload_id_hash -> ScheduledWorkloads (the permanent index).
        pub fn release_scheduling(lease_id: u64) {
            let Some(record) = ScheduledLeases::<T>::get(lease_id) else {
                return;
            };
            Self::release_scheduled_gpus(lease_id, &record.provider);
            let Some(consumer) = Self::consumer_of_record(&record) else {
                return;
            };
            Self::release_deposit(&consumer, lease_id);
            Self::remove_pending(&consumer, lease_id);
        }

        /// `take` makes this idempotent across abandonment and the
        /// terminal hook.
        fn release_scheduled_gpus(lease_id: u64, provider: &T::AccountId) {
            let count = ScheduledGpus::<T>::take(lease_id);
            if count > 0 {
                T::CapacityLedger::release_gpus(provider, count);
            }
        }

        /// The consumer that submitted `record`'s schedule_workload --
        /// the [`PendingLeases`] key and the deposit hold's account.
        /// `None` = the permanent forward index has no entry for the
        /// record's hash: unreachable in production (schedule_workload
        /// inserts both atomically), and every caller treats it as
        /// "nothing to release" -- the fail-visible direction (a leaked
        /// hold stays visible in storage; a guessed account would move
        /// funds).
        fn consumer_of_record(record: &SchedulingRecord<T>) -> Option<T::AccountId> {
            ScheduledWorkloads::<T>::get(record.workload_id_hash).map(|workload| workload.consumer)
        }

        /// Releases what an unstarted lease holds on the provider's side and
        /// ends its term: the part abandonment and cancellation share.
        fn release_unstarted(lease_id: u64, record: &SchedulingRecord<T>, reason: EndReason) {
            // A lease can end (completed or expired) without ever being
            // confirmed; pallet-lease's terminal hook released its capacity
            // then. Only the record is left to remove.
            if !matches!(
                T::LeaseCreator::lease_state(lease_id),
                Some(LeaseState::Completed | LeaseState::Expired)
            ) {
                T::CapacityLedger::release(
                    &record.provider,
                    record.cpu,
                    record.ram,
                    record.storage,
                );
            }
            Self::release_scheduled_gpus(lease_id, &record.provider);
            ScheduledLeases::<T>::remove(lease_id);
            // The lease can no longer be activated.
            T::LeaseCreator::close_unstarted_lease(lease_id, reason);
            // ADR-045 §4 (issue #229 slice 2): the delivery locators die with
            // the scheduling record. This is the only end a lease that never
            // started gets: it stays `Created`, so the terminal hook (#252)
            // never fires for it.
            DeliveryLocators::<T>::remove(lease_id);
        }

        /// Burns `SchedulingDeposit` from what is held for `lease_id`, and
        /// records the rest as still held. Returns the amount burned.
        fn burn_base_deposit(
            consumer: &T::AccountId,
            lease_id: u64,
        ) -> Result<BalanceOf<T>, DispatchError> {
            let Some(held) = SchedulingDeposits::<T>::get(lease_id) else {
                return Ok(Zero::zero());
            };
            let burned = T::Currency::burn_held(
                &HoldReason::SchedulingDeposit.into(),
                consumer,
                held.min(T::SchedulingDeposit::get()),
                Precision::BestEffort,
                Fortitude::Force,
            )?;
            SchedulingDeposits::<T>::insert(lease_id, held.saturating_sub(burned));
            Ok(burned)
        }

        /// Releases `lease_id`'s scheduling deposit: BestEffort unhold
        /// of the recorded amount from the consumer, then the map
        /// removal. BestEffort because the release runs on lifecycle
        /// paths (terminal hook, abandonment) where failing closed
        /// would brick the lease's end: the deposit prices state
        /// (anti-spam), it is not custody. The only operation that can
        /// consume held funds on an account is a slash
        /// (`slash_reserved`, untagged -- pallet-balances keeps holds
        /// and reserves in the same reserved bucket), and the roles it
        /// targets are fenced from every other role by ADR-036 §5's
        /// guards; a consumer whose own account was slashed for a role
        /// it legitimately holds releases whatever remains of its
        /// deposits. Exact would be the wrong precision here: it would
        /// trade a bounded, documented funding leak for a lifecycle
        /// brick.
        fn release_deposit(consumer: &T::AccountId, lease_id: u64) {
            if let Some(deposit) = SchedulingDeposits::<T>::get(lease_id) {
                let _ = T::Currency::release(
                    &HoldReason::SchedulingDeposit.into(),
                    consumer,
                    deposit,
                    Precision::BestEffort,
                );
                SchedulingDeposits::<T>::remove(lease_id);
            }
        }

        /// Removes `lease_id` from `consumer`'s unconfirmed set
        /// (ADR-046 §4). Removal by value from a bounded set: a lease
        /// that never entered (or already left -- every end removes by
        /// value) is a no-op, so the three ends (confirmation,
        /// abandonment, terminalization) cannot double-decrement each
        /// other. An emptied set removes the key (storage hygiene).
        fn remove_pending(consumer: &T::AccountId, lease_id: u64) {
            PendingLeases::<T>::mutate_exists(consumer, |maybe| {
                if let Some(pending) = maybe {
                    pending.retain(|id| *id != lease_id);
                    if pending.is_empty() {
                        *maybe = None;
                    }
                }
            });
        }

        /// The bounded-mirror maintenance entry point (ADR-038 §3: "kept
        /// in step on every announce_offer/remove_offer/status change
        /// touching eligibility, mirroring leave_active_set's existing
        /// maintenance pattern"). Called by pallet-resource-market and
        /// pallet-provider-registry through the SchedulableMirror seam
        /// below. Idempotent: recomputing membership is a pure function of
        /// the two facts that define eligibility (Active status, offer
        /// exists); order among members is insertion order and preserved
        /// on removal (the ActiveValidatorSet precedent's own discipline).
        pub fn on_eligibility_changed(provider: &T::AccountId) -> DispatchResult {
            let eligible =
                T::Eligibility::is_active(provider) && T::CandidateSource::has_offer(provider);
            if eligible {
                SchedulableProviders::<T>::try_mutate(|set| -> DispatchResult {
                    if set.iter().any(|existing| existing == provider) {
                        return Ok(());
                    }
                    set.try_push(provider.clone())
                        .map_err(|_| Error::<T>::TooManySchedulableProviders)?;
                    Ok(())
                })
            } else {
                SchedulableProviders::<T>::mutate(|set| {
                    set.retain(|existing| existing != provider);
                });
                Ok(())
            }
        }

        /// `schedule_workload`'s decision and commit. `scanned` is set to the
        /// number of candidates read, whether the placement succeeds or not.
        #[allow(clippy::too_many_arguments)]
        fn place_workload(
            caller: T::AccountId,
            workload_id_hash: [u8; 32],
            profile: u8,
            requirements: BoundedRequirements,
            constraints: BoundedConstraints<T>,
            duration: BlockNumberFor<T>,
            spec_version: u8,
            delivery: BoundedDelivery,
            scanned: &mut u32,
        ) -> DispatchResult {
            ensure!(
                OnChainSchedulingEnabled::<T>::get(),
                Error::<T>::OnChainSchedulingDisabled
            );
            ensure!(
                constraints.min_reputation_bps <= 10_000,
                Error::<T>::InvalidMinReputationBps
            );
            // ADR-045 §2/§3 (issue #229 slice 1): the declared
            // commitment version selects the eligibility rule -- v2
            // requires the chosen provider to have published an
            // encryption key, v1 (custodial) does not. Validated before
            // anything is read or written: an unknown version is caller
            // error, never a silently-downgraded path.
            ensure!(
                spec_version == SPEC_VERSION_V1 || spec_version == SPEC_VERSION_V2,
                Error::<T>::InvalidSpecVersion
            );

            // Idempotency (ADR-038 §2), scoped to the submitting
            // consumer: a replay by the SAME consumer is an Ok no-op
            // returning the same decision -- the relayer that lost the
            // first call's response reads the same answer from
            // storage/event history instead of an opaque failure. No
            // event, no state change. A replay by a DIFFERENT consumer
            // is WorkloadIdTaken: the hash names one workload commitment
            // exactly once, and claiming someone else's decision is not
            // a retry.
            if let Some(existing) = ScheduledWorkloads::<T>::get(workload_id_hash) {
                ensure!(existing.consumer == caller, Error::<T>::WorkloadIdTaken);
                return Ok(());
            }

            // ADR-046 §4 (issue #230): the per-account bound on
            // unconfirmed scheduled leases. Checked before the O(N)
            // scan so an over-cap caller is refused cheaply; the push
            // below re-establishes the bound inside the commit phase
            // (same dispatch, no reentrancy -- the check cannot go
            // stale between the two).
            let pending_count =
                u32::try_from(PendingLeases::<T>::get(&caller).len()).unwrap_or(u32::MAX);
            ensure!(
                pending_count < T::MaxPendingPerConsumer::get(),
                Error::<T>::TooManyPendingLeases
            );

            let (total_bps, provider) = Self::select_provider(
                profile,
                &requirements,
                &constraints,
                spec_version,
                &[],
                scanned,
            )?;

            Self::commit_scheduled_lease(
                caller,
                workload_id_hash,
                provider,
                total_bps,
                &requirements,
                duration,
                delivery,
            )
            .map(|_| ())
        }

        /// `schedule_replica_group`'s decisions and commits. `scanned` is set
        /// to the number of candidates each replica reads.
        #[allow(clippy::too_many_arguments)]
        fn place_replica_group(
            caller: T::AccountId,
            group_commitment: [u8; 32],
            workload_id_hashes: BoundedVec<[u8; 32], T::MaxReplicasPerGroup>,
            deliveries: BoundedVec<BoundedDelivery, T::MaxReplicasPerGroup>,
            profile: u8,
            requirements: BoundedRequirements,
            constraints: BoundedConstraints<T>,
            duration: BlockNumberFor<T>,
            spec_version: u8,
            scanned: &mut u32,
        ) -> DispatchResult {
            ensure!(
                OnChainSchedulingEnabled::<T>::get(),
                Error::<T>::OnChainSchedulingDisabled
            );
            ensure!(
                constraints.min_reputation_bps <= 10_000,
                Error::<T>::InvalidMinReputationBps
            );
            ensure!(
                spec_version == SPEC_VERSION_V1 || spec_version == SPEC_VERSION_V2,
                Error::<T>::InvalidSpecVersion
            );
            // ADR-038 Amendment 2: a custodial group carries no delivery at
            // all; a tenant-signed one carries one per replica, none empty.
            let replicas = workload_id_hashes.len();
            if spec_version == SPEC_VERSION_V2 {
                ensure!(
                    deliveries.len() == replicas,
                    Error::<T>::DeliveriesLengthMismatch
                );
                ensure!(
                    deliveries.iter().all(|delivery| !delivery.is_empty()),
                    Error::<T>::EmptyReplicaDelivery
                );
            } else {
                ensure!(
                    deliveries.is_empty(),
                    Error::<T>::CustodialGroupTakesNoDelivery
                );
            }
            ensure!(
                !workload_id_hashes.is_empty(),
                Error::<T>::EmptyReplicaGroup
            );
            for (index, hash) in workload_id_hashes.iter().enumerate() {
                ensure!(
                    !workload_id_hashes[..index].contains(hash),
                    Error::<T>::DuplicateReplicaHash
                );
            }

            // Idempotency (ADR-038 Amendment 1): a replay of the same request
            // is an Ok no-op. Any other request under this commitment is
            // refused, never answered Ok with the old terms still in force.
            let request = (
                &workload_id_hashes,
                &deliveries,
                profile,
                &requirements,
                &constraints,
                duration,
                spec_version,
            );
            let request_hash = Blake2_256::hash(&request.encode());
            if let Some(existing) = ScheduledGroups::<T>::get(&caller, group_commitment) {
                ensure!(
                    existing.request_hash == request_hash,
                    Error::<T>::GroupCommitmentTaken
                );
                return Ok(());
            }
            for hash in workload_id_hashes.iter() {
                ensure!(
                    ScheduledWorkloads::<T>::get(*hash).is_none(),
                    Error::<T>::WorkloadIdTaken
                );
            }

            // ADR-046 §4: the whole group counts against the consumer's
            // pending bound, checked before any scan.
            let replica_count = u32::try_from(replicas).unwrap_or(u32::MAX);
            let pending_count =
                u32::try_from(PendingLeases::<T>::get(&caller).len()).unwrap_or(u32::MAX);
            ensure!(
                pending_count.saturating_add(replica_count) <= T::MaxPendingPerConsumer::get(),
                Error::<T>::TooManyPendingLeases
            );

            // Selection for every replica before any commit: each replica
            // excludes the providers already chosen for this group.
            let mut chosen: Vec<T::AccountId> = Vec::with_capacity(workload_id_hashes.len());
            let mut placements: Vec<(u32, T::AccountId)> =
                Vec::with_capacity(workload_id_hashes.len());
            for _ in 0..workload_id_hashes.len() {
                let (total_bps, provider) = Self::select_provider(
                    profile,
                    &requirements,
                    &constraints,
                    spec_version,
                    &chosen,
                    scanned,
                )
                .map_err(|_| Error::<T>::InsufficientDistinctProviders)?;
                chosen.push(provider.clone());
                placements.push((total_bps, provider));
            }

            // Commit in replica-index order. Each commit is the same atomic
            // unit schedule_workload uses; a failure in any of them reverts the
            // whole dispatch.
            let mut lease_ids: Vec<u64> = Vec::with_capacity(workload_id_hashes.len());
            for (index, (hash, (total_bps, provider))) in
                workload_id_hashes.iter().zip(placements).enumerate()
            {
                let delivery = deliveries.get(index).cloned().unwrap_or_default();
                let lease_id = Self::commit_scheduled_lease(
                    caller.clone(),
                    *hash,
                    provider,
                    total_bps,
                    &requirements,
                    duration,
                    delivery,
                )?;
                lease_ids.push(lease_id);
            }

            let bounded_leases: BoundedVec<u64, T::MaxReplicasPerGroup> =
                BoundedVec::try_from(lease_ids.clone())
                    .map_err(|_| Error::<T>::ReplicaGroupBoundExceeded)?;
            ScheduledGroups::<T>::insert(
                &caller,
                group_commitment,
                ScheduledGroup::<T> {
                    request_hash,
                    workload_id_hashes,
                    lease_ids: bounded_leases,
                },
            );
            Self::deposit_event(Event::ReplicaGroupScheduled {
                who: caller,
                group_commitment,
                lease_ids,
            });
            Ok(())
        }

        /// ADR-038 §3's bounded linear scan, factored out of
        /// `schedule_workload` so a replica group can reuse it. Every
        /// candidate is scored by the same pure function; `exclude` names
        /// providers already chosen for the same group (ADR-056 §2
        /// anti-affinity). Returns the winning total and provider, and sets
        /// `scanned` to the size of the candidate set.
        fn select_provider(
            profile: u8,
            requirements: &BoundedRequirements,
            constraints: &BoundedConstraints<T>,
            spec_version: u8,
            exclude: &[T::AccountId],
            scanned: &mut u32,
        ) -> Result<(u32, T::AccountId), DispatchError> {
            // The bounded linear scan (ADR-038 §3): O(MaxSchedulableProviders)
            // worst case, every candidate scored by the same pure function.
            let mut best: Option<(u32, Vec<u8>, T::AccountId)> = None;
            let candidates = SchedulableProviders::<T>::get();
            *scanned = u32::try_from(candidates.len()).unwrap_or(u32::MAX);
            for provider in candidates.iter() {
                if exclude.contains(provider) {
                    continue;
                }
                let Some(score) = Self::score_candidate(
                    provider,
                    profile,
                    requirements,
                    constraints,
                    spec_version,
                ) else {
                    continue;
                };
                // rank.go's deterministic total order: higher TotalBps wins;
                // ties break lexicographically over the AccountId's SCALE
                // encoding (for AccountId32 that is its byte-wise order) --
                // not a meaningful preference by itself, but *some* total
                // order, so two runs over the same input never disagree.
                //
                // Parity-contract note (ADR-038 §7, Go<->Rust): rank.go
                // tie-breaks on the ProviderID STRING; the on-chain
                // tie-break is over the AccountId's SCALE bytes. The parity
                // contract must therefore use an order-preserving
                // ProviderID encoding (the hex of the account bytes is) so
                // both sides compare the same order.
                let encoded = provider.encode();
                let better = match &best {
                    None => true,
                    Some((best_total, best_encoded, _)) => {
                        score > *best_total || (score == *best_total && encoded < *best_encoded)
                    }
                };
                if better {
                    best = Some((score, encoded, provider.clone()));
                }
            }
            let (total_bps, _, provider) = best.ok_or(Error::<T>::NoEligibleProvider)?;
            Ok((total_bps, provider))
        }

        /// The per-lease commit: reserve, lease creation, both records,
        /// delivery locator, scheduling deposit, pending-set slot and the
        /// lease-id counter, in the caller's dispatch. A replica group calls
        /// this once per replica, so the group is atomic when its dispatch
        /// is (a failing replica reverts every replica before it).
        fn commit_scheduled_lease(
            caller: T::AccountId,
            workload_id_hash: [u8; 32],
            provider: T::AccountId,
            total_bps: u32,
            requirements: &BoundedRequirements,
            duration: BlockNumberFor<T>,
            delivery: BoundedDelivery,
        ) -> Result<u64, DispatchError> {
            let lease_id = Self::allocate_lease_id()?;

            // Atomicity is load-bearing (ADR-038 §2): reserve, lease
            // creation, and both records commit in this dispatch or the
            // whole thing reverts -- no window where the chain decided a
            // provider whose capacity was never reserved, or a lease whose
            // provider was never told.
            T::CapacityLedger::reserve(
                &provider,
                requirements.cpu_millicores,
                requirements.ram_mb,
                requirements.storage_gb,
            )?;
            T::CapacityLedger::reserve_gpus(&provider, requirements.gpu_count)?;
            if requirements.gpu_count > 0 {
                ScheduledGpus::<T>::insert(lease_id, requirements.gpu_count);
            }
            T::LeaseCreator::create_lease(
                caller.clone(),
                lease_id,
                provider.clone(),
                workload_id_hash,
                duration,
            )?;
            ScheduledWorkloads::<T>::insert(
                workload_id_hash,
                ScheduledWorkload::<T> {
                    lease_id,
                    consumer: caller.clone(),
                },
            );
            ScheduledLeases::<T>::insert(
                lease_id,
                SchedulingRecord::<T> {
                    workload_id_hash,
                    provider: provider.clone(),
                    cpu: requirements.cpu_millicores,
                    ram: requirements.ram_mb,
                    storage: requirements.storage_gb,
                    scheduled_at: frame_system::Pallet::<T>::block_number(),
                },
            );
            // ADR-045 §4 (issue #229 slice 2): the bounded delivery
            // argument, stored per lease -- same atomic dispatch as the
            // decision itself (reserve + lease + records + locators
            // commit or revert together). An EMPTY argument writes
            // nothing: the custodial v1 shape keeps its exact pre-
            // delivery storage footprint, and the Agent's poll surface
            // (absence of the map entry) says "no mailbox" without a
            // second read.
            if !delivery.is_empty() {
                DeliveryLocators::<T>::insert(lease_id, delivery.clone());
            }

            // ADR-046 §3 (issue #230): the per-lease scheduling deposit.
            // Fixed part plus a per-100-bytes part (ceiling) covering
            // the delivery argument's SCALE encoding -- an empty delivery
            // (the custodial v1 shape) pays the fixed part only. The hold
            // is Exact: an under-funded caller's schedule fails here (and
            // the whole dispatch reverts with it -- atomicity is
            // unaffected). The hold is per-(reason, account) in
            // pallet-balances, so this ADDS to any deposit the caller
            // already holds for other leases; SchedulingDeposits keeps
            // the per-lease amount for the release side.
            let mut deposit = T::SchedulingDeposit::get();
            if !delivery.is_empty() {
                let encoded_len =
                    u64::try_from(delivery.using_encoded(|bytes| bytes.len())).unwrap_or(u64::MAX);
                // Ceiling division in u64, then ONE saturating conversion
                // into the balance type (integer-only, AGENTS.md: no
                // float ever participates; saturating so an absurd length
                // can never wrap the deposit).
                let steps: BalanceOf<T> = (encoded_len.saturating_add(99) / 100).saturated_into();
                deposit = deposit.saturating_add(
                    T::SchedulingDepositPerHundredBytes::get().saturating_mul(steps),
                );
            }
            T::Currency::hold(&HoldReason::SchedulingDeposit.into(), &caller, deposit)
                .map_err(|_| Error::<T>::InsufficientDepositFunds)?;
            SchedulingDeposits::<T>::insert(lease_id, deposit);

            // ADR-046 §4 (issue #230): the lease enters its consumer's
            // unconfirmed set. The cap was checked above; try_push
            // re-establishes it here (a BoundedVec full set can only
            // mean the bound moved mid-dispatch, which cannot happen --
            // the refusal is the fail-closed direction regardless).
            PendingLeases::<T>::mutate(&caller, |pending| {
                let _ = pending.try_push(lease_id);
            });

            NextLeaseId::<T>::put(lease_id.saturating_add(1));

            Self::deposit_event(Event::WorkloadScheduled {
                who: caller,
                workload_id_hash,
                lease_id,
                provider,
                total_bps,
                delivery,
            });
            Ok(lease_id)
        }

        /// Lease-id allocation: from the partitioned space, skipping
        /// occupied ids, bounded (blockchain/AGENTS.md: no unbounded
        /// iteration in runtime code). Reads `NextLeaseId`, which the commit
        /// advances, so consecutive calls in one dispatch get distinct ids.
        fn allocate_lease_id() -> Result<u64, DispatchError> {
            let mut lease_id = NextLeaseId::<T>::get();
            if lease_id < LEASE_ID_SPACE_BASE {
                lease_id = LEASE_ID_SPACE_BASE;
            }
            let mut skipped = 0u64;
            while T::LeaseCreator::lease_exists(lease_id) {
                lease_id = lease_id
                    .checked_add(1)
                    .ok_or(Error::<T>::LeaseIdAllocationFailed)?;
                skipped += 1;
                ensure!(
                    skipped <= LEASE_ID_SKIP_LIMIT,
                    Error::<T>::LeaseIdAllocationFailed
                );
            }
            Ok(lease_id)
        }

        /// One candidate's score: the exact integer port of rank.go's
        /// scoreOne + weightedReputationBps + globalBps + fitBps for the
        /// on-chain fact set (no bandwidth -- the declared-total-as-available
        /// convention is the only capacity signal on-chain, ADR-038 §1/§4; no
        /// AgentEndpoint -- reachability is not a consensus fact). `None` =
        /// excluded (stale mirror entry, hard-constraint failure, missing
        /// v2 encryption key, or insufficient capacity).
        fn score_candidate(
            provider: &T::AccountId,
            profile: u8,
            requirements: &BoundedRequirements,
            constraints: &BoundedConstraints<T>,
            spec_version: u8,
        ) -> Option<u32> {
            if !T::Eligibility::is_active(provider) {
                return None;
            }
            // ADR-045 §3's v2 eligibility gate: a provider without a
            // published encryption key cannot receive the tenant's
            // encrypted spec envelope, so a tenant-signed (v2) request
            // never selects it. v1 (custodial) never consults the seam,
            // which is what keeps "the custodial v1 path unaffected"
            // literally true -- and the key read happens ONLY on the v2
            // path (the v1 scan's read set is unchanged).
            if spec_version == SPEC_VERSION_V2 && !T::EncryptionKey::has_encryption_key(provider) {
                return None;
            }
            let (zone, virtualization_capable, avail_cpu, avail_ram, avail_storage) =
                T::CandidateSource::candidate_info(provider)?;
            if requirements.gpu_count > 0
                && T::CandidateSource::available_gpus(provider) < requirements.gpu_count
            {
                return None;
            }

            // Hard constraints first -- the same fail-closed shapes as
            // rank.go's zone/VM/min-reputation exclusions: no neutral
            // defaults for undeclared facts.
            if !constraints.required_zone.is_empty()
                && zone.as_slice() != &constraints.required_zone[..]
            {
                return None;
            }
            if constraints.requires_vm && !virtualization_capable {
                return None;
            }

            let max_score = T::Reputation::max_score();
            let default = T::Reputation::default_score();
            // rank.go's HasReputation=false convention: a provider with no
            // record is scored with the DEFAULT vector in every dimension,
            // never as zero -- "no record yet" is not "proven bad".
            let vector = T::Reputation::reputation_vector(provider)
                .unwrap_or([default, default, default, default, default]);
            if constraints.min_reputation_bps > 0
                && Self::global_bps(vector, max_score) < u32::from(constraints.min_reputation_bps)
            {
                return None;
            }

            // Resource fit: rank.go's fitBps (clamped 10_000; extra headroom
            // beyond the ask is not rewarded; a zero requirement is always
            // satisfied). u128 intermediate: available * 10_000 cannot
            // overflow for any u64 available, and every arithmetic step is
            // integer -- no float ever participates (the property rank.go's
            // header comment exists to guarantee).
            let cpu_fit = Self::fit_bps(avail_cpu as u128, requirements.cpu_millicores as u128)?;
            let ram_fit = Self::fit_bps(avail_ram as u128, requirements.ram_mb as u128)?;
            let storage_fit =
                Self::fit_bps(avail_storage as u128, requirements.storage_gb as u128)?;
            // Bandwidth never enters the on-chain average: it is not an
            // on-chain fact (ADR-038 §4 keeps it off-chain), so the divisor
            // is always 3 -- rank.go's no-bandwidth path, verbatim.
            let resource_fit_bps = (cpu_fit + ram_fit + storage_fit) / 3;

            let weights = Self::profile_weights(profile);
            let reputation_bps = Self::weighted_reputation_bps(weights, vector, max_score);

            Some(
                ((u64::from(resource_fit_bps) * u64::from(weights.resource_bps)
                    + u64::from(reputation_bps) * u64::from(weights.reputation_bps))
                    / 10_000) as u32,
            )
        }

        fn profile_weights(profile: u8) -> &'static ProfileWeights {
            // Index 0 is the fallback row; a profile value outside 1..=4
            // (including UNSPECIFIED and any future enum member this table
            // predates) lands there -- rank.go's fallbackWeights convention.
            match profile {
                1 => &PROFILE_WEIGHTS[1],
                2 => &PROFILE_WEIGHTS[2],
                3 => &PROFILE_WEIGHTS[3],
                4 => &PROFILE_WEIGHTS[4],
                _ => &PROFILE_WEIGHTS[0],
            }
        }

        /// rank.go's globalBps: the unweighted (equal-parts) fold of the
        /// vector, for the min-reputation floor -- deliberately NOT the
        /// profile-weighted fold, since a constraint is a floor on general
        /// standing, not on fitness for one profile.
        fn global_bps(vector: [u32; 5], max_score: u32) -> u32 {
            if max_score == 0 {
                return 0;
            }
            let average = (u64::from(vector[0])
                + u64::from(vector[1])
                + u64::from(vector[2])
                + u64::from(vector[3])
                + u64::from(vector[4]))
                / 5;
            ((average * 10_000) / u64::from(max_score)) as u32
        }

        /// rank.go's weightedReputationBps: the profile-weighted fold of
        /// the vector into one 0..10_000 basis-point score.
        fn weighted_reputation_bps(
            weights: &ProfileWeights,
            vector: [u32; 5],
            max_score: u32,
        ) -> u32 {
            if max_score == 0 {
                return 0;
            }
            let sum = u64::from(weights.compute_bps) * u64::from(vector[0])
                + u64::from(weights.storage_bps) * u64::from(vector[1])
                + u64::from(weights.network_bps) * u64::from(vector[2])
                + u64::from(weights.availability_bps) * u64::from(vector[3])
                + u64::from(weights.reliability_bps) * u64::from(vector[4]);
            (sum / u64::from(max_score)) as u32
        }

        /// rank.go's fitBps: how well available covers required, clamped
        /// to 10_000. None = insufficient (a hard exclusion).
        fn fit_bps(available: u128, required: u128) -> Option<u32> {
            if required == 0 {
                return Some(10_000);
            }
            if available < required {
                return None;
            }
            let ratio = available.saturating_mul(10_000) / required;
            Some(core::cmp::min(ratio, 10_000) as u32)
        }
    }
}
