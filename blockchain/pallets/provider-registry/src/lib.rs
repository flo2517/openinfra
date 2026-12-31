#![cfg_attr(not(feature = "std"), no_std)]

//! Provider identity, lifecycle, and stake bonding (ADR-036).
//!
//! **Bonding.** [`Pallet::bond_stake`]/[`Pallet::request_unbond`]/
//! [`Pallet::withdraw_unbonded`] are self-service, deliberately decoupled
//! from [`Pallet::register_provider`] (ADR-036 §1): the provider registers
//! itself, the Control Plane bridge account only attests its off-chain
//! identity (`Registered -> Verified`), and it never fronts its collateral -- exactly the anti-pattern ADR-029 §3
//! already rejected for tenant escrow funding. A bonded provider whose stake
//! stays at or above [`Config::MinStake`] may reach [`ProviderStatus::Active`];
//! [`Pallet::set_status`]'s `Verified -> Active` edge is the only transition
//! this ADR gates.
//!
//! **Reserve-balance contamination guard, third edge.** This pallet, like
//! `pallet-network-validator` and `pallet-escrow`, reserves against the
//! same untagged, per-account `pallet_balances` reserved balance. Bonding is a
//! third role reserving into that pool. [`Pallet::bond_stake`] refuses a
//! caller that currently has funds locked in an open `pallet-escrow` escrow
//! as `payer` ([`EscrowPayerInspector`]) or that is a registered Network
//! Validator ([`ValidatorRegistrationInspector`]) -- the same guard shape
//! `pallet-network-validator::register_validator` and
//! `pallet-escrow::fund_escrow` already carry for each other. Symmetrically,
//! this pallet exposes [`ProviderBondInspector`] for those two pallets to
//! consume, closing the third edge of the same contamination class: an
//! `AccountId` may hold at most one of {Network Validator, escrow payer,
//! bonded provider} at a time.
//!
//! ADR-046 §3 (issue #230) adds the runtime's first tagged hold to this
//! pallet: `set_encryption_key`'s deposit, under its own `HoldReason`
//! (never a plain `reserve`). The guards above read the bookkeeping maps
//! (`ProviderBonds` / `PayerOpenEscrowCount` / `Validators`), not the
//! reserved balance, so held deposits do not interfere with them -- the
//! interaction ADR-046 §3 asked the implementation to confirm.
//!
//! **Slash-then-exit race.** [`Pallet::request_unbond`] and
//! [`Pallet::withdraw_unbonded`] both refuse to proceed while
//! `pallet-provider-slashing` has a live pending slash against the caller
//! ([`ProviderSlashInspector`]), re-checked at withdrawal time (not only at
//! request time) because a breach can be detected after unbonding has
//! already begun.

extern crate alloc;

pub use pallet::*;

use frame_support::{
    sp_runtime::traits::{Saturating, Zero},
    traits::{Currency, EnsureOrigin, Get, ReservableCurrency},
    weights::Weight,
};
use frame_system::pallet_prelude::*;

/// ADR-045 §3's provider encryption key length, with ADR-050 §2's
/// stage-0 hybrid KEM ("never X25519-only"): 1216 bytes = the X-Wing
/// public key layout of draft-connolly-cfrg-xwing-kem §5.1 --
/// ML-KEM-768 encapsulation key (1184 bytes, FIPS 203) followed by the
/// X25519 public key (32 bytes). This is the exact format
/// `control-plane/internal/hybridkem` documents as "the format a
/// provider publishes on-chain through pallet-provider-registry's
/// set_encryption_key (issue #229)": the tenant's client reads it from
/// the chain and HPKE-seals the spec envelope to it.
///
/// The runtime treats the key as OPAQUE: the fixed-size array makes the
/// length a type fact, the extrinsic adds the non-zero guard, and
/// nothing parses an ML-KEM or X25519 key on-chain (ADR-045 §3). ADR-048
/// compliance is structural: X25519 + ML-KEM-768 only, no NIST curve.
pub const ENCRYPTION_KEY_LEN: usize = 1216;
// ADR-038 §3: the mirror-maintenance seam this pallet notifies on every
// ProviderStatus change that can toggle Active. pallet-scheduling defines
// the trait and holds no dependency back on this pallet, so the direction
// is acyclic.
use pallet_scheduling::SchedulableMirror;

/// Narrow interface used by pallets that only need to inspect provider status.
pub trait ProviderInspector<AccountId> {
    fn is_registered(provider: &AccountId) -> bool;
    fn is_active(provider: &AccountId) -> bool;
}

/// Narrow, read-only check for whether an account currently has funds
/// locked in an open `pallet-escrow` escrow as `payer`. Backs
/// [`Pallet::bond_stake`]'s reserve-contamination guard -- mirrors
/// `pallet-network-validator::EscrowPayerInspector` exactly (ADR-036 §5).
pub trait EscrowPayerInspector<AccountId> {
    fn has_open_escrow(payer: &AccountId) -> bool;
}

impl<AccountId> EscrowPayerInspector<AccountId> for () {
    fn has_open_escrow(_: &AccountId) -> bool {
        false
    }
}

/// Narrow, read-only check for whether an account is currently a
/// registered Network Validator, regardless of status. Backs
/// [`Pallet::bond_stake`]'s reserve-contamination guard -- mirrors
/// `pallet-escrow::ValidatorRegistrationInspector` exactly (ADR-036 §5).
pub trait ValidatorRegistrationInspector<AccountId> {
    fn is_registered(account: &AccountId) -> bool;
}

impl<AccountId> ValidatorRegistrationInspector<AccountId> for () {
    fn is_registered(_: &AccountId) -> bool {
        false
    }
}

/// Narrow, read-only check for whether an account has a live pending slash
/// in `pallet-provider-slashing`, in any dimension. Backs
/// [`Pallet::request_unbond`]/[`Pallet::withdraw_unbonded`]'s
/// slash-then-exit race guard (ADR-036 §6).
pub trait ProviderSlashInspector<AccountId> {
    fn has_pending_slash(provider: &AccountId) -> bool;
    /// `provider` has just placed a new bond: it answers for the rounds after
    /// this one, not for those it was scored in without a bond.
    fn newly_bonded(provider: &AccountId);
}

impl<AccountId> ProviderSlashInspector<AccountId> for () {
    fn has_pending_slash(_: &AccountId) -> bool {
        false
    }
    fn newly_bonded(_: &AccountId) {}
}

/// Narrow, read-only check for whether a provider currently has an open
/// bond (funds reserved as provider stake, in `Active` or `Exiting`
/// status). Exposed by this pallet (ADR-036 §1/§5) for
/// `pallet-network-validator::register_validator` and
/// `pallet-escrow::fund_escrow` to consume directly: an account with funds
/// locked in an open provider bond may not also become a Network Validator
/// or an escrow payer, closing the third edge of the reserve-balance
/// contamination class those two pallets' own inspector traits already
/// closed for each other.
pub trait ProviderBondInspector<AccountId> {
    fn has_open_bond(provider: &AccountId) -> bool;
}

impl<AccountId> ProviderBondInspector<AccountId> for () {
    fn has_open_bond(_: &AccountId) -> bool {
        false
    }
}

/// Whether `public_key` is `owner`'s own key (ADR-049 Amendment 6): nobody may
/// register a key that only another account can sign with. The `()` default
/// accepts any key, for mocks whose accounts are not keys.
pub trait KeyOwnership<AccountId> {
    fn is_own_key(owner: &AccountId, public_key: &[u8; 32]) -> bool;
}

impl<AccountId> KeyOwnership<AccountId> for () {
    fn is_own_key(_: &AccountId, _: &[u8; 32]) -> bool {
        true
    }
}

pub trait WeightInfo {
    fn register_provider() -> Weight;
    fn set_status() -> Weight;
    fn bond_stake() -> Weight;
    fn request_unbond() -> Weight;
    fn withdraw_unbonded() -> Weight;
    /// ADR-045 §3's `set_encryption_key` (issue #229 slice 1): a new
    /// permissionless extrinsic, so per the #253/ADR-038 §3 discipline
    /// it carries its own weight method -- the `()` default below is the
    /// pre-#253 flat stub shape; the runtime wires a derived weight and
    /// the `pallet-scheduling-benchmarks` crate carries the benchmark
    /// suite (`ProviderRegistryBench`) that measures it.
    fn set_encryption_key() -> Weight;
    /// ADR-049 §3's self-service, bond-gated `activate` (issue #335).
    fn activate() -> Weight;
}

impl WeightInfo for () {
    fn register_provider() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn set_status() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn bond_stake() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn request_unbond() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn withdraw_unbonded() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn set_encryption_key() -> Weight {
        Weight::from_parts(10_000, 0)
    }

    fn activate() -> Weight {
        Weight::from_parts(10_000, 0)
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use frame_support::{
        pallet_prelude::*,
        traits::tokens::fungible::{InspectHold, MutateHold},
    };

    pub type BalanceOf<T> =
        <<T as Config>::Currency as Currency<<T as frame_system::Config>::AccountId>>::Balance;

    /// The balance type the deposit hold moves -- the [`MutateHold`]
    /// side's associated `Balance` (via the plain `fungible::Inspect`
    /// supertrait). For the runtime's wiring (pallet-balances) this is
    /// the SAME concrete type as [`BalanceOf`]'s; the two
    /// associated-type paths differ only at the generic level, and the
    /// deposit constant is denominated in the hold side's.
    pub type HoldBalanceOf<T> =
        <<T as Config>::Currency as frame_support::traits::fungible::Inspect<
            <T as frame_system::Config>::AccountId,
        >>::Balance;

    /// A reason for the pallet placing a hold on funds (ADR-046 §3, issue
    /// #230). `construct_runtime!` folds this into the runtime's
    /// `RuntimeHoldReason`, so the encryption-key deposit is tagged
    /// distinctly from bonds and escrow reservations -- ADR-046 §3's "a
    /// dedicated hold reason, never `Currency::reserve`".
    #[pallet::composite_enum]
    pub enum HoldReason {
        /// The [`EncryptionKeyDeposit`](Config::EncryptionKeyDeposit):
        /// held from the provider at its first `set_encryption_key`, for
        /// the `EncryptionKeys` state's whole life. ADR-046 §3: "released
        /// when the key is removed" -- and no removal path exists today
        /// (issue #230's own survey: the key is "overwritten on rotation,
        /// never removed"), so the deposit persists with the state it
        /// prices; a future removal path releases it there. Rotation does
        /// NOT re-hold (the hold is per-(reason, account); re-holding a
        /// fixed amount would double it).
        #[codec(index = 0)]
        EncryptionKeyDeposit,
    }

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// See [`KeyOwnership`].
        type KeyOwnership: KeyOwnership<Self::AccountId>;
        /// Origin for `Registered -> Verified` in [`Pallet::set_status`]
        /// (ADR-049 Amendment 3, issue #337): provider verification is a
        /// governance act -- a proposal approved by two thirds of the
        /// active validators and executed after the timelock. The runtime
        /// wires governance-or-root (root is the one-release rollback arm,
        /// ADR-049 §8). The Control Plane holds no authority here: it
        /// records the identity ceremony, validators turn it into a chain
        /// fact. A later amendment swaps this for a validator attestation
        /// behind the same slot.
        type VerificationOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// Origin for the adjudication edges of [`Pallet::set_status`]:
        /// `Active -> Suspended`, `Suspended -> Active` and every
        /// `-> Removed` (ADR-049 §3 stage C). The runtime wires
        /// governance-or-root (root is the rollback arm, ADR-049 §8).
        type AdjudicationOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        /// ADR-038 §3's mirror-maintenance seam: every ProviderStatus
        /// change that can toggle Active (set_status, slash_bond's
        /// forced suspension) notifies pallet-scheduling to recompute the
        /// provider's membership in its bounded SchedulableProviders set.
        /// The `()` default keeps mocks and non-scheduling runtimes working
        /// unchanged.
        type SchedulableMirror: SchedulableMirror<Self::AccountId>;
        /// Bonds a provider's stake (ADR-036 §1). Reuses the same
        /// `pallet_balances` instance already backing Network Validator
        /// stake and escrow `payer` reservations -- no new asset pallet.
        /// ADR-046 §3 (issue #230) adds the [`MutateHold`] half: the
        /// encryption-key deposit is a tagged hold, never a plain
        /// `reserve` (the ADR's words: a plain reserve would be
        /// indistinguishable from bonds and escrow). The ADR-036 §5 role
        /// guards read the bookkeeping maps (ProviderBonds /
        /// PayerOpenEscrowCount / Validators), not the reserved balance,
        /// so they ignore held deposits -- verified for this runtime's
        /// wiring.
        type Currency: ReservableCurrency<Self::AccountId>
            + MutateHold<Self::AccountId, Reason = Self::RuntimeHoldReason>;
        /// The overarching hold reason (the runtime's derived
        /// `RuntimeHoldReason`): the pallet's [`HoldReason`] folds into it
        /// through the `construct_runtime!`-generated `From` impl.
        type RuntimeHoldReason: From<HoldReason>;
        /// ADR-046 §3 (issue #230): the deposit `set_encryption_key`
        /// holds from the provider for its `EncryptionKeys` state. "A
        /// small deposit" (the ADR's words): 10 = 1% of MinProviderStake,
        /// the same per-state floor pallet-scheduling's fixed deposit
        /// part uses. The key's size is fixed by type (1216 bytes), so a
        /// flat deposit prices it; ADR-046 §6: set at implementation,
        /// documented next to the runtime's economic constants.
        #[pallet::constant]
        type EncryptionKeyDeposit: Get<HoldBalanceOf<Self>>;
        /// Backs [`Pallet::bond_stake`]'s reserve-contamination guard; the
        /// runtime wires this to `pallet-escrow::PayerOpenEscrowCount`.
        type EscrowInspector: EscrowPayerInspector<Self::AccountId>;
        /// Backs [`Pallet::bond_stake`]'s reserve-contamination guard; the
        /// runtime wires this to `pallet-network-validator::Validators`.
        type ValidatorInspector: ValidatorRegistrationInspector<Self::AccountId>;
        /// Backs [`Pallet::request_unbond`]/[`Pallet::withdraw_unbonded`]'s
        /// slash-then-exit race guard; the runtime wires this to
        /// `pallet-provider-slashing::PendingSlashes`.
        type SlashInspector: ProviderSlashInspector<Self::AccountId>;
        /// Minimum bonded stake a provider must hold to reach
        /// [`ProviderStatus::Active`] (ADR-036 §3: `MinProviderStake`), and
        /// the minimum amount a first [`Pallet::bond_stake`] call must
        /// reserve. Top-ups above this floor are unrestricted.
        #[pallet::constant]
        type MinStake: Get<BalanceOf<Self>>;
        /// Blocks a bond stays reserved-but-inert after
        /// [`Pallet::request_unbond`] before [`Pallet::withdraw_unbonded`]
        /// may release it.
        #[pallet::constant]
        type UnbondingPeriod: Get<BlockNumberFor<Self>>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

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
    pub enum ProviderStatus {
        Registered,
        Verified,
        Active,
        Suspended,
        Removed,
    }

    #[derive(
        Clone, Decode, DecodeWithMemTracking, Encode, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    #[scale_info(skip_type_params(T))]
    pub struct Provider<T: Config> {
        pub owner: T::AccountId,
        pub public_key: [u8; 32],
        pub status: ProviderStatus,
    }

    /// Lifecycle of a provider's bond (ADR-036 §1), mirroring
    /// `pallet-network-validator::ValidatorStatus`'s shape: stake stays
    /// reserved (and therefore still slashable) throughout `Exiting`, only
    /// released by [`Pallet::withdraw_unbonded`] once
    /// [`Config::UnbondingPeriod`] has elapsed.
    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub enum BondStatus<BlockNumber> {
        Active,
        Exiting { available_at: BlockNumber },
    }

    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct BondRecord<Balance, BlockNumber> {
        pub stake: Balance,
        pub status: BondStatus<BlockNumber>,
    }

    #[pallet::storage]
    #[pallet::getter(fn providers)]
    pub type Providers<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, Provider<T>, OptionQuery>;

    #[pallet::storage]
    pub type ProviderByKey<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], T::AccountId, OptionQuery>;

    /// ADR-045 §3's provider encryption keys (ADR-050 §2's hybrid KEM):
    /// AccountId -> the [`ENCRYPTION_KEY_LEN`]-byte X-Wing public key
    /// published through [`Pallet::set_encryption_key`]. Absence IS the
    /// "no key" state -- and a provider without a key is not eligible
    /// for tenant-signed (v2) workloads (pallet-scheduling reads this
    /// fact through its `EncryptionKeySource` seam).
    ///
    /// A SEPARATE map, not a field of [`Provider`], on purpose: adding a
    /// field to the stored struct would change every existing record's
    /// SCALE shape -- a migration an additive change must not carry
    /// (the `ProviderBonds` map below is the same precedent: bonds are
    /// their own map, not a Provider field) -- while a separate map
    /// leaves pre-existing providers key-less, which is exactly
    /// ADR-045 §3's semantics. Insertion overwrites: rotation.
    #[pallet::storage]
    #[pallet::getter(fn encryption_key)]
    pub type EncryptionKeys<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, [u8; ENCRYPTION_KEY_LEN], OptionQuery>;

    /// Provider stake bonds (ADR-036 §1). A present entry means the
    /// provider's stake is currently reserved -- in `Active` status it
    /// backs the provider's `Active` status directly; in `Exiting` it
    /// remains reserved, and therefore still reachable by
    /// `pallet-provider-slashing::execute_slash`, until
    /// [`Pallet::withdraw_unbonded`] actually releases it.
    #[pallet::storage]
    #[pallet::getter(fn provider_bonds)]
    pub type ProviderBonds<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BondRecord<BalanceOf<T>, BlockNumberFor<T>>,
        OptionQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        ProviderRegistered {
            provider: T::AccountId,
        },
        StatusChanged {
            provider: T::AccountId,
            status: ProviderStatus,
        },
        /// A first bond or a top-up. `total` is the bond's new stake after
        /// this call.
        BondIncreased {
            provider: T::AccountId,
            added: BalanceOf<T>,
            total: BalanceOf<T>,
        },
        UnbondRequested {
            provider: T::AccountId,
            available_at: BlockNumberFor<T>,
        },
        BondWithdrawn {
            provider: T::AccountId,
            amount: BalanceOf<T>,
        },
        /// ADR-045 §3: the provider published (or rotated) its hybrid
        /// encryption key. The key itself is public by design and stays
        /// readable in [`EncryptionKeys`]; the event names WHO rotated,
        /// which is the fact ADR-045 §6's erasure story turns on (the
        /// provider destroys the old private key after rotating).
        EncryptionKeySet {
            provider: T::AccountId,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        AlreadyRegistered,
        PublicKeyAlreadyRegistered,
        InvalidPublicKey,
        ProviderNotFound,
        InvalidStatusTransition,
        /// `Verified -> Active` requires a bond of at least `MinStake`
        /// (ADR-036 §1).
        InsufficientBondForActive,
        /// A first `bond_stake` call must reserve at least `MinStake`.
        InsufficientStake,
        InsufficientFreeBalance,
        /// `bond_stake`/`request_unbond` called while already `Exiting`.
        AlreadyExiting,
        /// No bond exists for this account.
        NotBonded,
        /// `withdraw_unbonded` called on a bond that is not `Exiting`.
        NotExiting,
        /// `UnbondingPeriod` has not yet elapsed.
        UnbondingNotComplete,
        UnbondingPeriodOverflow,
        /// A live pending slash exists in `pallet-provider-slashing` for
        /// this account -- exit is blocked until it resolves (ADR-036 §6).
        SlashPending,
        /// The caller currently has funds locked in an open `pallet-escrow`
        /// escrow as `payer` (see [`super::EscrowPayerInspector`]).
        PayerHasOpenEscrow,
        /// The caller is currently a registered Network Validator (see
        /// [`super::ValidatorRegistrationInspector`]).
        CallerIsRegisteredValidator,
        /// ADR-045 §3: `set_encryption_key` was called with the all-zero
        /// key. The fixed-size array already enforces the 1216-byte
        /// length; the zero key is the one byte pattern that is never a
        /// valid X-Wing public key, rejected exactly as
        /// `register_provider` rejects the all-zero identity key.
        InvalidEncryptionKey,
        /// ADR-046 §3 (issue #230): the caller's free balance cannot
        /// cover the [`EncryptionKeyDeposit`](Config::EncryptionKeyDeposit)
        /// hold. The hold is Exact: an under-funded provider's first
        /// `set_encryption_key` is refused -- the deposit is the
        /// anti-spam price of the `EncryptionKeys` state, and fees alone
        /// (charged per call, not per state) would not bound it.
        InsufficientKeyDepositFunds,
        /// ADR-049 Amendment 3 (issue #337): `set_status(Verified -> Active)`
        /// is refused for every origin. A provider becomes `Active` only by
        /// calling [`Pallet::activate`] itself, with its bond in place.
        ActivationIsSelfService,
        /// The statement key is not the signer's own account.
        PublicKeyNotOwnAccount,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::register_provider())]
        pub fn register_provider(origin: OriginFor<T>, public_key: [u8; 32]) -> DispatchResult {
            let owner = ensure_signed(origin)?;
            Self::do_register_provider(owner, public_key)
        }

        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::set_status())]
        pub fn set_status(
            origin: OriginFor<T>,
            provider: T::AccountId,
            status: ProviderStatus,
        ) -> DispatchResult {
            // ADR-049 §3 (stage C, issue #335): the origin depends on the
            // edge. The transition is validated first, so a refused edge
            // never reveals which origin it needed.
            let current = Providers::<T>::get(&provider)
                .ok_or(Error::<T>::ProviderNotFound)?
                .status;
            ensure!(
                Self::valid_transition(current, status),
                Error::<T>::InvalidStatusTransition
            );
            match (current, status) {
                // ADR-049 Amendment 3: verification is governed.
                (ProviderStatus::Registered, ProviderStatus::Verified) => {
                    T::VerificationOrigin::ensure_origin(origin)?;
                }
                // ADR-049 Amendment 3: no origin -- root and governance
                // included -- makes a Verified provider Active. Only the
                // provider's own bond-gated `activate()` does.
                (ProviderStatus::Verified, ProviderStatus::Active) => {
                    return Err(Error::<T>::ActivationIsSelfService.into());
                }
                // Adjudication: suspension, reinstatement, removal.
                _ => {
                    T::AdjudicationOrigin::ensure_origin(origin)?;
                }
            }
            Self::apply_status(&provider, status)?;
            Ok(())
        }

        /// ADR-049 §3 (stage C, issue #335): the provider activates itself.
        /// `Verified -> Active`, signed by the provider's own account (the
        /// Agent key IS the account, owner decision 2026-12-08), gated on the
        /// exact precondition ADR-036 §1 enforces -- a bond of at least
        /// `MinStake`. No privileged origin is involved: `set_status`
        /// refuses this edge for every origin (ADR-049 Amendment 3), so
        /// nobody can make a provider Active unilaterally. Reinstatement from
        /// `Suspended` stays an adjudication edge ([`Pallet::set_status`]).
        #[pallet::call_index(7)]
        #[pallet::weight(T::WeightInfo::activate())]
        pub fn activate(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let record = Providers::<T>::get(&who).ok_or(Error::<T>::ProviderNotFound)?;
            ensure!(
                record.status == ProviderStatus::Verified,
                Error::<T>::InvalidStatusTransition
            );
            Self::apply_status(&who, ProviderStatus::Active)
        }

        // call_index 2 was `register_provider_for` (the Control Plane bridge
        // registering a provider on its behalf, `RegistrationOrigin`). It is
        // retired -- never reuse the index (ADR-049 stage D, issue #337): a
        // provider registers itself with `register_provider` (call_index 0).

        /// Bond (or top up) the caller's own provider stake (ADR-036 §1).
        /// Self-service, deliberately decoupled from registration: the
        /// caller must already be a registered provider, but no privileged
        /// origin is involved. The first call must reserve at least
        /// `MinStake`; subsequent top-ups are unrestricted.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::bond_stake())]
        pub fn bond_stake(origin: OriginFor<T>, amount: BalanceOf<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                Providers::<T>::contains_key(&who),
                Error::<T>::ProviderNotFound
            );
            // Reserve-contamination guard (ADR-036 §5): both the other two
            // roles already refuse an account that holds this one; bonding
            // refuses an account that already holds either of them.
            ensure!(
                !T::EscrowInspector::has_open_escrow(&who),
                Error::<T>::PayerHasOpenEscrow
            );
            ensure!(
                !T::ValidatorInspector::is_registered(&who),
                Error::<T>::CallerIsRegisteredValidator
            );

            let total = ProviderBonds::<T>::try_mutate(
                &who,
                |maybe_record| -> Result<BalanceOf<T>, DispatchError> {
                    match maybe_record {
                        None => {
                            ensure!(amount >= T::MinStake::get(), Error::<T>::InsufficientStake);
                            T::Currency::reserve(&who, amount)
                                .map_err(|_| Error::<T>::InsufficientFreeBalance)?;
                            *maybe_record = Some(BondRecord {
                                stake: amount,
                                status: BondStatus::Active,
                            });
                            T::SlashInspector::newly_bonded(&who);
                            Ok(amount)
                        }
                        Some(record) => {
                            ensure!(
                                !matches!(record.status, BondStatus::Exiting { .. }),
                                Error::<T>::AlreadyExiting
                            );
                            T::Currency::reserve(&who, amount)
                                .map_err(|_| Error::<T>::InsufficientFreeBalance)?;
                            // A bond that was used up starts again as a new one.
                            if record.stake.is_zero() {
                                T::SlashInspector::newly_bonded(&who);
                            }
                            record.stake = record.stake.saturating_add(amount);
                            Ok(record.stake)
                        }
                    }
                },
            )?;
            Self::deposit_event(Event::BondIncreased {
                provider: who,
                added: amount,
                total,
            });
            Ok(())
        }

        /// Begin unbonding. The stake stays reserved until
        /// `UnbondingPeriod` has elapsed. An `Active` provider returns to
        /// `Verified` at once, so it takes no new lease while its bond is
        /// leaving (ADR-036 §1); it activates again after bonding. Fails if
        /// a live pending slash exists (ADR-036 §6).
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::request_unbond())]
        pub fn request_unbond(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                !T::SlashInspector::has_pending_slash(&who),
                Error::<T>::SlashPending
            );
            let available_at = ProviderBonds::<T>::try_mutate(
                &who,
                |maybe_record| -> Result<BlockNumberFor<T>, DispatchError> {
                    let record = maybe_record.as_mut().ok_or(Error::<T>::NotBonded)?;
                    ensure!(
                        !matches!(record.status, BondStatus::Exiting { .. }),
                        Error::<T>::AlreadyExiting
                    );
                    let now = frame_system::Pallet::<T>::block_number();
                    let available_at = now
                        .checked_add(&T::UnbondingPeriod::get())
                        .ok_or(Error::<T>::UnbondingPeriodOverflow)?;
                    record.status = BondStatus::Exiting { available_at };
                    Ok(available_at)
                },
            )?;
            Self::deposit_event(Event::UnbondRequested {
                provider: who.clone(),
                available_at,
            });
            if Providers::<T>::get(&who).is_some_and(|p| p.status == ProviderStatus::Active) {
                Self::apply_status(&who, ProviderStatus::Verified)?;
            }
            Ok(())
        }

        /// Release the reserved stake once unbonding has completed and
        /// remove the bond record. Re-checks for a live pending slash (not
        /// only at `request_unbond` time -- ADR-036 §6): a breach can be
        /// detected after unbonding has already begun.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::withdraw_unbonded())]
        pub fn withdraw_unbonded(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let record = ProviderBonds::<T>::get(&who).ok_or(Error::<T>::NotBonded)?;
            match record.status {
                BondStatus::Exiting { available_at } => {
                    let now = frame_system::Pallet::<T>::block_number();
                    ensure!(now >= available_at, Error::<T>::UnbondingNotComplete);
                }
                BondStatus::Active => return Err(Error::<T>::NotExiting.into()),
            }
            ensure!(
                !T::SlashInspector::has_pending_slash(&who),
                Error::<T>::SlashPending
            );
            T::Currency::unreserve(&who, record.stake);
            ProviderBonds::<T>::remove(&who);
            Self::deposit_event(Event::BondWithdrawn {
                provider: who,
                amount: record.stake,
            });
            Ok(())
        }

        /// ADR-045 §3's dedicated provider encryption key (with ADR-050
        /// §2's stage-0 hybrid KEM): the provider publishes its hybrid
        /// X-Wing public key ([`ENCRYPTION_KEY_LEN`] bytes -- ML-KEM-768
        /// encapsulation key followed by X25519, the
        /// `control-plane/internal/hybridkem` published format) next to
        /// its Ed25519 identity key. The two rotate INDEPENDENTLY: this
        /// call overwrites the stored key, and a provider that rotates
        /// and destroys the old private key makes every envelope still
        /// encrypted to the old key unreadable -- ADR-012 §4 / ADR-045
        /// §6's erasure mechanism.
        ///
        /// Validation is length + non-zero, nothing more: the key is
        /// OPAQUE on-chain (the runtime never parses an ML-KEM or X25519
        /// key -- ADR-045 §3 stores it for the tenant's client to read),
        /// and the fixed-size array makes the length a type fact. NO
        /// uniqueness check across providers (judgment call, named in
        /// the PR): two providers publishing the same key is the
        /// operator's own choice -- the key is public by design, the
        /// HPKE `info` binds every envelope to its lease and chain
        /// (ADR-045 §3), and enforcing uniqueness would need a reverse
        /// index plus deletion-on-rotation, none of which eligibility
        /// or erasure needs.
        ///
        /// A provider WITHOUT a stored key is not eligible for
        /// tenant-signed (v2) workloads (ADR-045 §3): pallet-scheduling
        /// reads this fact through its `EncryptionKeySource` seam when a
        /// v2 request scans candidates. The custodial v1 path is
        /// unaffected. Lifecycle status is deliberately NOT gated here:
        /// a registered provider may publish or rotate its key at any
        /// point (erasure must work while suspended, and a first key is
        /// typically published before activation).
        ///
        /// The key rides in a `Box` so the generated `Call` enum keeps
        /// its inline size small (clippy's `large_enum_variant`: the
        /// other variants are tens of bytes, this one would be 1216).
        /// The SCALE wire format is IDENTICAL to an inline array --
        /// `Box<T>` encodes as `T` -- so the encoders that will submit
        /// this call (the provider's own client, slice 2's tooling) see
        /// no difference.
        ///
        /// ADR-046 §3 (issue #230): the first call holds
        /// [`Config::EncryptionKeyDeposit`] from the provider under
        /// [`HoldReason::EncryptionKeyDeposit`] -- the deposit list's
        /// second entry (issue #230's own survey named this exact map:
        /// 1216 bytes per provider, "overwritten on rotation, never
        /// removed"). The hold is Exact (an under-funded provider is
        /// refused -- `InsufficientKeyDepositFunds`) and idempotent on
        /// rotation: the hold is per-(reason, account), so a re-set
        /// checks `balance_on_hold` first and never doubles it. The ADR
        /// releases it "when the key is removed" -- no removal path
        /// exists today, so the deposit persists with the state it
        /// prices; a future removal path releases it there.
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::set_encryption_key())]
        pub fn set_encryption_key(
            origin: OriginFor<T>,
            encryption_key: alloc::boxed::Box<[u8; ENCRYPTION_KEY_LEN]>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                Providers::<T>::contains_key(&who),
                Error::<T>::ProviderNotFound
            );
            ensure!(
                *encryption_key != [0u8; ENCRYPTION_KEY_LEN],
                Error::<T>::InvalidEncryptionKey
            );
            // ADR-046 §3 (issue #230): the deposit hold. Idempotent on
            // rotation -- the hold is per-(reason, account), so re-holding
            // the fixed amount would double it; the balance check skips
            // the hold when one is already in place.
            if T::Currency::balance_on_hold(&HoldReason::EncryptionKeyDeposit.into(), &who)
                .is_zero()
            {
                T::Currency::hold(
                    &HoldReason::EncryptionKeyDeposit.into(),
                    &who,
                    T::EncryptionKeyDeposit::get(),
                )
                .map_err(|_| Error::<T>::InsufficientKeyDepositFunds)?;
            }
            // Insert, not try_mutate: overwriting IS the rotation
            // (ADR-045 §6), and the non-zero guard above is the only
            // write gate.
            EncryptionKeys::<T>::insert(&who, *encryption_key);
            Self::deposit_event(Event::EncryptionKeySet { provider: who });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// Replaces the statement key of `owner` when it is `outgoing`, and does
        /// nothing otherwise. A runtime entry point for key rotation.
        pub fn rotate_public_key(
            owner: &T::AccountId,
            outgoing: [u8; 32],
            public_key: [u8; 32],
        ) -> DispatchResult {
            let Some(mut provider) = Providers::<T>::get(owner) else {
                return Ok(());
            };
            if provider.public_key != outgoing {
                return Ok(());
            }
            ensure!(
                !ProviderByKey::<T>::contains_key(public_key),
                Error::<T>::PublicKeyAlreadyRegistered
            );
            ProviderByKey::<T>::remove(outgoing);
            ProviderByKey::<T>::insert(public_key, owner);
            provider.public_key = public_key;
            Providers::<T>::insert(owner, provider);
            Ok(())
        }

        fn do_register_provider(owner: T::AccountId, public_key: [u8; 32]) -> DispatchResult {
            ensure!(public_key != [0; 32], Error::<T>::InvalidPublicKey);
            ensure!(
                T::KeyOwnership::is_own_key(&owner, &public_key),
                Error::<T>::PublicKeyNotOwnAccount
            );
            ensure!(
                !Providers::<T>::contains_key(&owner),
                Error::<T>::AlreadyRegistered
            );
            ensure!(
                !ProviderByKey::<T>::contains_key(public_key),
                Error::<T>::PublicKeyAlreadyRegistered
            );

            Providers::<T>::insert(
                &owner,
                Provider::<T> {
                    owner: owner.clone(),
                    public_key,
                    status: ProviderStatus::Registered,
                },
            );
            ProviderByKey::<T>::insert(public_key, &owner);
            Self::deposit_event(Event::ProviderRegistered { provider: owner });
            Ok(())
        }

        /// Writes a validated status change. ADR-036 §1 (and issue #192):
        /// EVERY edge into `Active` -- `Verified -> Active` and
        /// `Suspended -> Active` alike -- requires a bond of at least
        /// `MinStake`, so a provider whose stake was slashed below the
        /// minimum (or unbonded) cannot be reinstated into scheduling. Then
        /// ADR-038 §3's mirror is notified: the status just written is an
        /// eligibility fact change. A loud failure there (mirror at its
        /// bound) reverts the whole transition -- committing an Active
        /// status nobody can schedule is the silent inconsistency this
        /// design refuses.
        fn apply_status(provider: &T::AccountId, status: ProviderStatus) -> DispatchResult {
            if status == ProviderStatus::Active {
                let bonded = ProviderBonds::<T>::get(provider)
                    .filter(|bond| matches!(bond.status, BondStatus::Active))
                    .map(|bond| bond.stake)
                    .unwrap_or_default();
                ensure!(
                    bonded >= T::MinStake::get(),
                    Error::<T>::InsufficientBondForActive
                );
            }
            Providers::<T>::try_mutate(provider, |entry| -> DispatchResult {
                entry.as_mut().ok_or(Error::<T>::ProviderNotFound)?.status = status;
                Ok(())
            })?;
            T::SchedulableMirror::on_eligibility_changed(provider)?;
            Self::deposit_event(Event::StatusChanged {
                provider: provider.clone(),
                status,
            });
            Ok(())
        }

        fn valid_transition(from: ProviderStatus, to: ProviderStatus) -> bool {
            matches!(
                (from, to),
                (ProviderStatus::Registered, ProviderStatus::Verified)
                    | (ProviderStatus::Verified, ProviderStatus::Active)
                    | (ProviderStatus::Active, ProviderStatus::Suspended)
                    | (ProviderStatus::Suspended, ProviderStatus::Active)
                    | (ProviderStatus::Registered, ProviderStatus::Removed)
                    | (ProviderStatus::Verified, ProviderStatus::Removed)
                    | (ProviderStatus::Active, ProviderStatus::Removed)
                    | (ProviderStatus::Suspended, ProviderStatus::Removed)
            )
        }

        /// ADR-036 §6: internal, non-extrinsic entry point used by
        /// `pallet-provider-slashing::execute_slash`/`resolve_slash_appeal`
        /// to remove bonded stake -- mirrors
        /// `pallet-reputation::set_dimension_score`'s "internal-only, not a
        /// `#[pallet::call]`" pattern, so this pallet stays the only writer
        /// of `ProviderBonds` regardless of which pallet triggers a change.
        ///
        /// Mirrors `pallet-network-validator::slash_round_submitters`'s
        /// saturating pattern exactly: `slash_reserved` is capped at
        /// whatever is actually reserved regardless of `requested`, the
        /// returned shortfall tells the caller what was *not* removed, so
        /// `requested - shortfall` is the real amount taken; `ProviderBonds`
        /// is `saturating_sub`'d by that real amount, never underflows,
        /// never exceeds the bond. If the post-slash stake falls below
        /// `MinStake`, the provider is force-suspended in the same call
        /// (reusing the `Active -> Suspended` edge `valid_transition`
        /// already allows) so a now-under-collateralized provider cannot
        /// keep taking new leases while a status change is pending.
        ///
        /// Returns `(amount_actually_slashed, force_suspended)`.
        pub fn slash_bond(
            provider: &T::AccountId,
            requested: BalanceOf<T>,
        ) -> (BalanceOf<T>, bool) {
            let Some(mut record) = ProviderBonds::<T>::get(provider) else {
                return (Zero::zero(), false);
            };
            // Capped to the bond: the account's reserved balance also holds
            // unrelated deposits, which a slash must not reach.
            let requested = requested.min(record.stake);
            let (imbalance, shortfall) = T::Currency::slash_reserved(provider, requested);
            drop(imbalance); // burned: no `resolve` call, matching ADR-036 §3
            let slashed = requested.saturating_sub(shortfall);
            if slashed.is_zero() {
                return (Zero::zero(), false);
            }
            record.stake = record.stake.saturating_sub(slashed);
            let should_suspend = record.stake < T::MinStake::get();
            ProviderBonds::<T>::insert(provider, record);

            let mut force_suspended = false;
            if should_suspend {
                Providers::<T>::mutate(provider, |maybe| {
                    if let Some(entry) = maybe.as_mut() {
                        if entry.status == ProviderStatus::Active {
                            entry.status = ProviderStatus::Suspended;
                            force_suspended = true;
                        }
                    }
                });
                if force_suspended {
                    Self::deposit_event(Event::StatusChanged {
                        provider: provider.clone(),
                        status: ProviderStatus::Suspended,
                    });
                    // ADR-038 §3: the forced Active -> Suspended is an
                    // eligibility change; the mirror recomputes membership.
                    // slash_bond's signature is (BalanceOf, bool), not a
                    // Result, and the mirror's LEAVE path is infallible by
                    // construction (only its join path can fail, at the
                    // bound) -- a suspension can never produce an error
                    // here, so there is nothing to propagate. Documented
                    // rather than silently swallowed: if the join/leave
                    // shapes ever diverge, this call site is the one to
                    // revisit.
                    let _ = T::SchedulableMirror::on_eligibility_changed(provider);
                }
            }
            (slashed, force_suspended)
        }
    }

    impl<T: Config> ProviderInspector<T::AccountId> for Pallet<T> {
        fn is_registered(provider: &T::AccountId) -> bool {
            Providers::<T>::contains_key(provider)
        }

        fn is_active(provider: &T::AccountId) -> bool {
            Providers::<T>::get(provider)
                .is_some_and(|record| record.status == ProviderStatus::Active)
        }
    }

    impl<T: Config> super::ProviderBondInspector<T::AccountId> for Pallet<T> {
        fn has_open_bond(provider: &T::AccountId) -> bool {
            ProviderBonds::<T>::contains_key(provider)
        }
    }
}

#[cfg(test)]
mod tests;
