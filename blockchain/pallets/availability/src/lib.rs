#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use pallet::*;

use frame_support::{
    dispatch::{DispatchResultWithPostInfo, Pays, PostDispatchInfo},
    pallet_prelude::*,
    traits::{EnsureOrigin, Get, OriginTrait, StorageVersion},
    weights::Weight,
};
use frame_system::{pallet_prelude::*, RawOrigin};
use sp_runtime::traits::Saturating;

pub trait ProviderInspector<AccountId> {
    fn is_registered(provider: &AccountId) -> bool;
}

impl<AccountId> ProviderInspector<AccountId> for () {
    fn is_registered(_: &AccountId) -> bool {
        true
    }
}

/// Narrow interface for checking whether an account is currently a bonded,
/// active Network Validator (ADR-011). Deliberately redeclared per
/// consuming pallet -- same pattern as [`ProviderInspector`] -- rather than
/// depending on `pallet-network-validator` directly, so this pallet has no
/// hard dependency on it; the runtime glues the two together.
pub trait NetworkValidatorInspector<AccountId> {
    fn is_active(validator: &AccountId) -> bool;
}

impl<AccountId> NetworkValidatorInspector<AccountId> for () {
    fn is_active(_: &AccountId) -> bool {
        false
    }
}

/// An [`EnsureOrigin`] that succeeds only for a signed origin whose account
/// is currently an active Network Validator per `T::ValidatorInspector`.
/// Modeled on `frame_system::EnsureSignedBy`, with a dynamic membership
/// check in place of a static [`SortedMembers`] set.
pub struct EnsureActiveValidator<T>(core::marker::PhantomData<T>);

impl<T, O> EnsureOrigin<O> for EnsureActiveValidator<T>
where
    T: pallet::Config,
    O: OriginTrait<AccountId = T::AccountId> + From<RawOrigin<T::AccountId>>,
{
    type Success = T::AccountId;

    fn try_origin(o: O) -> Result<Self::Success, O> {
        match o.as_system_ref() {
            Some(RawOrigin::Signed(who)) if T::ValidatorInspector::is_active(who) => {
                Ok(who.clone())
            }
            _ => Err(o),
        }
    }

    #[cfg(feature = "runtime-benchmarks")]
    fn try_successful_origin() -> Result<O, ()> {
        // There is no generic way to conjure a *registered, active*
        // validator account without real pallet-network-validator state;
        // benchmarking this origin requires a dedicated setup, not a
        // generic fallback.
        Err(())
    }
}

pub trait WeightInfo {
    fn submit_heartbeat() -> Weight;
    fn submit_proof() -> Weight;
}

impl WeightInfo for () {
    fn submit_heartbeat() -> Weight {
        Weight::zero()
    }
    fn submit_proof() -> Weight {
        Weight::zero()
    }
}

#[frame_support::pallet]
pub mod pallet {
    use super::*;
    use alloc::vec::Vec;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        /// Origin used by the validator set/control-plane bridge after it has
        /// verified the provider's signature off-chain.  The runtime stores
        /// only a bounded summary, never the raw metrics payload.
        type ProofOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        type ProviderInspector: ProviderInspector<Self::AccountId>;
        /// Backs [`EnsureActiveValidator`]; the runtime wires this to
        /// `pallet-network-validator`'s registry (ADR-011).
        type ValidatorInspector: NetworkValidatorInspector<Self::AccountId>;
        #[pallet::constant]
        type MaxProofAge: Get<BlockNumberFor<Self>>;
        /// ADR-046 §2 (issue #230): the heartbeat refund window -- at
        /// most one refunded `submit_heartbeat` per this many blocks.
        /// The ADR names the duty ("at most one refunded heartbeat per
        /// heartbeat interval") and leaves the interval to the
        /// implementation ("the pallet has no such window today"); the
        /// runtime wires 5 blocks, the on-chain expression of the
        /// system's declared heartbeat cadence (providerjoin's
        /// `defaultHeartbeatInterval` = 15s at the runtime's ~3s Aura
        /// cadence). An honest heartbeat is refunded; a spammer beating
        /// that cadence pays for every beat inside the window.
        #[pallet::constant]
        type HeartbeatRefundInterval: Get<BlockNumberFor<Self>>;
        #[pallet::constant]
        type MaxProofSamples: Get<u32>;
        type WeightInfo: WeightInfo;
    }

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// The pallet's on-chain storage version. 1 = the ADR-047 §3 state:
    /// the root-issued challenge calls (`issue_challenge`,
    /// `submit_response`) and their storage (`Challenges`,
    /// `PendingChallenges`, `NextChallengeId`) are gone. The runtime's
    /// `MigrateValidatorChallenges` (a `VersionedMigration<0,1>`) gates on
    /// this so the challenge-clearing sweep runs exactly once per chain
    /// and can never re-run over state written in between -- the #218
    /// (resource-market) precedent.
    const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    #[pallet::storage]
    pub type LastHeartbeat<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

    /// ADR-046 §2 (issue #230): the block of the provider's last
    /// REFUNDED heartbeat -- the duty-refund window's anchor. Deliberately
    /// a separate map from [`LastHeartbeat`]: LastHeartbeat is the
    /// protocol's liveness fact (written by submit_heartbeat AND by
    /// submit_proof's observed_at), while this one tracks only the refund
    /// slots -- conflating them would let a proof submission shift a
    /// provider's refund window, and vice versa. Updated only on a
    /// refunded heartbeat: a heartbeat that pays (inside the window) does
    /// not move the anchor, so a spammer cannot extend their own free
    /// window by paying.
    #[pallet::storage]
    pub type LastRefundedHeartbeat<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

    // ADR-047 §3 (issue #231, slice 2/6): this pallet's root-issued
    // challenge storage is gone. `Challenges` (provider -> challenge_id ->
    // Challenge) and `PendingChallenges` (provider -> bounded id list) were
    // removed with `issue_challenge`/`submit_response`, and the runtime's
    // `MigrateValidatorChallenges` clears every key they ever held (plus
    // `NextChallengeId`, the per-provider id counter, which would otherwise
    // be orphaned storage no call could ever read or write). What remains
    // is the provider-signed, validator-verified path below -- validator
    // rounds (ADR-011) are the challenge mechanism.

    /// Monotonic sequence accepted for each provider.  A sequence can never
    /// be submitted twice, which makes relaying a proof idempotent and
    /// prevents replay of an old availability observation.
    #[pallet::storage]
    pub type LastProofSequence<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u64, ValueQuery>;

    #[derive(
        Clone, Encode, Decode, DecodeWithMemTracking, Eq, MaxEncodedLen, PartialEq, Debug, TypeInfo,
    )]
    pub struct AvailabilitySummary<BlockNumber> {
        pub sequence: u64,
        pub observed_at: BlockNumber,
        pub successful_samples: u32,
        pub total_samples: u32,
        /// Availability in basis points (0..=10_000), not a float.
        pub availability_bps: u16,
        pub payload_hash: [u8; 32],
        pub signature: BoundedVec<u8, ConstU32<96>>,
    }

    #[pallet::storage]
    pub type LatestProof<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        AvailabilitySummary<BlockNumberFor<T>>,
        OptionQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        HeartbeatReceived {
            provider: T::AccountId,
            block: BlockNumberFor<T>,
        },
        ProofAccepted {
            provider: T::AccountId,
            sequence: u64,
            availability_bps: u16,
            successful_samples: u32,
            total_samples: u32,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        ProviderNotRegistered,
        ProofSequenceReplay,
        ProofTooOld,
        InvalidProofSamples,
        InvalidProofSignature,
        ProofSignatureTooLong,
        ProofSequenceOverflow,
        /// The sequence is not the one after the last accepted proof's.
        ProofSequenceGap,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::submit_heartbeat())]
        pub fn submit_heartbeat(origin: OriginFor<T>) -> DispatchResultWithPostInfo {
            let provider = ensure_signed(origin)?;
            ensure!(
                T::ProviderInspector::is_registered(&provider),
                Error::<T>::ProviderNotRegistered
            );
            let block = frame_system::Pallet::<T>::block_number();
            LastHeartbeat::<T>::insert(&provider, block);
            Self::deposit_event(Event::HeartbeatReceived {
                provider: provider.clone(),
                block,
            });
            // ADR-046 §2 (issue #230): submit_heartbeat is a duty -- the
            // provider's up-front charge is refunded at most once per
            // HeartbeatRefundInterval (the ADR names the duty and leaves
            // the window to the implementation; the runtime wires 5
            // blocks ~ the system's 15s cadence). First heartbeat ever:
            // refunded. Inside the window since the last REFUNDED one:
            // keeps its fee (and does not move the anchor -- paying can
            // never extend a spammer's free window).
            let refunded = match LastRefundedHeartbeat::<T>::get(&provider) {
                None => true,
                Some(last) => block >= last.saturating_add(T::HeartbeatRefundInterval::get()),
            };
            if refunded {
                LastRefundedHeartbeat::<T>::insert(&provider, block);
                Ok(PostDispatchInfo {
                    actual_weight: None,
                    pays_fee: Pays::No,
                })
            } else {
                Ok(().into())
            }
        }

        // ADR-047 §3 (issue #231, slice 2/6): `issue_challenge` (call_index
        // 1) and `submit_response` (call_index 2) are REMOVED -- validator
        // rounds (ADR-011) are the challenge mechanism, and the root-issued
        // challenge path let the caller both issue a challenge and choose
        // its answer. Call indices 1 and 2 are a deliberate HOLE, not a
        // renumbering: `submit_proof` keeps call_index 3, so every
        // remaining call's on-wire SCALE encoding (pallet index ++ call
        // index ++ args -- FRAME gives each call variant an explicit
        // `#[codec(index = N)]`) is byte-identical to before. Renumbering
        // submit_proof down to 1 would have silently re-encoded a surviving
        // call; the gap costs nothing and keeps the wire stable. The
        // runtime's `MigrateValidatorChallenges` clears the challenge
        // state these two calls owned.

        /// Commit a validator-verified, provider-signed availability summary.
        /// Signature verification is deliberately performed by the validator
        /// bridge before this authorized call; the runtime enforces bounds,
        /// freshness and monotonic sequencing for deterministic replay safety.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::submit_proof())]
        #[allow(clippy::too_many_arguments)]
        pub fn submit_proof(
            origin: OriginFor<T>,
            provider: T::AccountId,
            sequence: u64,
            observed_at: BlockNumberFor<T>,
            successful_samples: u32,
            total_samples: u32,
            payload_hash: [u8; 32],
            signature: Vec<u8>,
        ) -> DispatchResultWithPostInfo {
            T::ProofOrigin::ensure_origin(origin)?;
            ensure!(
                T::ProviderInspector::is_registered(&provider),
                Error::<T>::ProviderNotRegistered
            );
            // Exactly the next one.
            let last = LastProofSequence::<T>::get(&provider);
            let next = last
                .checked_add(1)
                .ok_or(Error::<T>::ProofSequenceOverflow)?;
            ensure!(sequence > last, Error::<T>::ProofSequenceReplay);
            ensure!(sequence == next, Error::<T>::ProofSequenceGap);
            ensure!(
                total_samples > 0 && total_samples <= T::MaxProofSamples::get(),
                Error::<T>::InvalidProofSamples
            );
            ensure!(
                successful_samples <= total_samples,
                Error::<T>::InvalidProofSamples
            );
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(observed_at <= now, Error::<T>::ProofTooOld);
            let age = now.saturating_sub(observed_at);
            ensure!(age <= T::MaxProofAge::get(), Error::<T>::ProofTooOld);
            let availability_bps = ((successful_samples as u64)
                .checked_mul(10_000)
                .ok_or(Error::<T>::InvalidProofSamples)?
                / u64::from(total_samples)) as u16;
            let signature: BoundedVec<u8, ConstU32<96>> = signature
                .try_into()
                .map_err(|_| Error::<T>::ProofSignatureTooLong)?;
            ensure!(!signature.is_empty(), Error::<T>::InvalidProofSignature);
            LastProofSequence::<T>::insert(&provider, sequence);
            LatestProof::<T>::insert(
                &provider,
                AvailabilitySummary {
                    sequence,
                    observed_at,
                    successful_samples,
                    total_samples,
                    availability_bps,
                    payload_hash,
                    signature,
                },
            );
            // An observation older than the last heartbeat does not move it back.
            LastHeartbeat::<T>::mutate(&provider, |last| {
                *last = Some(last.map_or(observed_at, |last| last.max(observed_at)));
            });
            Self::deposit_event(Event::ProofAccepted {
                provider,
                sequence,
                availability_bps,
                successful_samples,
                total_samples,
            });
            // ADR-046 §2 (issue #230): submit_proof is a duty -- "the
            // submission is accepted". Every refusal above (unregistered
            // provider, replayed sequence, invalid samples, too-old
            // proof, bad signature) returns Err and keeps its fee; a
            // replay of an already-accepted sequence keeps its fee for
            // the same reason ("repeats one already recorded, keeps its
            // fee"). The ADR row's "for a round it is assigned to"
            // phrasing has no round concept in THIS pallet (rounds live
            // in pallet-network-validator, whose calls ADR-046 §2 does
            // not name); the pallet's own acceptance conditions -- the
            // sequence, the samples, the age, the signature -- are the
            // acceptance this duty row can mean here, and they are all
            // checked before this point.
            Ok(PostDispatchInfo {
                actual_weight: None,
                pays_fee: Pays::No,
            })
        }
    }
}

#[cfg(test)]
mod tests;
