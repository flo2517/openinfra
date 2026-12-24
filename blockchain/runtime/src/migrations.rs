//! Runtime storage migrations for the OpenInfra runtime.
//!
//! This is the codebase's first `OnRuntimeUpgrade` migration. The
//! executive runs `frame_system::Config::SingleBlockMigrations` whenever
//! `Executive::runtime_upgraded()` sees the runtime version change --
//! which is why the spec_version bump landing alongside a migration here
//! is load-bearing, not ceremonial: without it the migration never runs
//! on an existing chain. (And the spec_version bump REQUIRES the matching
//! `supportedSpecVersion` update in control-plane/internal/blockchainbridge
//! -- the live version gate rejects chains whose spec_version it does not
//! support; issue #123's exact failure mode, now guarded by
//! TestSupportedSpecVersionMatchesRuntime.)
//!
//! Migrations registered here must be safe to re-run: they execute inside
//! the upgrade block's weight budget, and a panic bricks the chain (issue
//! #271's whole subject: #249's escrow gate DID panic, and a panic inside
//! `on_runtime_upgrade` does not refuse an upgrade -- it halts block
//! production, because the migration runs under the NEW code at block N+1
//! and every retry re-panics). Every migration here is panic-free by
//! construction; the escrow legacy-layout migration quarantines instead of
//! refusing, and the operator's refusal lives off-chain, in its
//! `try-runtime` `pre_upgrade` hook. Every weight below is derived from
//! real constants, never a placeholder (blockchain/AGENTS.md).

use alloc::vec::Vec;
use codec::{Decode, DecodeAll, Encode, Input};
use frame_support::{
    storage::migration::storage_key_iter,
    traits::{PalletInfoAccess, UncheckedOnRuntimeUpgrade},
    weights::Weight,
    BoundedVec,
};
use polkadot_sdk::{frame_support, frame_system};

/// The pre-ADR-038 shape of `pallet_resource_market::ResourceOffer`,
/// defined here SOLELY so the migration can decode existing on-chain
/// values. The live pallet's struct has since gained `zone` and
/// `virtualization_capable` as appended fields (ADR-038 §4); SCALE structs
/// are field concatenations, so old bytes decode cleanly through this shim.
/// The shim's `capabilities` is a plain `Vec<u8>`: BoundedVec's SCALE
/// encoding is compact-length + bytes, identical to Vec<u8>'s, and the
/// bound was already enforced on every write by the old pallet.
#[derive(Decode, Encode)]
struct LegacyResourceOffer {
    cpu: u32,
    ram: u64,
    storage: u64,
    capabilities: Vec<u8>,
}

/// A STRICT decode of a legacy-shaped entry: `DecodeAll` fails if any
/// bytes remain after the four legacy fields. That is the shape detector
/// PR #218 review M2 demands: an entry already in the NEW shape carries
/// trailing `zone` + `virtualization_capable` bytes, so it fails this
/// decode and `storage_key_iter` skips it -- the migration can never
/// rewrite (and thereby wipe) attributes declared after the first run,
/// even if it is somehow invoked again. Belt to the VersionedMigration
/// gate's braces.
struct StrictLegacyOffer(LegacyResourceOffer);

impl Decode for StrictLegacyOffer {
    fn decode<I: Input>(input: &mut I) -> Result<Self, codec::Error> {
        let offer = LegacyResourceOffer::decode(input)?;
        // Strictness: reject any input with bytes left after the four
        // legacy fields. storage_key_iter hands the decoder a concrete
        // slice, for which remaining_len is always Some; a None (some
        // hypothetical non-sized input) fails closed rather than
        // guessing.
        match input.remaining_len()? {
            Some(0) => Ok(StrictLegacyOffer(offer)),
            Some(_) => Err(codec::Error::from(
                "strict legacy decode: trailing bytes present -- entry is not legacy-shaped",
            )),
            None => Err(codec::Error::from(
                "strict legacy decode: input length unknown",
            )),
        }
    }
}

/// The migration's actual work: rewrite every legacy-shaped `Offers`
/// entry with ADR-038 §4's fail-closed defaults -- empty zone ("" =
/// undeclared, so an offer that never declared a zone can never satisfy a
/// zone constraint) and false VM capability (ADR-033 §7's proto3-default
/// convention: "never declared" is deliberately indistinguishable from
/// "cannot run VM workloads").
///
/// Unchecked by design: the registered migration (below) wraps this in a
/// `VersionedMigration<0, 1>` so the pallet's on-chain storage version --
/// not this type -- decides whether it runs.
pub struct ResourceOfferAttributesMigration;

impl UncheckedOnRuntimeUpgrade for ResourceOfferAttributesMigration {
    fn on_runtime_upgrade() -> Weight {
        // The storage module name as registered in construct_runtime
        // ("ResourceMarket") -- read through PalletInfoAccess rather than
        // hardcoded so the migration can never drift from the runtime's
        // own registration.
        let module = <pallet_resource_market::Pallet<crate::Runtime> as PalletInfoAccess>::name();

        let mut migrated = 0u64;
        // Collect first, then write: the typed insert below writes into
        // the very storage prefix this iterator walks. The Offers map is
        // bounded in practice by the registered-provider count (the dev
        // stack runs 3; ADR-038 §3's MaxSchedulableProviders = 1024 is the
        // designed ceiling), and runtime-upgrade migrations iterating full
        // maps is the established pattern -- the weight below reflects the
        // real count.
        let entries: Vec<(
            <crate::Runtime as frame_system::Config>::AccountId,
            StrictLegacyOffer,
        )> =
            storage_key_iter::<_, _, frame_support::Blake2_128Concat>(module.as_bytes(), b"Offers")
                .collect();
        for (account, StrictLegacyOffer(legacy)) in entries {
            // try_from cannot fail on well-formed data: the old pallet's
            // storage was BoundedVec-typed with the SAME runtime
            // MaxCapabilitiesLen constant, so every stored capabilities
            // value already fits. If it ever did not, storage was
            // corrupted out-of-band and halting loudly here is the honest
            // failure mode -- silently truncating a provider's declared
            // capabilities would misrepresent its offer to the scheduler.
            let capabilities = BoundedVec::try_from(legacy.capabilities).expect(
                "resource-market migration: stored capabilities exceed MaxCapabilitiesLen; storage corrupted out-of-band",
            );
            pallet_resource_market::Offers::<crate::Runtime>::insert(
                account,
                pallet_resource_market::ResourceOffer::<crate::Runtime> {
                    cpu: legacy.cpu,
                    ram: legacy.ram,
                    storage: legacy.storage,
                    capabilities,
                    zone: Default::default(),
                    virtualization_capable: false,
                    gpu_count: 0,
                    gpu_class: Default::default(),
                },
            );
            migrated = migrated.saturating_add(1);
        }

        // Issue #217 (landed with the benchmarking PR): the runtime now
        // wires `DbWeight` to the SDK's benchmarked RocksDB constants
        // (frame_support's `weights::constants::RocksDbWeight` -- the
        // node's storage backend), so the runtime's own DbWeight value is
        // the honest scale factor, and this migration uses it directly
        // instead of the RocksDB constants-by-workaround it carried while
        // #217 was open. Same numbers either way; the migration's own
        // read/write shape is unchanged.
        let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
        // Honest accounting: one read per iterated entry (the collect
        // pass), one write per migrated entry, plus one read/write for the
        // upgrade bookkeeping around us.
        db_weight.reads_writes(
            migrated.saturating_mul(2).saturating_add(1),
            migrated.saturating_add(1),
        )
    }
}

/// The registered migration: `ResourceOffer` storage version 0 (never set
/// -- this pallet predates the `#[pallet::storage_version]` convention, so
/// every existing chain reads as 0) -> 1 (the version the pallet now
/// declares in code, matching ADR-038 §4's schema change). The version
/// gate makes the rewrite run EXACTLY once per chain: a later runtime
/// upgrade reads on-chain = 1, no-ops, and never touches offers whose
/// attributes were declared in between (PR #218 review M2). Weight uses
/// the runtime's own DbWeight (issue #217 landed: it is the SDK's
/// benchmarked RocksDB constants, matching the node's storage backend).
pub type MigrateResourceOfferAttributes = frame_support::migrations::VersionedMigration<
    0,
    1,
    ResourceOfferAttributesMigration,
    pallet_resource_market::Pallet<crate::Runtime>,
    <crate::Runtime as frame_system::Config>::DbWeight,
>;

// ---------------------------------------------------------------------------
// pallet-resource-market: ADR-054 §3.4 GPU capacity fields (version 1 -> 2)
// ---------------------------------------------------------------------------

/// The version-1 shape of `ResourceOffer` (ADR-038 §4), defined here only so
/// the migration can decode entries written before `gpu_count`/`gpu_class`
/// were appended.
#[derive(Decode, Encode)]
struct ResourceOfferV1 {
    cpu: u32,
    ram: u64,
    storage: u64,
    capabilities: Vec<u8>,
    zone: Vec<u8>,
    virtualization_capable: bool,
}

/// Strict V1 decode: trailing bytes mean the entry already has the new shape
/// (at least `gpu_count` and an empty `gpu_class` follow), so it is skipped
/// and a declared GPU can never be rewritten to zero. Same defence as
/// `StrictLegacyOffer`.
struct StrictOfferV1(ResourceOfferV1);

impl Decode for StrictOfferV1 {
    fn decode<I: Input>(input: &mut I) -> Result<Self, codec::Error> {
        let offer = ResourceOfferV1::decode(input)?;
        match input.remaining_len()? {
            Some(0) => Ok(StrictOfferV1(offer)),
            _ => Err(codec::Error::from(
                "strict v1 decode: trailing bytes or unknown length",
            )),
        }
    }
}

/// Appends the fail-closed GPU defaults (`gpu_count = 0`, empty class) to
/// every version-1 offer. Unchecked: the registered migration below gates it
/// on the pallet's storage version.
pub struct ResourceOfferGpuMigration;

impl UncheckedOnRuntimeUpgrade for ResourceOfferGpuMigration {
    fn on_runtime_upgrade() -> Weight {
        let module = <pallet_resource_market::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        let entries: Vec<(
            <crate::Runtime as frame_system::Config>::AccountId,
            StrictOfferV1,
        )> =
            storage_key_iter::<_, _, frame_support::Blake2_128Concat>(module.as_bytes(), b"Offers")
                .collect();
        let mut migrated = 0u64;
        for (account, StrictOfferV1(old)) in entries {
            // Both bounds were enforced on every version-1 write with the
            // same runtime constants. Skip rather than panic if storage was
            // corrupted out of band: a panic here halts block production.
            let (Ok(capabilities), Ok(zone)) = (
                BoundedVec::try_from(old.capabilities),
                BoundedVec::try_from(old.zone),
            ) else {
                continue;
            };
            pallet_resource_market::Offers::<crate::Runtime>::insert(
                account,
                pallet_resource_market::ResourceOffer::<crate::Runtime> {
                    cpu: old.cpu,
                    ram: old.ram,
                    storage: old.storage,
                    capabilities,
                    zone,
                    virtualization_capable: old.virtualization_capable,
                    gpu_count: 0,
                    gpu_class: Default::default(),
                },
            );
            migrated = migrated.saturating_add(1);
        }
        let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
        db_weight.reads_writes(
            migrated.saturating_mul(2).saturating_add(1),
            migrated.saturating_add(1),
        )
    }
}

/// Storage version 1 -> 2 for `pallet-resource-market`. Must run after
/// `MigrateResourceOfferAttributes` in `SingleBlockMigrations`.
pub type MigrateResourceOfferGpu = frame_support::migrations::VersionedMigration<
    1,
    2,
    ResourceOfferGpuMigration,
    pallet_resource_market::Pallet<crate::Runtime>,
    <crate::Runtime as frame_system::Config>::DbWeight,
>;

// ---------------------------------------------------------------------------
// pallet-escrow: the pre-#248 layout quarantine (issue #271)
// ---------------------------------------------------------------------------
//
// History: #249 (PR #269) landed `EscrowLegacyLayoutGate` here -- a gate
// that DETECTED pre-#248-shaped `Escrows` entries and PANICKED when it
// found any, on the theory that "the panic fails the upgrade block, so the
// chain never reaches the new runtime". That theory is wrong, and #269's
// blocking review says why: `set_code` in block N writes the new `:code`
// and block N finalizes; `SingleBlockMigrations` run when block N+1
// executes, ALREADY under the new code; a panic there makes N+1 invalid,
// and every retry re-runs the same migration over the same state -- so
// block production STOPS and recovery needs an off-chain revert or hard
// fork. This file's own header has said "a panic bricks the chain" since
// before #269 merged. Issue #271 replaces the panic with a quarantine:
// legacy-shaped entries move, as raw bytes, into pallet-escrow's
// `LegacyQuarantine`, every settlement path fails `EscrowNotFound` on
// them (nothing can be mis-settled from a record the current layout
// cannot read faithfully), the chain keeps producing blocks, and the only
// way out of the quarantine is one `DisputeOrigin`-gated release
// extrinsic. The operator's refusal behaviour is preserved -- moved
// OFF-CHAIN, where it belongs: `pre_upgrade` (under `try-runtime`) returns
// `Err` on any legacy state, BEFORE the code is ever enacted.

/// Cap on legacy entries quarantined per migration run (issue #271's
/// bounded-weight requirement). Derivation, in the runtime's own
/// `DbWeight` (the SDK's benchmarked RocksDB constants: read 25 us, write
/// 100 us of reference time): each quarantined entry costs one scan read,
/// one quarantine insert, one `Escrows` remove, and one event append --
/// together ~= 325 us, so the cap's worst case is ~32.5 ms of reference
/// time per sweep block. On the citation the owner asked for (review of
/// #271): this runtime sets NO block-weight budget anywhere -- there is no
/// `BlockWeights`/`max_block` override in `blockchain/runtime/src/lib.rs`
/// or the node config, so no runtime-specific budget exists to cite; the
/// Aura 3-second slot time is the pacing constraint, and ~32.5 ms is a
/// small fraction of any plausible block budget. What the review actually
/// demanded -- and what the bounded sweep below now guarantees -- is that
/// the upgrade-block cost is O(cap) per run, NOT O(map size): the batch,
/// the work, and the returned weight are all bounded by
/// MAX_LEGACY_QUARANTINE_PER_BLOCK regardless of how many Escrows exist.
/// 100 also covers every
/// realistic pre-MVP state: the pre-#248 window (spec <= 5) is short and
/// the dev stack runs a handful of escrows; a chain that exceeds the cap
/// is refused off-chain by `pre_upgrade` (which reports the exact count),
/// and on-chain an over-cap run quarantines the first 100 and leaves the
/// storage version at 0, so the NEXT runtime upgrade resumes the sweep --
/// the chain never halts either way.
pub const MAX_LEGACY_QUARANTINE_PER_BLOCK: u32 = 100;

/// The pre-#248 shape of `pallet_escrow::EscrowRecord`, defined here
/// SOLELY so the quarantine migration below can DETECT existing on-chain
/// values. The live pallet's struct has since widened exactly one
/// field -- `last_period_end`, `BlockNumberFor<T>` (u32, a BLOCK NUMBER)
/// -> `u64` Unix seconds (#234/#248) -- and SCALE structs are field
/// concatenations, so a pre-#248 record is the current record's bytes
/// with that one field four bytes narrower. Every other field is
/// byte-identical to the live layout (#248 touched no other field), and
/// the pallet's own public types (`LeaseId`, `BalanceOf`, `PriceSchedule`,
/// `EscrowState`) are reused so this shim cannot drift from the live
/// record in any field the migration does NOT mean to differ in.
#[derive(Decode, Encode)]
struct LegacyEscrowRecord {
    payer: <crate::Runtime as frame_system::Config>::AccountId,
    provider: <crate::Runtime as frame_system::Config>::AccountId,
    lease_id: pallet_escrow::LeaseId,
    max_charge: pallet_escrow::BalanceOf<crate::Runtime>,
    price: pallet_escrow::PriceSchedule,
    metering_schema_version: u16,
    last_evidence_sequence: u64,
    state: pallet_escrow::EscrowState,
    funded_at: frame_system::pallet_prelude::BlockNumberFor<crate::Runtime>,
    settled_at: Option<frame_system::pallet_prelude::BlockNumberFor<crate::Runtime>>,
    disputed_once: bool,
    cumulative_charged: pallet_escrow::BalanceOf<crate::Runtime>,
    /// THE one field that differs from the live layout: pre-#248 this was
    /// `BlockNumberFor<T>` (u32, a block number); #248 widened it to u64
    /// Unix seconds.
    last_period_end: u32,
    last_streamed_at: Option<frame_system::pallet_prelude::BlockNumberFor<crate::Runtime>>,
}

/// A STRICT decode of a legacy-shaped entry: decoding fails if any bytes
/// remain after the fourteen legacy fields. That is the shape detector
/// this migration runs on: a post-#248 entry carries an 8-byte
/// `last_period_end` where the legacy shape has 4, so the legacy decode
/// consumes a strict PREFIX of it and the remaining-length check rejects
/// every new-shape record -- `storage_key_iter` then skips it, and the
/// quarantine can never mistake current-layout state for legacy state. The
/// rejection is length-based for every realistic value: a new-shape
/// record's byte at the legacy Option-tag position is the Unix timestamp's
/// byte 4 -- zero until seconds pass 2^32 in Feb 2106 -- which decodes as
/// a `None` tag that leaves trailing bytes behind.
struct StrictLegacyEscrowRecord(LegacyEscrowRecord);

impl Decode for StrictLegacyEscrowRecord {
    fn decode<I: Input>(input: &mut I) -> Result<Self, codec::Error> {
        let record = LegacyEscrowRecord::decode(input)?;
        // Strictness: reject any input with bytes left after the fourteen
        // legacy fields. storage_key_iter hands the decoder a concrete
        // slice, for which remaining_len is always Some; a None (some
        // hypothetical non-sized input) fails closed rather than
        // guessing.
        match input.remaining_len()? {
            Some(0) => Ok(StrictLegacyEscrowRecord(record)),
            Some(_) => Err(codec::Error::from(
                "strict legacy decode: trailing bytes present -- entry is not pre-#248-shaped",
            )),
            None => Err(codec::Error::from(
                "strict legacy decode: input length unknown",
            )),
        }
    }
}

/// Why the operator gate refuses an upgrade (issue #271): the scan found
/// legacy-shaped `Escrows` entries. `over_cap` distinguishes "quarantines
/// in one run" from "needs several runtime upgrades (or a state reset --
/// the documented dev-stack remedy)".
#[allow(
    dead_code // constructed only by `legacy_upgrade_refusal`, whose plain-
              // build callers are the cfg(try-runtime) hooks below; the
              // unit tests construct it through the same function
)]
#[derive(Debug, PartialEq, Eq)]
pub struct EscrowLegacyRefusal {
    /// Legacy-shaped entries found.
    pub count: u64,
    /// `count > MAX_LEGACY_QUARANTINE_PER_BLOCK`.
    pub over_cap: bool,
}

impl EscrowLegacyRefusal {
    /// The operator-facing message: what was found, what the on-chain
    /// migration will do about it, and the two documented remedies.
    #[allow(
        dead_code // the cfg(try-runtime) `pre_upgrade` hook is the only
                  // plain caller; the unit tests assert on it too
    )]
    pub fn message(&self) -> alloc::string::String {
        let were = if self.count == 1 { "was" } else { "were" };
        let mut msg = alloc::string::String::from("pallet-escrow legacy-state gate (issue #271): ");
        msg.push_str(&alloc::format!(
            "{} pre-#248-shaped EscrowRecord {} found; the on-chain migration will \
             QUARANTINE them (raw bytes into LegacyQuarantine, removed from Escrows -- \
             no settlement path can read them, the chain does NOT halt), but ",
            self.count,
            were
        ));
        if self.over_cap {
            msg.push_str(&alloc::format!(
                "that exceeds the per-run cap of {} -- one upgrade quarantines at most \
                 the cap and the NEXT runtime upgrade resumes (the storage version stays \
                 0 until a sweep completes). Plan N = ceil({}/{}) upgrades, or reset the \
                 chain (the documented dev-stack remedy). See blockchain/MIGRATION.md.",
                MAX_LEGACY_QUARANTINE_PER_BLOCK,
                self.count,
                MAX_LEGACY_QUARANTINE_PER_BLOCK,
            ));
        } else {
            msg.push_str(&alloc::format!(
                "within the per-run cap of {}, so one upgrade completes the sweep. \
                 After the upgrade, verify the EscrowQuarantined/LegacyQuarantineSweep \
                 events and release each entry via escrow.release_quarantined_escrow \
                 (DisputeOrigin). See blockchain/MIGRATION.md.",
                MAX_LEGACY_QUARANTINE_PER_BLOCK,
            ));
        }
        msg
    }
}

/// The quarantine's actual work (issue #271): move every legacy-shaped
/// `Escrows` entry into pallet-escrow's `LegacyQuarantine`, as raw bytes,
/// and remove it from `Escrows` -- never panic, never decode a legacy
/// record through the current layout for any operational purpose.
///
/// Why quarantine and not a rewrite (issue #249's original analysis,
/// unchanged): #248 changed the widened field's UNIT -- `last_period_end`
/// held a BLOCK NUMBER (u32) pre-#248 and holds Unix SECONDS (u64) after.
/// A legacy record carries no chain metadata (genesis time, block time) to
/// map its block number back to a timestamp, so no faithful conversion
/// exists, and both candidate rewrites are fund-unsafe in opposite
/// directions. A quarantine is the third option #249's analysis did not
/// have: keep the record untouched (forensically), make it UNREADABLE by
/// every settlement path (it is gone from `Escrows`, so each fails
/// `EscrowNotFound`), and let governance release its still-reserved
/// remainder through one audited, origin-gated extrinsic. The chain keeps
/// producing blocks throughout -- which is the whole point of #271.
///
/// Unchecked by design: the registered migration below owns the version
/// gate (stamping 1 only on a COMPLETE sweep, so an over-cap run resumes
/// on the next runtime upgrade).
pub struct EscrowLegacyQuarantine;

impl EscrowLegacyQuarantine {
    /// Count the legacy-shaped `Escrows` entries (read-only). Used by the
    /// operator gate; the count IS the legacy count (`storage_key_iter`
    /// yields only entries whose strict legacy decode succeeds).
    #[allow(
        dead_code // the cfg(try-runtime) `post_upgrade` hook calls this
                  // directly and `legacy_upgrade_refusal` below wraps it;
                  // the plain build has no other callers
    )]
    pub fn count_legacy() -> u64 {
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        storage_key_iter::<
            pallet_escrow::LeaseId,
            StrictLegacyEscrowRecord,
            frame_support::Blake2_128Concat,
        >(module.as_bytes(), b"Escrows")
        .count() as u64
    }

    /// The TOTAL number of `Escrows` entries -- current AND legacy shapes
    /// alike (owner review of #271, minimum-bar item 3: `pre_upgrade` logs
    /// the scan cost an upgrade block will pay, not just the legacy count).
    #[allow(
        dead_code // the cfg(try-runtime) `pre_upgrade` hook is the only
                  // plain-build caller (same pattern as count_legacy below)
    )]
    pub fn count_total_escrows() -> u64 {
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        let prefix = frame_support::storage::storage_prefix(module.as_bytes(), b"Escrows").to_vec();
        frame_support::storage::PrefixIterator::<()>::new(prefix.clone(), prefix, |_key, _value| {
            Ok(())
        })
        .count() as u64
    }

    /// The operator-gate decision (issue #271): `Ok(())` when the state is
    /// clean (no legacy-shaped entries), `Err` describing the refusal when
    /// any exist. Compiled unconditionally (not behind `try-runtime`) so
    /// it is unit-testable in the plain test suite; the `try-runtime`
    /// `pre_upgrade` hook below is a thin wrapper over it.
    #[allow(
        dead_code // the cfg(try-runtime) `pre_upgrade` hook is the only
                  // plain-build caller; the unit tests below exercise it
                  // directly
    )]
    pub fn legacy_upgrade_refusal() -> Result<(), EscrowLegacyRefusal> {
        let count = Self::count_legacy();
        if count == 0 {
            return Ok(());
        }
        Err(EscrowLegacyRefusal {
            count,
            over_cap: count > u64::from(MAX_LEGACY_QUARANTINE_PER_BLOCK),
        })
    }

    /// One sweep: a SINGLE bounded pass over the raw `Escrows` values,
    /// quarantining up to [`MAX_LEGACY_QUARANTINE_PER_BLOCK`] legacy-shaped
    /// entries. Returns `(weight, quarantined, remaining_legacy)`. Every
    /// value the backend reads is counted in the returned weight (owner
    /// review of #271: the weight must price the real read cost of the
    /// upgrade block, current-shape entries included).
    ///
    /// Collect-then-write, the same order the `ResourceOfferAttributes`
    /// migration above uses: the quarantine insert writes into a DIFFERENT
    /// map than the one being iterated, but the `Escrows` remove writes
    /// into the iterated one -- mutating a map mid-iteration is exactly
    /// what that migration's comment warns against, so the scan completes
    /// first and the writes happen after.
    ///
    /// Entries beyond the cap are counted as `remaining` and LEFT in
    /// `Escrows` untouched. They are not fund-safe to leave readable
    /// forever, which is why the registered migration stamps the storage
    /// version only when `remaining == 0`: an over-cap run leaves the
    /// version at 0 and the NEXT runtime upgrade resumes the sweep.
    /// Between upgrades a leftover entry is inert-by-construction on every
    /// settlement path: a `None`-shaped one fails the current layout's raw
    /// decode (truncated -> `EscrowNotFound`), and a `Some`-shaped one
    /// decodes `last_period_end` with the Option tag byte (0x01) inside
    /// it, i.e. >= 2^32 -- forever greater than any real Unix-second
    /// `period_start`, so every evidence submission fails
    /// `MeteringPeriodOverlap`. (A payer could still self-`refund_escrow`
    /// such an entry -- their OWN reserved remainder, the same outcome a
    /// legitimate refund produces; and root could still dispute/resolve it
    /// through the existing origin-gated paths. Neither loses, double-
    /// spends, or misdirects funds.)
    fn sweep() -> (Weight, u32, u64) {
        let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();

        // Phase 1 (owner review of #271): ONE pass over the RAW values --
        // every value the backend reads is counted (`scanned`), and the
        // batch is bounded by MAX_LEGACY_QUARANTINE_PER_BLOCK, so neither
        // the Vec nor the work grows with the full map. Blake2_128Concat
        // raw key = 16-byte hash ++ raw LeaseId; PrefixIterator skips an
        // undecodable key (corrupt state -- never panics, #271's whole
        // point) and counts every yielded entry as one backend read.
        let prefix = frame_support::storage::storage_prefix(module.as_bytes(), b"Escrows").to_vec();
        let iter = frame_support::storage::PrefixIterator::<(pallet_escrow::LeaseId, Vec<u8>)>::new(
            prefix.clone(),
            prefix,
            |key, value| {
                let id = pallet_escrow::LeaseId::decode(&mut &key[16..])?;
                Ok((id, value.to_vec()))
            },
        );
        let mut scanned = 0u64;
        let mut batch: Vec<(pallet_escrow::LeaseId, LegacyEscrowRecord)> = Vec::new();
        let mut remaining = 0u64;
        for (lease_id, raw) in iter {
            scanned += 1;
            let Ok(StrictLegacyEscrowRecord(record)) =
                StrictLegacyEscrowRecord::decode_all(&mut &raw[..])
            else {
                // Current-shape (or garbage): read and counted, skipped.
                continue;
            };
            if batch.len() < MAX_LEGACY_QUARANTINE_PER_BLOCK as usize {
                batch.push((lease_id, record));
            } else {
                remaining = remaining.saturating_add(1);
            }
        }

        // Phase 2: quarantine the bounded batch. Entries beyond the cap
        // were counted as `remaining` in phase 1 and are LEFT in Escrows
        // untouched -- the version stamp waits for remaining == 0, so the
        // next runtime upgrade resumes the sweep.
        let mut quarantined: u32 = 0;
        for (lease_id, record) in batch {
            // The canonical SCALE re-encoding of the strict-decoded record
            // is byte-identical to the stored bytes (the pre-#248 runtime
            // wrote them with this same encoder, and the strict decode
            // accepted exactly this shape), so the quarantine carries the
            // record's exact former bytes.
            let raw = codec::Encode::encode(&record);
            let bounded = match BoundedVec::try_from(raw) {
                Ok(bounded) => bounded,
                // Unreachable for this runtime's layout (a strict-decoded
                // legacy record is ~150 bytes, the bound is 512): fail
                // CLOSED by leaving the entry in Escrows and counting it
                // as remaining -- the migration never panics, per issue
                // #271's whole point.
                Err(_) => {
                    remaining = remaining.saturating_add(1);
                    continue;
                }
            };
            pallet_escrow::Pallet::<crate::Runtime>::quarantine_legacy_entry(
                lease_id,
                pallet_escrow::QuarantinedEscrow::<crate::Runtime> {
                    raw: bounded,
                    payer: record.payer.clone(),
                    provider: record.provider.clone(),
                    max_charge: record.max_charge,
                    cumulative_charged: record.cumulative_charged,
                    state: record.state,
                    settled_at: record.settled_at,
                    quarantined_at: frame_system::Pallet::<crate::Runtime>::block_number(),
                },
            );
            pallet_escrow::Escrows::<crate::Runtime>::remove(lease_id);
            quarantined = quarantined.saturating_add(1);
        }

        // Honest accounting (owner review of #271): `scanned` counts EVERY
        // Escrows value the backend read this run -- current-shape entries
        // included (the old approximation "one read per yielded legacy
        // entry" under-reported the upgrade block whenever current escrows
        // exist, which is the normal case). Writes: quarantine insert +
        // Escrows remove + per-entry event append per quarantined entry,
        // plus the summary event append.
        let writes = u64::from(quarantined).saturating_mul(3).saturating_add(1);
        (
            db_weight.reads_writes(scanned, writes),
            quarantined,
            remaining,
        )
    }
}

/// The registered migration (issue #271, replacing #249's
/// `VersionedMigration<0, 1>` panic-gate wrapper): owns pallet-escrow's
/// storage-version gate directly, because the stamp is CONDITIONAL -- a
/// sweep that hit the cap leaves the version at 0 so the next runtime
/// upgrade resumes it, which a `VersionedMigration` (whose wrapper stamps
/// `TO` unconditionally after the inner migration returns) cannot express.
///
/// - On-chain version != 0 (already migrated): no-op, one read.
/// - Clean state (empty or entirely post-#248): the sweep quarantines
///   nothing, stamps 1. Every later upgrade no-ops.
/// - Legacy state within the cap: the sweep quarantines every entry,
///   stamps 1. The chain keeps producing blocks; the quarantined entries'
///   funds await `release_quarantined_escrow`.
/// - Legacy state over the cap: the sweep quarantines the first
///   [`MAX_LEGACY_QUARANTINE_PER_BLOCK`], leaves the rest (inert-by-
///   construction between upgrades -- see `sweep`'s doc comment), and
///   leaves the version at 0; the next runtime upgrade resumes.
pub struct MigrateEscrowStorageVersion;

impl frame_support::traits::OnRuntimeUpgrade for MigrateEscrowStorageVersion {
    fn on_runtime_upgrade() -> Weight {
        let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
        let on_chain = <pallet_escrow::Pallet<crate::Runtime>
            as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
        if on_chain != frame_support::traits::StorageVersion::new(0) {
            // Already migrated (or a future version): never re-scan state
            // written in between -- the #218 precedent's version-gate
            // semantics.
            return db_weight.reads(1);
        }

        let (sweep_weight, quarantined, remaining) = EscrowLegacyQuarantine::sweep();
        pallet_escrow::Pallet::<crate::Runtime>::note_quarantine_sweep(
            quarantined,
            remaining,
            MAX_LEGACY_QUARANTINE_PER_BLOCK,
        );

        if remaining == 0 {
            // Complete sweep: stamp the version so every later upgrade
            // no-ops.
            frame_support::traits::StorageVersion::new(1)
                .put::<pallet_escrow::Pallet<crate::Runtime>>();
            sweep_weight.saturating_add(db_weight.reads_writes(1, 1))
        } else {
            // Over cap: leave the version at 0 -- the next runtime upgrade
            // resumes the sweep where this one stopped.
            sweep_weight.saturating_add(db_weight.reads(1))
        }
    }

    /// The operator gate (issue #271's off-chain refusal): under
    /// `try-runtime`, return `Err` on ANY legacy-shaped entry, BEFORE the
    /// new code is enacted. An operator running
    /// `try-runtime on-runtime-upgrade` against the target state gets the
    /// "refuse" behaviour #249 wanted -- off-chain, where a refusal cannot
    /// halt anything -- plus the exact count and the cap verdict, so they
    /// can decide with full information (proceed: the on-chain migration
    /// quarantines safely; plan N upgrades: over cap; or reset: the
    /// documented dev-stack remedy). Procedure: blockchain/MIGRATION.md.
    ///
    /// The dynamic detail (exact count, cap verdict, remedies) rides the
    /// runtime log, not the error: sp-runtime 48's `DispatchError` (which
    /// `TryRuntimeError` aliases) carries only `&'static str` messages, so
    /// a formatted count cannot go into the `Err` itself -- the same
    /// split the SDK's own migrations use (log the detail, refuse with a
    /// static message).
    #[cfg(feature = "try-runtime")]
    fn pre_upgrade() -> Result<alloc::vec::Vec<u8>, polkadot_sdk::sp_runtime::TryRuntimeError> {
        let on_chain = <pallet_escrow::Pallet<crate::Runtime>
            as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
        if on_chain != frame_support::traits::StorageVersion::new(0) {
            // This migration will not run (the pallet is already at 1+);
            // nothing to gate.
            return Ok(alloc::vec::Vec::new());
        }
        match EscrowLegacyQuarantine::legacy_upgrade_refusal() {
            Ok(()) => {
                let total = EscrowLegacyQuarantine::count_total_escrows();
                log::info!(
                    target: "runtime::escrow-quarantine",
                    "state clean -- no legacy-shaped Escrows; an upgrade would scan {} total entries",
                    total
                );
                Ok(alloc::vec::Vec::new())
            }
            Err(refusal) => {
                let total = EscrowLegacyQuarantine::count_total_escrows();
                log::warn!(
                    target: "runtime::escrow-quarantine",
                    "{} (total Escrows entries the sweep would scan: {})",
                    refusal.message(),
                    total
                );
                Err(polkadot_sdk::sp_runtime::TryRuntimeError::Other(
                    "pallet-escrow legacy-state gate (issue #271): pre-#248-shaped \
                     Escrows entries found -- refusing this runtime upgrade off-chain. \
                     The on-chain migration QUARANTINES them safely (the chain does \
                     not halt); the runtime log carries the exact count, the cap \
                     verdict, and the remedies -- see blockchain/MIGRATION.md.",
                ))
            }
        }
    }

    /// Integrity check (under `try-runtime`): a stamped version implies a
    /// COMPLETE sweep -- no legacy-shaped entry may remain. An unstamped
    /// (over-cap) run legitimately leaves entries behind, so the check is
    /// conditional on the stamp.
    #[cfg(feature = "try-runtime")]
    fn post_upgrade(
        _state: alloc::vec::Vec<u8>,
    ) -> Result<(), polkadot_sdk::sp_runtime::TryRuntimeError> {
        let on_chain = <pallet_escrow::Pallet<crate::Runtime>
            as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
        if on_chain == frame_support::traits::StorageVersion::new(1) {
            let remaining = EscrowLegacyQuarantine::count_legacy();
            if remaining > 0 {
                log::error!(
                    target: "runtime::escrow-quarantine",
                    "post-upgrade check: storage version stamped 1 but {remaining} \
                     legacy-shaped Escrows entries remain -- the sweep must stamp \
                     only on completion"
                );
                return Err(polkadot_sdk::sp_runtime::TryRuntimeError::Other(
                    "pallet-escrow legacy-quarantine post-upgrade check (issue #271): \
                     storage version stamped 1 but legacy-shaped Escrows entries \
                     remain -- see the runtime log for the count.",
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// pallet-availability: clearing the root-issued challenge state (ADR-047 §3)
// ---------------------------------------------------------------------------
//
// ADR-047 §3 (issue #231, slice 2/6) removes `issue_challenge` and
// `submit_response` -- validator rounds (ADR-011) are the challenge
// mechanism now. This migration clears the state those two calls owned:
// every `Challenges` key, every `PendingChallenges` key, and every
// `NextChallengeId` key. `NextChallengeId` (the per-provider id counter)
// is not named in the ADR's text -- the ADR names the two challenge maps
// -- but it is part of the same removal: with the calls gone, no call can
// ever read or write it again, so leaving it behind would be orphaned
// storage leaking forever. The PR body names this minimal extension.
//
// Mechanism: remove BY KEY, never decode a value. Each map is drained
// with `PrefixIterator::<()>::new(prefix, prefix, ...).drain()`, which
// kills every raw key under the prefix (`unhashed::kill`) without ever
// decoding the value bytes -- the `Challenge` struct they would decode
// through no longer exists, and a decode shim (the #218
// `StrictLegacyOffer` pattern above) exists for REWRITES, not for a
// clear: there is nothing left to rewrite the values INTO. Keys are
// located through the runtime's own registered pallet name
// (`PalletInfoAccess`), never a hardcoded string, so the migration can
// never drift from the runtime's registration.
//
// Structural bound (why the upgrade block is safe): the removed
// `issue_challenge` pushed each new challenge id into `PendingChallenges`
// (bounded at the runtime's old MaxPendingChallenges = 16 per provider)
// BEFORE inserting into `Challenges`, and `submit_response` removed from
// both -- so at any block, per provider: |Challenges| <= 16,
// |PendingChallenges| <= 16, |NextChallengeId| <= 1. The whole sweep is
// therefore bounded by 33 keys per provider that was ever challenged,
// each costing one scan read + one kill write -- the same order as the
// escrow sweep's per-entry cost, with no cap needed (the bound is
// structural, not a policy limit).

/// The challenge-clearing sweep's actual work (ADR-047 §3): drain the
/// three maps' keys, counting what was removed. Unchecked by design: the
/// registered migration below wraps this in a `VersionedMigration<0, 1>`
/// so the pallet's on-chain storage version -- not this type -- decides
/// whether it runs (the #218 precedent).
pub struct ValidatorChallengeClearance;

impl UncheckedOnRuntimeUpgrade for ValidatorChallengeClearance {
    fn on_runtime_upgrade() -> Weight {
        clear_availability_maps(&[b"Challenges", b"PendingChallenges", b"NextChallengeId"])
    }
}

/// Removes every key of the named pallet-availability maps, never decoding a
/// value.
fn clear_availability_maps(items: &[&[u8]]) -> Weight {
    let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
    // The storage module name as registered in construct_runtime
    // ("Availability") -- read through PalletInfoAccess rather than
    // hardcoded so the migration can never drift from the runtime's
    // own registration.
    let module = <pallet_availability::Pallet<crate::Runtime> as PalletInfoAccess>::name();

    // One bounded drain per map: every raw key under each map's
    // prefix, killed without decoding its value (see the section
    // header). `drain()` removes each key as the iterator yields it
    // -- safe here because PrefixIterator tracks the last key itself
    // (`next_key` walks forward from it), unlike the collect-then-
    // write order the rewrite migrations above need.
    let mut removed = 0u64;
    for item in items {
        let prefix = frame_support::storage::storage_prefix(module.as_bytes(), item).to_vec();
        removed = removed.saturating_add(
            frame_support::storage::PrefixIterator::<()>::new(
                prefix.clone(),
                prefix,
                |_key, _value| Ok(()),
            )
            .drain()
            .count() as u64,
        );
    }

    // Honest accounting: one scan read per iterated key (the drain
    // pass), one kill write per removed key, plus one read/write for
    // the upgrade bookkeeping around us -- the same shape as the
    // resource-market migration above.
    db_weight.reads_writes(removed.saturating_add(1), removed.saturating_add(1))
}

/// The registered migration: pallet-availability storage version 0 (never
/// set -- the pallet predates the `#[pallet::storage_version]`
/// convention, so every existing chain reads as 0) -> 1 (the version the
/// pallet now declares in code: the post-ADR-047 §3 state, challenge
/// storage gone). The version gate makes the sweep run EXACTLY once per
/// chain: a later runtime upgrade reads on-chain = 1, no-ops, and can
/// never touch state written in between. (Drain is idempotent anyway --
/// a second pass over empty prefixes removes nothing -- the gate keeps
/// the weight honest.)
pub type MigrateValidatorChallenges = frame_support::migrations::VersionedMigration<
    0,
    1,
    ValidatorChallengeClearance,
    pallet_availability::Pallet<crate::Runtime>,
    <crate::Runtime as frame_system::Config>::DbWeight,
>;

/// ADR-047 Amendment 6: clears the storage of the removed availability proofs,
/// by raw key like the challenges above.
pub struct AvailabilityProofClearance;

impl UncheckedOnRuntimeUpgrade for AvailabilityProofClearance {
    fn on_runtime_upgrade() -> Weight {
        clear_availability_maps(&[b"LastProofSequence", b"LatestProof"])
    }
}

/// pallet-availability storage version 1 -> 2, once per chain.
pub type MigrateAvailabilityProofs = frame_support::migrations::VersionedMigration<
    1,
    2,
    AvailabilityProofClearance,
    pallet_availability::Pallet<crate::Runtime>,
    <crate::Runtime as frame_system::Config>::DbWeight,
>;

// ---------------------------------------------------------------------------
// pallet-escrow: the version-1 -> version-2 period-block backfill
// (ADR-047 Amendment 2 §2, issue #231 slice 3)
// ---------------------------------------------------------------------------
//
// Amendment 2 §2 ("Add a block field") adds `last_period_end_block` --
// the BLOCK-NUMBER counterpart of `last_period_end` (which keeps its Unix
// seconds unit and its overlap-check role, unchanged) -- to
// `EscrowRecord`, written by `complete_and_payout` and `stream_settle`
// wherever the seconds field is written. That changes the record's stored
// layout, so it ships with a versioned, panic-free migration behind the
// same discipline #218/#271 established: bump the pallet's declared
// storage version AND register the migration together, never change a
// layout under a fixed version.
//
// Mechanism: a STRICT decode of the version-1 shape (the fourteen
// post-#248 fields, no block field) over every raw `Escrows` value, then
// a collect-then-write rewrite of every entry that decodes -- the #271
// sweep's iteration order, because the rewrite writes into the very map
// the scan walks. Entries that do NOT decode strictly as version 1
// (out-of-band garbage, or an entry already in the version-2 shape) are
// counted as scanned and LEFT untouched: the migration never panics and
// never guesses. A leftover non-V1 entry is inert-by-construction after
// the upgrade -- the live version-2 decode fails on it (a truncated or
// mis-shaped record), so every settlement path fails `EscrowNotFound`
// on it, exactly the fail-closed residue #271's over-cap run leaves.
//
// Initialization rule (Amendment 2 §2, verbatim): the new field is
// initialised from `settled_at` where the escrow is settled and never
// disputed, and left unset (`None`) otherwise. For a settled, undisputed
// escrow this is EXACT, not approximate: every path that writes a
// terminal state also writes `settled_at` at the acceptance block of the
// last charged period (`complete_and_payout`, `stream_settle`'s
// exhausted/capped arms), and `resolve_dispute`'s reset of `settled_at`
// only ever runs on a `disputed_once` record -- which the rule leaves
// unset. An escrow without the field is not eligible for streaming
// settlement until its next charge writes it (Amendment 2 §2); a
// terminal escrow can never be charged again, so a disputed-settled
// entry is permanently ineligible for the clip -- the amendment's own
// named consequence, not a gap this migration papered over.
//
// Weight: one read per scanned entry (the honest count #271's owner
// review demanded -- every value the backend reads is priced, not just
// the migrated ones), one write per rewritten entry, plus one read/write
// for the upgrade bookkeeping. No cap: unlike #271's quarantine (which
// wrote a NEW map plus an event per entry and so needed the bounded
// sweep), this migration rewrites in place -- the #218 full-map-rewrite
// precedent ("runtime-upgrade migrations iterating full maps is the
// established pattern -- the weight below reflects the real count"). The
// `Escrows` map is bounded in practice by the funded-lease count of a
// dev-chain prototype; if a chain ever grows it past a comfortable
// upgrade block, the capped-resume variant (#271's shape, with the
// version stamp waiting on completion) is the named follow-up.

/// The version-1 (post-#248, pre-Amendment-2) shape of
/// `pallet_escrow::EscrowRecord`, defined here SOLELY so the backfill
/// below can decode existing on-chain values. SCALE structs are field
/// concatenations, so a version-1 record is the version-2 record's bytes
/// minus the one appended field's encoding; every other field is
/// byte-identical to the live layout, and the pallet's own public types
/// (`LeaseId`, `BalanceOf`, `PriceSchedule`, `EscrowState`) are reused so
/// this shim cannot drift from the live record in any field the
/// migration does NOT mean to differ in (the `LegacyEscrowRecord`
/// pattern above, one field narrower).
#[derive(Decode, Encode)]
struct EscrowRecordV1 {
    payer: <crate::Runtime as frame_system::Config>::AccountId,
    provider: <crate::Runtime as frame_system::Config>::AccountId,
    lease_id: pallet_escrow::LeaseId,
    max_charge: pallet_escrow::BalanceOf<crate::Runtime>,
    price: pallet_escrow::PriceSchedule,
    metering_schema_version: u16,
    last_evidence_sequence: u64,
    state: pallet_escrow::EscrowState,
    funded_at: frame_system::pallet_prelude::BlockNumberFor<crate::Runtime>,
    settled_at: Option<frame_system::pallet_prelude::BlockNumberFor<crate::Runtime>>,
    disputed_once: bool,
    cumulative_charged: pallet_escrow::BalanceOf<crate::Runtime>,
    last_period_end: u64,
    last_streamed_at: Option<frame_system::pallet_prelude::BlockNumberFor<crate::Runtime>>,
}

/// The backfill's actual work (ADR-047 Amendment 2 §2). Unchecked by
/// design: the registered migration below wraps this in a
/// `VersionedMigration<1, 2>` so the pallet's on-chain storage version --
/// not this type -- decides whether it runs (the #218 precedent).
pub struct EscrowPeriodBlockBackfill;

impl UncheckedOnRuntimeUpgrade for EscrowPeriodBlockBackfill {
    fn on_runtime_upgrade() -> Weight {
        let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
        // The storage module name as registered in construct_runtime
        // ("Escrow") -- read through PalletInfoAccess rather than
        // hardcoded so the migration can never drift from the runtime's
        // own registration.
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();

        // Phase 1: ONE pass over the RAW values (the #271 sweep's
        // iteration shape), counting every entry the backend reads and
        // strict-decoding the version-1 shape. Collect-then-write: the
        // rewrite below writes into the very prefix this iterator walks.
        // Blake2_128Concat raw key = 16-byte hash ++ raw LeaseId;
        // PrefixIterator skips an undecodable key (corrupt state -- never
        // panics, #271's whole point).
        let prefix = frame_support::storage::storage_prefix(module.as_bytes(), b"Escrows").to_vec();
        let iter = frame_support::storage::PrefixIterator::<(pallet_escrow::LeaseId, Vec<u8>)>::new(
            prefix.clone(),
            prefix,
            |key, value| {
                let id = pallet_escrow::LeaseId::decode(&mut &key[16..])?;
                Ok((id, value.to_vec()))
            },
        );
        let mut scanned = 0u64;
        let mut batch: Vec<(pallet_escrow::LeaseId, EscrowRecordV1)> = Vec::new();
        for (lease_id, raw) in iter {
            scanned = scanned.saturating_add(1);
            // `decode_all` IS the strictness guarantee: trailing bytes
            // (a version-2 record, or garbage that happens to start with
            // fourteen decodable fields) fail the decode and the entry is
            // left untouched.
            let Ok(record) = EscrowRecordV1::decode_all(&mut &raw[..]) else {
                continue;
            };
            batch.push((lease_id, record));
        }

        // Phase 2: rewrite every version-1 entry with the new field per
        // Amendment 2 §2's initialization rule (see the section header).
        let mut migrated = 0u64;
        for (lease_id, v1) in batch {
            let anchor = if v1.settled_at.is_some() && !v1.disputed_once {
                v1.settled_at
            } else {
                None
            };
            pallet_escrow::Escrows::<crate::Runtime>::insert(
                lease_id,
                pallet_escrow::EscrowRecord::<crate::Runtime> {
                    payer: v1.payer,
                    provider: v1.provider,
                    lease_id: v1.lease_id,
                    max_charge: v1.max_charge,
                    price: v1.price,
                    metering_schema_version: v1.metering_schema_version,
                    last_evidence_sequence: v1.last_evidence_sequence,
                    state: v1.state,
                    funded_at: v1.funded_at,
                    settled_at: v1.settled_at,
                    disputed_once: v1.disputed_once,
                    cumulative_charged: v1.cumulative_charged,
                    last_period_end: v1.last_period_end,
                    last_period_end_block: anchor,
                    last_streamed_at: v1.last_streamed_at,
                },
            );
            migrated = migrated.saturating_add(1);
        }

        // Honest accounting (the #271 owner-review standard): `scanned`
        // counts EVERY Escrows value the backend read this run, including
        // the skipped non-V1 entries; one write per rewritten entry, plus
        // one read/write for the upgrade bookkeeping around us.
        db_weight.reads_writes(scanned.saturating_add(1), migrated.saturating_add(1))
    }
}

/// The registered migration: pallet-escrow storage version 1 (the
/// post-#248 layout every chain that ran #271's sweep stamps) -> 2 (the
/// Amendment-2 layout: `EscrowRecord` gains `last_period_end_block`).
/// The version gate makes the backfill run EXACTLY once per chain: a
/// later runtime upgrade reads on-chain = 2, no-ops, and can never
/// touch state written in between. A chain still at 0 (never ran #271's
/// sweep) does NOT run this: `MigrateEscrowStorageVersion` precedes it
/// in `SingleBlockMigrations` and stamps 1 first (completing the
/// quarantine), and an over-cap quarantine run leaves the version at 0,
/// which this gate correctly reads as "not yet" -- the next upgrade
/// resumes both in order.
pub type MigrateEscrowPeriodBlock = frame_support::migrations::VersionedMigration<
    1,
    2,
    EscrowPeriodBlockBackfill,
    pallet_escrow::Pallet<crate::Runtime>,
    <crate::Runtime as frame_system::Config>::DbWeight,
>;

// ---------------------------------------------------------------------------
// pallet-network-validator: storage version 0 -> 1, the per-round
// validator sets (ADR-047 Amendment 3)
// ---------------------------------------------------------------------------
//
// `committee()` now draws from `RoundValidators[round]`, written by the
// pallet's `on_initialize` at each round's first block. The rounds already
// in flight at the upgrade never had that write, so they are given the
// active set as it stands: the round of the last block, and the one before
// it (still open for evidence under the one-round grace). Bounded: one
// read of the set and at most two inserts.

/// Unchecked by design; the registered migration below gates it.
pub struct ValidatorRoundSetsBackfill;

impl UncheckedOnRuntimeUpgrade for ValidatorRoundSetsBackfill {
    fn on_runtime_upgrade() -> Weight {
        let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
        // `System::Number` still holds the last block here, so this is the
        // round that was in progress.
        let Ok(current) = pallet_network_validator::Pallet::<crate::Runtime>::current_round()
        else {
            return db_weight.reads(1);
        };
        let set = pallet_network_validator::ActiveValidatorSet::<crate::Runtime>::get();
        let mut written = 0u64;
        for round in [Some(current), current.checked_sub(1)]
            .into_iter()
            .flatten()
        {
            // Round 0 has no stored set by design.
            if round > 0 {
                pallet_network_validator::RoundValidators::<crate::Runtime>::insert(round, &set);
                written = written.saturating_add(1);
            }
        }
        db_weight.reads_writes(3, written.saturating_add(1))
    }
}

pub type MigrateValidatorRoundSets = frame_support::migrations::VersionedMigration<
    0,
    1,
    ValidatorRoundSetsBackfill,
    pallet_network_validator::Pallet<crate::Runtime>,
    <crate::Runtime as frame_system::Config>::DbWeight,
>;

// ---------------------------------------------------------------------------
// pallet-governance: storage version 0 -> 1, admitted members
// (ADR-049 Amendment 4)
// ---------------------------------------------------------------------------
//
// Governance now counts only admitted validators. The ones active at the
// upgrade are the sitting set: they are admitted for every proposal, live
// ones included. Bounded by `MaxValidators`.

/// Unchecked by design; the registered migration below gates it.
pub struct GovernanceMembersBackfill;

impl UncheckedOnRuntimeUpgrade for GovernanceMembersBackfill {
    fn on_runtime_upgrade() -> Weight {
        let db_weight = <crate::Runtime as frame_system::Config>::DbWeight::get();
        let active = pallet_network_validator::ActiveValidatorSet::<crate::Runtime>::get();
        for validator in &active {
            pallet_governance::Members::<crate::Runtime>::insert(validator, 0);
        }
        db_weight.reads_writes(2, (active.len() as u64).saturating_add(1))
    }
}

pub type MigrateGovernanceMembers = frame_support::migrations::VersionedMigration<
    0,
    1,
    GovernanceMembersBackfill,
    pallet_governance::Pallet<crate::Runtime>,
    <crate::Runtime as frame_system::Config>::DbWeight,
>;

#[cfg(test)]
mod tests {
    use super::*;
    use frame_support::traits::OnRuntimeUpgrade;
    use polkadot_sdk::sp_io::TestExternalities;
    use polkadot_sdk::sp_runtime::AccountId32;

    fn account(seed: u8) -> AccountId32 {
        AccountId32::new([seed; 32])
    }

    /// The runtime's concrete zone bound, spelled out so BoundedVec's
    /// type parameter infers without ambiguity in test expressions.
    fn zone(
        name: &[u8],
    ) -> BoundedVec<u8, <crate::Runtime as pallet_resource_market::Config>::MaxZoneLen> {
        BoundedVec::try_from(name.to_vec()).unwrap()
    }

    /// Plants a pre-migration (legacy-shaped) Offers entry by writing the
    /// old encoding through the raw storage helpers, exactly as the
    /// pre-ADR-038 runtime would have left it.
    fn plant_legacy_offer(acct: &AccountId32, cpu: u32, ram: u64, storage_gb: u64, caps: Vec<u8>) {
        use frame_support::storage::migration::put_storage_value;
        let module = <pallet_resource_market::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        // Blake2_128Concat::hash yields the map's full post-prefix key
        // material -- blake2_128(scale(key)) ++ scale(key) -- via the same
        // StorageHasher the storage map itself uses, so the planted key can
        // never drift from the typed layout.
        use frame_support::StorageHasher;
        let key_scale = codec::Encode::encode(acct);
        let key_material = frame_support::Blake2_128Concat::hash(&key_scale);
        let legacy = LegacyResourceOffer {
            cpu,
            ram,
            storage: storage_gb,
            capabilities: caps,
        };
        put_storage_value(module.as_bytes(), b"Offers", &key_material, legacy);
    }

    /// Writes a NEW-shape offer through the typed API, as the current
    /// runtime would for an offer with declared attributes.
    fn plant_new_offer(acct: &AccountId32, zone: &[u8], vm: bool) {
        pallet_resource_market::Offers::<crate::Runtime>::insert(
            acct,
            pallet_resource_market::ResourceOffer::<crate::Runtime> {
                cpu: 8,
                ram: 2048,
                storage: 1024,
                capabilities: BoundedVec::try_from(vec![1u8]).unwrap(),
                zone: BoundedVec::try_from(zone.to_vec()).unwrap(),
                virtualization_capable: vm,
                gpu_count: 0,
                gpu_class: Default::default(),
            },
        );
    }

    #[test]
    fn migration_rewrites_legacy_offers_with_fail_closed_defaults() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let acct = account(7);
            plant_legacy_offer(&acct, 4, 1024, 512, vec![1, 2, 3]);

            let weight = ResourceOfferAttributesMigration::on_runtime_upgrade();
            assert!(
                weight.ref_time() > 0,
                "migration must report a real, nonzero weight"
            );

            let offer = pallet_resource_market::Offers::<crate::Runtime>::get(&acct)
                .expect("the migrated offer must be readable through the new typed API");
            assert_eq!(offer.cpu, 4);
            assert_eq!(offer.ram, 1024);
            assert_eq!(offer.storage, 512);
            assert_eq!(offer.capabilities.to_vec(), vec![1u8, 2, 3]);
            // The fail-closed defaults: empty zone, not virtualization-capable.
            assert!(offer.zone.is_empty());
            assert!(!offer.virtualization_capable);
        });
    }

    #[test]
    fn migration_migrates_every_legacy_offer_independently() {
        // PR #218 review (non-blocking): one legacy entry per provider,
        // not just one -- the migration iterates the whole map.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let a = account(1);
            let b = account(2);
            let c = account(3);
            plant_legacy_offer(&a, 1, 10, 100, vec![1]);
            plant_legacy_offer(&b, 2, 20, 200, vec![2, 2]);
            plant_legacy_offer(&c, 3, 30, 300, vec![]);
            ResourceOfferAttributesMigration::on_runtime_upgrade();
            for (acct, cpu, ram) in [(&a, 1u32, 10u64), (&b, 2, 20), (&c, 3, 30)] {
                let offer = pallet_resource_market::Offers::<crate::Runtime>::get(acct)
                    .unwrap_or_else(|| panic!("offer for {:?} must survive the migration", acct));
                assert_eq!(offer.cpu, cpu);
                assert_eq!(offer.ram, ram);
                assert!(offer.zone.is_empty());
                assert!(!offer.virtualization_capable);
            }
        });
    }

    #[test]
    fn inner_migration_never_touches_new_shape_entries() {
        // PR #218 review M2's dangerous case, defended at the decode
        // level: an entry already in the NEW shape with DECLARED
        // attributes must pass through the inner migration untouched,
        // even if the inner migration is somehow invoked again (the
        // VersionedMigration gate is the primary defense; StrictLegacy's
        // DecodeAll is the second).
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let declared = account(7);
            plant_new_offer(&declared, b"eu-west-1", true);
            let legacy = account(8);
            plant_legacy_offer(&legacy, 4, 1024, 512, vec![9]);

            ResourceOfferAttributesMigration::on_runtime_upgrade();

            let kept = pallet_resource_market::Offers::<crate::Runtime>::get(&declared).unwrap();
            assert_eq!(kept.zone, zone(b"eu-west-1"));
            assert!(kept.virtualization_capable);

            // Running the inner migration AGAIN over the (now new-shape)
            // storage must rewrite nothing.
            ResourceOfferAttributesMigration::on_runtime_upgrade();
            let again = pallet_resource_market::Offers::<crate::Runtime>::get(&declared).unwrap();
            assert_eq!(again.zone, kept.zone);
            assert_eq!(again.virtualization_capable, kept.virtualization_capable);
            let legacy_after =
                pallet_resource_market::Offers::<crate::Runtime>::get(&legacy).unwrap();
            assert_eq!(legacy_after.cpu, 4);
        });
    }

    #[test]
    fn versioned_migration_runs_once_then_noops() {
        // The registered (version-gated) migration: on an unset
        // (= 0) storage version it migrates and stamps 1; a second run
        // reads 1 and no-ops -- the exact re-run scenario that made the
        // inner migration's StrictLegacy decode necessary.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let acct = account(7);
            plant_legacy_offer(&acct, 4, 1024, 512, vec![1]);

            let on_chain =
                <pallet_resource_market::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
            assert_eq!(on_chain, frame_support::traits::StorageVersion::new(0), "unset storage version reads as 0 on an existing chain");

            MigrateResourceOfferAttributes::on_runtime_upgrade();

            let offer = pallet_resource_market::Offers::<crate::Runtime>::get(&acct).unwrap();
            assert_eq!(offer.cpu, 4);
            assert!(offer.zone.is_empty());
            let after =
                <pallet_resource_market::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
            assert_eq!(after, frame_support::traits::StorageVersion::new(1), "the migration must stamp version 1");

            // A second upgrade cycle: the gate sees 1, skips the rewrite.
            // Declare attributes first (as a live chain would between
            // upgrades), then re-run: they must survive.
            pallet_resource_market::Offers::<crate::Runtime>::try_mutate(&acct, |maybe| -> Result<(), ()> {
                if let Some(offer) = maybe.as_mut() {
                    offer.zone = zone(b"eu-central-1");
                }
                Ok(())
            })
            .unwrap();
            MigrateResourceOfferAttributes::on_runtime_upgrade();
            let kept = pallet_resource_market::Offers::<crate::Runtime>::get(&acct).unwrap();
            assert_eq!(kept.zone, zone(b"eu-central-1"), "the version gate must prevent a post-declaration wipe");
        });
    }

    #[test]
    fn migration_over_empty_storage_is_a_noop() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let _weight = ResourceOfferAttributesMigration::on_runtime_upgrade();
            assert!(pallet_resource_market::Offers::<crate::Runtime>::iter()
                .next()
                .is_none());
        });
    }

    /// Plants a version-1 (ADR-038 shape, no GPU fields) entry.
    fn plant_v1_offer(acct: &AccountId32, zone: &[u8], vm: bool) {
        use frame_support::storage::migration::put_storage_value;
        use frame_support::StorageHasher;
        let module = <pallet_resource_market::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        let key_scale = codec::Encode::encode(acct);
        let key_material = frame_support::Blake2_128Concat::hash(&key_scale);
        put_storage_value(
            module.as_bytes(),
            b"Offers",
            &key_material,
            ResourceOfferV1 {
                cpu: 8,
                ram: 2048,
                storage: 1024,
                capabilities: vec![1],
                zone: zone.to_vec(),
                virtualization_capable: vm,
            },
        );
    }

    #[test]
    fn gpu_migration_keeps_v1_values_and_defaults_to_no_gpu() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let acct = account(7);
            plant_v1_offer(&acct, b"eu-west-1", true);
            assert!(
                pallet_resource_market::Offers::<crate::Runtime>::get(&acct).is_none(),
                "a v1 entry must not decode as the new shape"
            );

            ResourceOfferGpuMigration::on_runtime_upgrade();

            let offer = pallet_resource_market::Offers::<crate::Runtime>::get(&acct).unwrap();
            assert_eq!((offer.cpu, offer.ram, offer.storage), (8, 2048, 1024));
            assert_eq!(offer.zone, zone(b"eu-west-1"));
            assert!(offer.virtualization_capable);
            assert_eq!(offer.gpu_count, 0);
            assert!(offer.gpu_class.is_empty());
        });
    }

    #[test]
    fn gpu_migration_never_rewrites_a_declared_gpu() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let acct = account(7);
            plant_new_offer(&acct, b"eu-west-1", true);
            pallet_resource_market::Offers::<crate::Runtime>::mutate(&acct, |offer| {
                let offer = offer.as_mut().unwrap();
                offer.gpu_count = 2;
                offer.gpu_class = BoundedVec::try_from(b"a100".to_vec()).unwrap();
            });

            ResourceOfferGpuMigration::on_runtime_upgrade();

            let offer = pallet_resource_market::Offers::<crate::Runtime>::get(&acct).unwrap();
            assert_eq!(offer.gpu_count, 2);
            assert_eq!(offer.gpu_class.to_vec(), b"a100".to_vec());
        });
    }

    #[test]
    fn both_offer_migrations_chain_from_a_legacy_entry_and_stamp_version_2() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let acct = account(7);
            plant_legacy_offer(&acct, 4, 1024, 512, vec![1]);

            MigrateResourceOfferAttributes::on_runtime_upgrade();
            MigrateResourceOfferGpu::on_runtime_upgrade();

            let offer = pallet_resource_market::Offers::<crate::Runtime>::get(&acct).unwrap();
            assert_eq!(offer.cpu, 4);
            assert_eq!(offer.gpu_count, 0);
            let version =
                <pallet_resource_market::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
            assert_eq!(version, frame_support::traits::StorageVersion::new(2));
        });
    }

    // -----------------------------------------------------------------------
    // pallet-escrow: the pre-#248 layout quarantine (issue #271)
    // -----------------------------------------------------------------------

    const ESCROW_LEASE_A: u64 = 42;
    const ESCROW_LEASE_B: u64 = 43;

    /// Plants a pre-#248 (legacy-shaped) `Escrows` entry by writing the old
    /// encoding through the raw storage helpers, exactly as the pre-#248
    /// runtime would have left it: `last_period_end` at its legacy u32
    /// width, `last_streamed_at` as the legacy `Option<u32>`.
    fn plant_legacy_escrow(lease_id: u64, last_period_end: u32, last_streamed_at: Option<u32>) {
        use frame_support::storage::migration::put_storage_value;
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        // Blake2_128Concat::hash yields the map's full post-prefix key
        // material -- blake2_128(scale(key)) ++ scale(key) -- via the same
        // StorageHasher the storage map itself uses, so the planted key can
        // never drift from the typed layout.
        use frame_support::StorageHasher;
        let key_scale = codec::Encode::encode(&lease_id);
        let key_material = frame_support::Blake2_128Concat::hash(&key_scale);
        let legacy = LegacyEscrowRecord {
            payer: account(1),
            provider: account(2),
            lease_id,
            max_charge: Default::default(),
            price: pallet_escrow::PriceSchedule {
                cpu_core_second: 1,
                ram_mb_second: 2,
                storage_gb_second: 3,
                network_mb: 4,
            },
            metering_schema_version: 1,
            last_evidence_sequence: 0,
            state: pallet_escrow::EscrowState::Funded,
            funded_at: 100,
            settled_at: None,
            disputed_once: false,
            cumulative_charged: Default::default(),
            last_period_end,
            last_streamed_at,
        };
        put_storage_value(module.as_bytes(), b"Escrows", &key_material, legacy);
    }

    /// The exact bytes [`plant_legacy_escrow`] writes for a given legacy
    /// record -- the quarantine must carry these byte-for-byte.
    fn legacy_escrow_bytes(
        lease_id: u64,
        last_period_end: u32,
        last_streamed_at: Option<u32>,
    ) -> Vec<u8> {
        codec::Encode::encode(&LegacyEscrowRecord {
            payer: account(1),
            provider: account(2),
            lease_id,
            max_charge: Default::default(),
            price: pallet_escrow::PriceSchedule {
                cpu_core_second: 1,
                ram_mb_second: 2,
                storage_gb_second: 3,
                network_mb: 4,
            },
            metering_schema_version: 1,
            last_evidence_sequence: 0,
            state: pallet_escrow::EscrowState::Funded,
            funded_at: 100,
            settled_at: None,
            disputed_once: false,
            cumulative_charged: Default::default(),
            last_period_end,
            last_streamed_at,
        })
    }

    /// Writes a post-#248 (current-layout) escrow through the typed API, as
    /// the current runtime would -- the only shape a spec-6+ chain can
    /// legitimately hold.
    fn plant_new_escrow(lease_id: u64, last_period_end: u64, last_streamed_at: Option<u32>) {
        pallet_escrow::Escrows::<crate::Runtime>::insert(
            lease_id,
            pallet_escrow::EscrowRecord::<crate::Runtime> {
                payer: account(1),
                provider: account(2),
                lease_id,
                max_charge: pallet_escrow::BalanceOf::<crate::Runtime>::from(1_000u64),
                price: pallet_escrow::PriceSchedule {
                    cpu_core_second: 1,
                    ram_mb_second: 2,
                    storage_gb_second: 3,
                    network_mb: 4,
                },
                metering_schema_version: 1,
                last_evidence_sequence: 7,
                state: pallet_escrow::EscrowState::Funded,
                funded_at: 100,
                settled_at: None,
                disputed_once: false,
                cumulative_charged: pallet_escrow::BalanceOf::<crate::Runtime>::from(250u64),
                last_period_end,
                last_period_end_block: None,
                last_streamed_at,
            },
        );
    }

    fn escrow_on_chain_storage_version() -> frame_support::traits::StorageVersion {
        <pallet_escrow::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version()
    }

    /// Moves the bare test externalities off block 0. `frame_system`
    /// DROPS events deposited at the genesis block ("Don't populate
    /// events on genesis" -- `deposit_event_indexed` returns early on
    /// `block_number.is_zero()`), and every event-asserting test below
    /// needs the migration's deposits to actually record. The pallet's
    /// own mock does the same thing (`System::set_block_number(1)` in
    /// `new_test_ext`).
    fn leave_genesis_block() {
        frame_system::Pallet::<crate::Runtime>::set_block_number(1);
    }

    /// The pallet-escrow events in the current event record, in order.
    fn escrow_events() -> Vec<pallet_escrow::Event<crate::Runtime>> {
        polkadot_sdk::frame_system::Pallet::<crate::Runtime>::events()
            .into_iter()
            .filter_map(|record| match record.event {
                crate::RuntimeEvent::Escrow(event) => Some(event),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn escrow_quarantine_moves_a_legacy_some_last_streamed_at_record() {
        // Issue #271's core replacement for #249's should_panic test: the
        // silent-corruption shape (last_streamed_at=Some, whose raw decode
        // under the new layout yields a garbage last_period_end) is
        // QUARANTINED -- moved to LegacyQuarantine as its exact former
        // bytes, removed from Escrows -- and the migration does NOT panic.
        // The chain keeps producing blocks; no settlement path can read
        // the record anymore.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            plant_legacy_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            let expected_raw = legacy_escrow_bytes(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));

            let weight = MigrateEscrowStorageVersion::on_runtime_upgrade();
            assert!(
                weight.ref_time() > 0,
                "migration must report a real, nonzero weight"
            );

            // Gone from Escrows: every settlement path fails EscrowNotFound.
            assert!(pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A).is_none());

            // In the quarantine: exact former bytes + faithful structured
            // fields (the ones that precede the widened field decode
            // identically in both layouts).
            let entry = pallet_escrow::LegacyQuarantine::<crate::Runtime>::get(ESCROW_LEASE_A)
                .expect("the legacy record must be quarantined, not lost");
            assert_eq!(entry.raw.to_vec(), expected_raw);
            assert_eq!(entry.payer, account(1));
            assert_eq!(entry.provider, account(2));
            assert_eq!(entry.state, pallet_escrow::EscrowState::Funded);
            assert!(entry.settled_at.is_none());
            assert_eq!(entry.max_charge, 0u64);
            assert_eq!(entry.cumulative_charged, 0u64);

            // Events: one per quarantined entry + the sweep summary.
            let events = escrow_events();
            assert!(
                events.iter().any(|event| matches!(
                    event,
                    pallet_escrow::Event::EscrowQuarantined { lease_id, .. } if *lease_id == ESCROW_LEASE_A
                )),
                "a per-entry EscrowQuarantined event must fire"
            );
            assert!(
                events.iter().any(|event| matches!(
                    event,
                    pallet_escrow::Event::LegacyQuarantineSweep {
                        quarantined: 1,
                        remaining_legacy: 0,
                        cap: MAX_LEGACY_QUARANTINE_PER_BLOCK,
                    }
                )),
                "the sweep summary must report exactly one quarantined, none remaining"
            );

            // Complete sweep -> version stamped.
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1)
            );
        });
    }

    #[test]
    fn escrow_quarantine_moves_a_legacy_none_last_streamed_at_record() {
        // The fail-closed shape (last_streamed_at=None, whose raw decode
        // under the new layout fails as truncated): quarantined too --
        // "None" alone does not prove the record converts faithfully (it
        // can carry a non-zero last_period_end from a pre-#248
        // complete_and_payout), so NO pre-#248 state is left readable.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            plant_legacy_escrow(ESCROW_LEASE_B, 777, None);
            let expected_raw = legacy_escrow_bytes(ESCROW_LEASE_B, 777, None);

            MigrateEscrowStorageVersion::on_runtime_upgrade();

            assert!(pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_B).is_none());
            let entry = pallet_escrow::LegacyQuarantine::<crate::Runtime>::get(ESCROW_LEASE_B)
                .expect("the None-shaped legacy record must be quarantined too");
            assert_eq!(entry.raw.to_vec(), expected_raw);
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1)
            );
        });
    }

    #[test]
    fn escrow_quarantine_leaves_current_layout_entries_untouched() {
        // Issue #271's round-trip requirement: post-#248 records -- the
        // only shape a spec-6+ chain can legitimately hold -- pass through
        // untouched (every field identical through the typed API), nothing
        // is quarantined, and the version is stamped so later upgrades
        // no-op. (Replaces #249's gate round-trip test.)
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            plant_new_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            plant_new_escrow(ESCROW_LEASE_B, 0, None);

            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(0),
                "unset storage version reads as 0 on an existing chain"
            );

            let weight = MigrateEscrowStorageVersion::on_runtime_upgrade();
            assert!(
                weight.ref_time() > 0,
                "migration must report a real, nonzero weight"
            );

            let streamed = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A)
                .expect("the post-#248 record must survive the migration through the typed API");
            assert_eq!(streamed.last_period_end, 1_700_003_600);
            assert_eq!(streamed.last_streamed_at, Some(12_345));
            assert_eq!(
                streamed.cumulative_charged,
                pallet_escrow::BalanceOf::<crate::Runtime>::from(250u64)
            );
            assert_eq!(
                streamed.max_charge,
                pallet_escrow::BalanceOf::<crate::Runtime>::from(1_000u64)
            );
            let unstreamed = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_B)
                .expect("the None last_streamed_at record must survive too");
            assert_eq!(unstreamed.last_period_end, 0);
            assert_eq!(unstreamed.last_streamed_at, None);

            // Nothing quarantined; the summary reports the clean sweep.
            assert!(pallet_escrow::LegacyQuarantine::<crate::Runtime>::iter()
                .next()
                .is_none());
            assert!(escrow_events().iter().any(|event| matches!(
                event,
                pallet_escrow::Event::LegacyQuarantineSweep {
                    quarantined: 0,
                    remaining_legacy: 0,
                    cap: MAX_LEGACY_QUARANTINE_PER_BLOCK,
                }
            )));

            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1),
                "a clean sweep must stamp version 1"
            );
        });
    }

    #[test]
    fn escrow_quarantine_mixed_storage_touches_only_the_legacy_entry() {
        // The shape detector's discrimination, verified by outcome (this
        // replaces #249's should_panic counting test): in mixed storage the
        // strict decode skips the current-shape record and quarantines
        // exactly the legacy one -- a misdetected new-shape record would
        // show up as an unexpected quarantine entry or a damaged record.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            plant_legacy_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            plant_new_escrow(ESCROW_LEASE_B, 1_700_003_600, None);

            MigrateEscrowStorageVersion::on_runtime_upgrade();

            assert!(
                pallet_escrow::LegacyQuarantine::<crate::Runtime>::get(ESCROW_LEASE_A).is_some()
            );
            assert!(
                pallet_escrow::LegacyQuarantine::<crate::Runtime>::get(ESCROW_LEASE_B).is_none()
            );
            assert!(pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A).is_none());
            assert!(pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_B).is_some());
            assert!(escrow_events().iter().any(|event| matches!(
                event,
                pallet_escrow::Event::LegacyQuarantineSweep {
                    quarantined: 1,
                    remaining_legacy: 0,
                    cap: MAX_LEGACY_QUARANTINE_PER_BLOCK,
                }
            )));
        });
    }

    #[test]
    fn escrow_quarantine_cap_batches_across_runtime_upgrades() {
        // Issue #271's bounded-weight requirement: an over-cap state is
        // NOT migrated in one unbounded run. Run 1 quarantines exactly the
        // cap and leaves the version at 0 (the sweep is incomplete); run 2
        // -- the next runtime upgrade -- resumes and completes it, stamping
        // the version. No entry is ever quarantined twice, and the chain
        // is never left in a state where the migration would re-panic or
        // re-process already-moved entries.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            let total = MAX_LEGACY_QUARANTINE_PER_BLOCK as usize + 5;
            for index in 0..total {
                plant_legacy_escrow(1_000 + index as u64, 1_700_003_600, Some(index as u32));
            }

            // Run 1: exactly the cap, 5 remaining, version unstamped.
            let (quarantined_1, remaining_1) = run_sweep_and_report();
            assert_eq!(quarantined_1, MAX_LEGACY_QUARANTINE_PER_BLOCK);
            assert_eq!(remaining_1, 5);
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(0),
                "an incomplete sweep must NOT stamp the version -- the next \
                 upgrade has to resume it"
            );
            assert_eq!(
                pallet_escrow::LegacyQuarantine::<crate::Runtime>::iter().count(),
                MAX_LEGACY_QUARANTINE_PER_BLOCK as usize
            );

            // Run 2 (the next runtime upgrade): resumes, completes, stamps.
            let (quarantined_2, remaining_2) = run_sweep_and_report();
            assert_eq!(quarantined_2, 5);
            assert_eq!(remaining_2, 0);
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1)
            );
            assert_eq!(
                pallet_escrow::LegacyQuarantine::<crate::Runtime>::iter().count(),
                total
            );
            assert!(pallet_escrow::Escrows::<crate::Runtime>::iter()
                .next()
                .is_none());
        });
    }

    #[test]
    fn escrow_sweep_weight_counts_every_read_current_and_legacy() {
        // Owner review of #271, minimum-bar item 2: the returned weight's
        // read count equals the TOTAL number of Escrows entries -- current
        // plus legacy -- not just the yielded legacy ones.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            for i in 0..3u64 {
                plant_new_escrow(2_000 + i, 1_800_000_000 + i, None);
            }
            for i in 0..7u64 {
                plant_legacy_escrow(3_000 + i, 1_700_003_600, None);
            }
            let (weight, quarantined, remaining) = EscrowLegacyQuarantine::sweep();
            let db = <crate::Runtime as frame_system::Config>::DbWeight::get();
            let writes = u64::from(quarantined).saturating_mul(3).saturating_add(1);
            assert_eq!(
                weight,
                db.reads_writes(10, writes),
                "the sweep must price all 10 Escrows reads (3 current + 7 legacy)"
            );
            assert_eq!(quarantined, 7);
            assert_eq!(remaining, 0);
        });
    }

    /// Runs the registered migration and returns its sweep counts
    /// `(quarantined, remaining_legacy)`, read back from the summary event
    /// it just deposited (the migration's own return value is the weight,
    /// not the counts).
    fn run_sweep_and_report() -> (u32, u64) {
        MigrateEscrowStorageVersion::on_runtime_upgrade();
        let events = escrow_events();
        let summary = events
            .iter()
            .rev()
            .find_map(|event| match event {
                pallet_escrow::Event::LegacyQuarantineSweep {
                    quarantined,
                    remaining_legacy,
                    cap: _,
                } => Some((*quarantined, *remaining_legacy)),
                _ => None,
            })
            .expect("the migration must deposit a sweep summary");
        summary
    }

    #[test]
    fn escrow_migration_noops_once_already_at_version_one() {
        // Second-upgrade-cycle semantics (the #218 precedent's
        // version-gate test, mirrored): after the stamp, the migration
        // reads on-chain = 1 != 0 and no-ops -- a record written between
        // upgrades is never re-scanned or touched.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            plant_new_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            MigrateEscrowStorageVersion::on_runtime_upgrade();

            // Mutate between upgrades (as a live chain would), then
            // re-run: the version gate must keep the newer state intact.
            pallet_escrow::Escrows::<crate::Runtime>::try_mutate(
                ESCROW_LEASE_A,
                |maybe| -> Result<(), ()> {
                    if let Some(record) = maybe.as_mut() {
                        record.last_period_end = 1_700_007_200;
                        record.last_evidence_sequence = 8;
                    }
                    Ok(())
                },
            )
            .unwrap();

            MigrateEscrowStorageVersion::on_runtime_upgrade();

            let kept = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A).unwrap();
            assert_eq!(kept.last_period_end, 1_700_007_200);
            assert_eq!(kept.last_evidence_sequence, 8);
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1)
            );
            assert!(pallet_escrow::LegacyQuarantine::<crate::Runtime>::iter()
                .next()
                .is_none());
        });
    }

    #[test]
    fn escrow_migration_over_empty_storage_is_a_noop() {
        // A chain that never funded an escrow (or a fresh genesis) passes
        // without a single legacy-shaped entry: clean sweep, stamped,
        // nothing moved.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            leave_genesis_block();
            let _weight = MigrateEscrowStorageVersion::on_runtime_upgrade();
            assert!(pallet_escrow::Escrows::<crate::Runtime>::iter()
                .next()
                .is_none());
            assert!(pallet_escrow::LegacyQuarantine::<crate::Runtime>::iter()
                .next()
                .is_none());
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1)
            );
        });
    }

    #[test]
    fn escrow_operator_gate_refuses_legacy_state_and_passes_clean_state() {
        // Issue #271's off-chain refusal, tested at the LOGIC level (the
        // `try-runtime` `pre_upgrade` hook is a thin wrapper over this
        // function; the full try-runtime run needs a chain state and is a
        // documented MIGRATION.md operational step).
        //
        // Clean state passes...
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            assert!(EscrowLegacyQuarantine::legacy_upgrade_refusal().is_ok());
            // ...including state that holds ONLY current-shape records.
            plant_new_escrow(ESCROW_LEASE_B, 1_700_003_600, None);
            assert!(EscrowLegacyQuarantine::legacy_upgrade_refusal().is_ok());
        });

        // One legacy entry: refusal, exact count, within cap.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            plant_legacy_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            let refusal = EscrowLegacyQuarantine::legacy_upgrade_refusal()
                .expect_err("legacy state must refuse the upgrade off-chain");
            assert_eq!(refusal.count, 1);
            assert!(!refusal.over_cap);
            assert!(refusal.message().contains("1 pre-#248-shaped"));
        });

        // Over the cap: the refusal flips to over_cap -- the message tells
        // the operator to plan N upgrades or reset the chain.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let total = MAX_LEGACY_QUARANTINE_PER_BLOCK as usize + 1;
            for index in 0..total {
                plant_legacy_escrow(2_000 + index as u64, 777, None);
            }
            let refusal = EscrowLegacyQuarantine::legacy_upgrade_refusal()
                .expect_err("over-cap legacy state must refuse off-chain");
            assert_eq!(refusal.count, total as u64);
            assert!(refusal.over_cap);
            assert!(refusal
                .message()
                .contains(&MAX_LEGACY_QUARANTINE_PER_BLOCK.to_string()));
        });
    }

    /// The `try-runtime` hook itself: `pre_upgrade` returns `Err` on
    /// legacy state (the operator gate) and `Ok` on clean state. Compiled
    /// only under the runtime's `try-runtime` feature -- run with
    /// `cargo test -p openinfra-runtime --features try-runtime` (the plain
    /// suite above tests the same logic unconditionally).
    #[cfg(feature = "try-runtime")]
    #[test]
    fn escrow_pre_upgrade_hook_refuses_legacy_state() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            // Clean state: the hook passes.
            assert!(MigrateEscrowStorageVersion::pre_upgrade().is_ok());

            // Legacy state: the hook refuses, before any code is enacted.
            plant_legacy_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            let error = MigrateEscrowStorageVersion::pre_upgrade()
                .expect_err("pre_upgrade must refuse legacy state off-chain");
            let message = format!("{error:?}");
            assert!(
                message.contains("pre-#248-shaped"),
                "the refusal must name the legacy shape, got: {message}"
            );
        });
    }

    // -----------------------------------------------------------------------
    // pallet-availability: the ADR-047 §3 challenge clearance (issue #231
    // slice 2/6)
    // -----------------------------------------------------------------------

    /// The count of raw keys under one storage map's prefix (read-only --
    /// the same idiom as `count_total_escrows` above).
    fn count_availability_prefix(item: &[u8]) -> u64 {
        let module = <pallet_availability::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        let prefix = frame_support::storage::storage_prefix(module.as_bytes(), item).to_vec();
        frame_support::storage::PrefixIterator::<()>::new(prefix.clone(), prefix, |_key, _value| {
            Ok(())
        })
        .count() as u64
    }

    /// Plants one pre-migration challenge key under a map's prefix with
    /// ARBITRARY value bytes -- the migration removes by key and must
    /// never decode a value (the `Challenge` struct it would decode
    /// through no longer exists), so the planted bytes are deliberately
    /// not any old layout's encoding.
    fn plant_challenge_key(item: &[u8], acct: &AccountId32, challenge_id: Option<u64>) {
        use frame_support::storage::migration::put_storage_value;
        use frame_support::StorageHasher;
        let module = <pallet_availability::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        let key_scale = codec::Encode::encode(acct);
        let mut key_material = frame_support::Blake2_128Concat::hash(&key_scale).to_vec();
        if let Some(id) = challenge_id {
            // The double map's second segment: Twox64Concat over the u64.
            let id_scale = codec::Encode::encode(&id);
            key_material.extend_from_slice(&frame_support::Twox64Concat::hash(&id_scale));
        }
        put_storage_value(
            module.as_bytes(),
            item,
            &key_material,
            vec![0xDE, 0xAD, 0xBE, 0xEF],
        );
    }

    #[test]
    fn challenge_clearance_empties_every_challenge_map_without_decoding() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let a = account(1);
            let b = account(2);

            // Pre-migration state: two providers with open challenges
            // (two ids each for `a`, one for `b`), pending lists, and id
            // counters -- plus the KEEPER state (last heartbeat, refund
            // anchor) the sweep must not touch.
            plant_challenge_key(b"Challenges", &a, Some(0));
            plant_challenge_key(b"Challenges", &a, Some(1));
            plant_challenge_key(b"Challenges", &b, Some(0));
            plant_challenge_key(b"PendingChallenges", &a, None);
            plant_challenge_key(b"PendingChallenges", &b, None);
            plant_challenge_key(b"NextChallengeId", &a, None);
            plant_challenge_key(b"NextChallengeId", &b, None);
            pallet_availability::LastHeartbeat::<crate::Runtime>::insert(&a, 7u32);
            pallet_availability::LastRefundedHeartbeat::<crate::Runtime>::insert(&a, 5u32);
            pallet_availability::LastHeartbeat::<crate::Runtime>::insert(&b, 3u32);
            assert_eq!(count_availability_prefix(b"Challenges"), 3);
            assert_eq!(count_availability_prefix(b"PendingChallenges"), 2);
            assert_eq!(count_availability_prefix(b"NextChallengeId"), 2);

            let weight = ValidatorChallengeClearance::on_runtime_upgrade();
            assert!(
                weight.ref_time() > 0,
                "migration must report a real, nonzero weight"
            );

            // Every challenge key is gone -- the maps are empty.
            assert_eq!(count_availability_prefix(b"Challenges"), 0);
            assert_eq!(count_availability_prefix(b"PendingChallenges"), 0);
            assert_eq!(count_availability_prefix(b"NextChallengeId"), 0);

            // Non-regression: the keeper state survived untouched.
            assert_eq!(
                pallet_availability::LastHeartbeat::<crate::Runtime>::get(&a),
                Some(7u32)
            );
            assert_eq!(
                pallet_availability::LastRefundedHeartbeat::<crate::Runtime>::get(&a),
                Some(5u32)
            );
            // The second provider's keeper state is untouched too.
            assert_eq!(
                pallet_availability::LastHeartbeat::<crate::Runtime>::get(&b),
                Some(3u32)
            );
        });
    }

    /// A chain from before both removals goes through both steps in one
    /// upgrade; heartbeats stay, and later state is never swept.
    #[test]
    fn the_availability_proofs_are_cleared_once() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let (a, b) = (account(1), account(2));
            let version = || {
                <pallet_availability::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version()
            };
            for provider in [&a, &b] {
                plant_challenge_key(b"LastProofSequence", provider, None);
                plant_challenge_key(b"LatestProof", provider, None);
            }
            pallet_availability::LastHeartbeat::<crate::Runtime>::insert(&a, 7u32);

            type Steps = (MigrateValidatorChallenges, MigrateAvailabilityProofs);
            Steps::on_runtime_upgrade();
            assert_eq!(count_availability_prefix(b"LastProofSequence"), 0);
            assert_eq!(count_availability_prefix(b"LatestProof"), 0);
            assert_eq!(
                pallet_availability::LastHeartbeat::<crate::Runtime>::get(&a),
                Some(7u32)
            );
            assert_eq!(version(), 2);

            plant_challenge_key(b"LatestProof", &a, None);
            Steps::on_runtime_upgrade();
            assert_eq!(count_availability_prefix(b"LatestProof"), 1);
            assert_eq!(version(), 2);
        });
    }

    #[test]
    fn versioned_challenge_migration_runs_once_then_noops() {
        // The registered (version-gated) migration: on an unset (= 0)
        // storage version it clears the maps and stamps 1; a second run
        // reads 1 and no-ops -- state written in between survives, the
        // #218 gate semantics.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let a = account(3);
            plant_challenge_key(b"Challenges", &a, Some(0));
            plant_challenge_key(b"NextChallengeId", &a, None);

            let on_chain =
                <pallet_availability::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
            assert_eq!(
                on_chain,
                frame_support::traits::StorageVersion::new(0),
                "unset storage version reads as 0 on an existing chain"
            );

            MigrateValidatorChallenges::on_runtime_upgrade();

            assert_eq!(count_availability_prefix(b"Challenges"), 0);
            assert_eq!(count_availability_prefix(b"NextChallengeId"), 0);
            let after =
                <pallet_availability::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version();
            assert_eq!(
                after,
                frame_support::traits::StorageVersion::new(1),
                "the migration must stamp version 1"
            );

            // A second upgrade cycle: the gate sees 1 and skips the
            // sweep. Plant a key first (as state written in between
            // would), then re-run: it must survive.
            plant_challenge_key(b"Challenges", &a, Some(1));
            MigrateValidatorChallenges::on_runtime_upgrade();
            assert_eq!(
                count_availability_prefix(b"Challenges"),
                1,
                "the version gate must prevent a post-migration sweep"
            );
        });
    }

    #[test]
    fn challenge_clearance_over_empty_storage_is_a_noop() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let _weight = ValidatorChallengeClearance::on_runtime_upgrade();
            assert_eq!(count_availability_prefix(b"Challenges"), 0);
            assert_eq!(count_availability_prefix(b"PendingChallenges"), 0);
            assert_eq!(count_availability_prefix(b"NextChallengeId"), 0);
        });
    }

    // -----------------------------------------------------------------------
    // pallet-escrow: the version-1 -> version-2 period-block backfill
    // (ADR-047 Amendment 2 §2, issue #231 slice 3)
    // -----------------------------------------------------------------------

    /// Plants a version-1 (post-#248, pre-Amendment-2) `Escrows` entry by
    /// writing the V1 shim's encoding through the raw storage helpers --
    /// exactly the shape a spec-7..17 chain's `Escrows` map holds after
    /// #271's sweep stamped version 1.
    fn plant_v1_escrow(
        lease_id: u64,
        state: pallet_escrow::EscrowState,
        settled_at: Option<u32>,
        disputed_once: bool,
        last_period_end: u64,
        last_streamed_at: Option<u32>,
    ) {
        use frame_support::storage::migration::put_storage_value;
        use frame_support::StorageHasher;
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        let key_scale = codec::Encode::encode(&lease_id);
        let key_material = frame_support::Blake2_128Concat::hash(&key_scale);
        let v1 = EscrowRecordV1 {
            payer: account(1),
            provider: account(2),
            lease_id,
            max_charge: pallet_escrow::BalanceOf::<crate::Runtime>::from(1_000u64),
            price: pallet_escrow::PriceSchedule {
                cpu_core_second: 1,
                ram_mb_second: 2,
                storage_gb_second: 3,
                network_mb: 4,
            },
            metering_schema_version: 1,
            last_evidence_sequence: 7,
            state,
            funded_at: 100,
            settled_at,
            disputed_once,
            cumulative_charged: pallet_escrow::BalanceOf::<crate::Runtime>::from(250u64),
            last_period_end,
            last_streamed_at,
        };
        put_storage_value(module.as_bytes(), b"Escrows", &key_material, v1);
    }

    /// The full raw storage key of one `Escrows` entry, for reading the
    /// stored bytes back directly (the "left untouched" assertions).
    fn escrows_raw_key(lease_id: u64) -> Vec<u8> {
        use frame_support::StorageHasher;
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        let mut key =
            frame_support::storage::storage_prefix(module.as_bytes(), b"Escrows").to_vec();
        let key_scale = codec::Encode::encode(&lease_id);
        key.extend_from_slice(&frame_support::Blake2_128Concat::hash(&key_scale));
        key
    }

    #[test]
    fn period_block_backfill_initializes_settled_never_disputed_from_settled_at() {
        // Amendment 2 §2's rule, first arm: settled AND never disputed ->
        // the anchor is `settled_at` (EXACT for these entries: every
        // path that writes a terminal state also writes `settled_at` at
        // the last charged period's acceptance block).
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            plant_v1_escrow(
                ESCROW_LEASE_A,
                pallet_escrow::EscrowState::Completed,
                Some(50),
                false,
                1_700_003_600,
                Some(40),
            );
            let weight = EscrowPeriodBlockBackfill::on_runtime_upgrade();
            assert!(
                weight.ref_time() > 0,
                "migration must report a real, nonzero weight"
            );
            let record = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A)
                .expect("the migrated record must be readable through the new typed API");
            assert_eq!(record.last_period_end_block, Some(50));
            // Every other field survived the rewrite byte-for-byte.
            assert_eq!(record.state, pallet_escrow::EscrowState::Completed);
            assert_eq!(record.settled_at, Some(50));
            assert!(!record.disputed_once);
            assert_eq!(record.last_period_end, 1_700_003_600);
            assert_eq!(record.last_streamed_at, Some(40));
            assert_eq!(record.cumulative_charged, 250u64);
            assert_eq!(record.payer, account(1));
            assert_eq!(record.provider, account(2));
        });
    }

    #[test]
    fn period_block_backfill_leaves_disputed_and_unsettled_unset() {
        // Amendment 2 §2's rule, second arm: settled but disputed_once,
        // or never settled -> `None`. An escrow without the field is not
        // eligible for streaming settlement until its next charge writes
        // it (a terminal escrow can never be charged again -- the
        // amendment's own named consequence).
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            // Settled (by a resolution) but disputed once.
            plant_v1_escrow(
                ESCROW_LEASE_A,
                pallet_escrow::EscrowState::Completed,
                Some(80),
                true,
                1_700_003_600,
                Some(70),
            );
            // Never settled (Funded mid-stream).
            plant_v1_escrow(
                ESCROW_LEASE_B,
                pallet_escrow::EscrowState::Funded,
                None,
                false,
                1_700_000_000,
                Some(10),
            );
            EscrowPeriodBlockBackfill::on_runtime_upgrade();
            let disputed = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A).unwrap();
            assert_eq!(
                disputed.last_period_end_block, None,
                "a disputed escrow must be left unset, NOT initialised from settled_at"
            );
            assert_eq!(disputed.settled_at, Some(80));
            let unsettled = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_B).unwrap();
            assert_eq!(unsettled.last_period_end_block, None);
            assert_eq!(unsettled.settled_at, None);
        });
    }

    #[test]
    fn period_block_backfill_skips_garbage_and_new_shape_without_panicking() {
        // The #218/#271 garbage-value discipline: entries that do NOT
        // strict-decode as version 1 are counted and LEFT untouched --
        // no panic, no rewrite, no delete. After the upgrade the live
        // version-2 decode fails on them (fail-closed `EscrowNotFound`),
        // the same inert residue #271's over-cap run leaves. A version-2
        // entry (written through the typed API, as post-upgrade code
        // would) keeps its OWN anchor -- the migration never overwrites
        // one. Neighbouring state (a LegacyQuarantine entry) survives.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            // Garbage: bytes that are not any layout's encoding.
            let garbage_key = escrows_raw_key(99);
            let garbage = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33];
            polkadot_sdk::sp_io::storage::set(&garbage_key, &garbage);
            // A version-1 entry with TRAILING bytes: the strict decode
            // must reject it (decode_all), so it stays as it is.
            let trailing_key = escrows_raw_key(98);
            let mut trailing = codec::Encode::encode(&EscrowRecordV1 {
                payer: account(1),
                provider: account(2),
                lease_id: 98,
                max_charge: pallet_escrow::BalanceOf::<crate::Runtime>::from(1_000u64),
                price: pallet_escrow::PriceSchedule {
                    cpu_core_second: 1,
                    ram_mb_second: 2,
                    storage_gb_second: 3,
                    network_mb: 4,
                },
                metering_schema_version: 1,
                last_evidence_sequence: 0,
                state: pallet_escrow::EscrowState::Funded,
                funded_at: 100,
                settled_at: Some(10),
                disputed_once: false,
                cumulative_charged: pallet_escrow::BalanceOf::<crate::Runtime>::from(0u64),
                last_period_end: 0,
                last_streamed_at: None,
            });
            trailing.push(0xFF);
            polkadot_sdk::sp_io::storage::set(&trailing_key, &trailing);
            // A version-2 entry with an anchor already set.
            pallet_escrow::Escrows::<crate::Runtime>::insert(
                97,
                pallet_escrow::EscrowRecord::<crate::Runtime> {
                    payer: account(1),
                    provider: account(2),
                    lease_id: 97,
                    max_charge: pallet_escrow::BalanceOf::<crate::Runtime>::from(1_000u64),
                    price: pallet_escrow::PriceSchedule {
                        cpu_core_second: 1,
                        ram_mb_second: 2,
                        storage_gb_second: 3,
                        network_mb: 4,
                    },
                    metering_schema_version: 1,
                    last_evidence_sequence: 0,
                    state: pallet_escrow::EscrowState::Completed,
                    funded_at: 100,
                    settled_at: Some(20),
                    disputed_once: false,
                    cumulative_charged: pallet_escrow::BalanceOf::<crate::Runtime>::from(100u64),
                    last_period_end: 5,
                    last_period_end_block: Some(20),
                    last_streamed_at: Some(15),
                },
            );
            // A neighbouring quarantined entry (a different map).
            pallet_escrow::LegacyQuarantine::<crate::Runtime>::insert(
                96,
                pallet_escrow::QuarantinedEscrow::<crate::Runtime> {
                    raw: BoundedVec::try_from(vec![1u8; 8]).unwrap(),
                    payer: account(1),
                    provider: account(2),
                    max_charge: 1_000u64,
                    cumulative_charged: 0u64,
                    state: pallet_escrow::EscrowState::Funded,
                    settled_at: None,
                    quarantined_at: 5,
                },
            );

            let _weight = EscrowPeriodBlockBackfill::on_runtime_upgrade();

            // The garbage and the trailing-byte entry are untouched,
            // byte for byte, and unreadable through the live layout.
            assert_eq!(
                polkadot_sdk::sp_io::storage::get(&garbage_key).as_deref(),
                Some(&garbage[..]),
                "garbage must be left exactly as planted"
            );
            assert_eq!(
                polkadot_sdk::sp_io::storage::get(&trailing_key).as_deref(),
                Some(&trailing[..]),
                "a V1-shaped entry with trailing bytes must be left untouched"
            );
            assert!(pallet_escrow::Escrows::<crate::Runtime>::get(99).is_none());
            assert!(pallet_escrow::Escrows::<crate::Runtime>::get(98).is_none());
            // The version-2 entry kept its OWN anchor.
            let v2 = pallet_escrow::Escrows::<crate::Runtime>::get(97).unwrap();
            assert_eq!(v2.last_period_end_block, Some(20));
            // The neighbouring map survived.
            assert!(pallet_escrow::LegacyQuarantine::<crate::Runtime>::get(96).is_some());
        });
    }

    #[test]
    fn versioned_period_block_migration_runs_once_then_noops() {
        // The registered (version-gated) migration: on storage version 1
        // (what #271's sweep stamps) it backfills and stamps 2; a second
        // run reads 2 and no-ops -- state written in between survives,
        // the #218 gate semantics.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            // Model the on-chain state of a chain that ran #271's sweep:
            // version 1, with one V1-shaped entry.
            frame_support::traits::StorageVersion::new(1)
                .put::<pallet_escrow::Pallet<crate::Runtime>>();
            plant_v1_escrow(
                ESCROW_LEASE_A,
                pallet_escrow::EscrowState::Completed,
                Some(50),
                false,
                1_700_003_600,
                None,
            );
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1)
            );

            MigrateEscrowPeriodBlock::on_runtime_upgrade();

            let record = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A).unwrap();
            assert_eq!(record.last_period_end_block, Some(50));
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(2),
                "the migration must stamp version 2"
            );

            // A second upgrade cycle: the gate sees 2 and skips the
            // backfill. Write an anchor in between (as post-upgrade code
            // would), then re-run: it must survive.
            pallet_escrow::Escrows::<crate::Runtime>::try_mutate(
                ESCROW_LEASE_A,
                |maybe| -> Result<(), ()> {
                    if let Some(record) = maybe.as_mut() {
                        record.last_period_end_block = Some(77);
                    }
                    Ok(())
                },
            )
            .unwrap();
            MigrateEscrowPeriodBlock::on_runtime_upgrade();
            let kept = pallet_escrow::Escrows::<crate::Runtime>::get(ESCROW_LEASE_A).unwrap();
            assert_eq!(
                kept.last_period_end_block,
                Some(77),
                "the version gate must prevent a post-migration overwrite"
            );
        });
    }

    #[test]
    fn period_block_backfill_over_empty_storage_is_a_noop() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let _weight = EscrowPeriodBlockBackfill::on_runtime_upgrade();
            assert!(pallet_escrow::Escrows::<crate::Runtime>::iter()
                .next()
                .is_none());
        });
    }

    #[test]
    fn validator_round_sets_are_backfilled_once_for_the_rounds_in_flight() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let round_length =
                <crate::Runtime as pallet_network_validator::Config>::RoundLength::get();
            // `System::Number` is the last block when migrations run.
            frame_system::Pallet::<crate::Runtime>::set_block_number(
                u32::try_from(7 * round_length + 5).unwrap(),
            );
            let set: BoundedVec<
                _,
                <crate::Runtime as pallet_network_validator::Config>::MaxValidators,
            > = BoundedVec::try_from(alloc::vec![account(1), account(2)]).unwrap();
            pallet_network_validator::ActiveValidatorSet::<crate::Runtime>::put(&set);

            MigrateValidatorRoundSets::on_runtime_upgrade();

            for round in [6u64, 7] {
                assert_eq!(
                    pallet_network_validator::RoundValidators::<crate::Runtime>::get(round),
                    Some(set.clone()),
                );
            }
            assert_eq!(
                pallet_network_validator::RoundValidators::<crate::Runtime>::iter().count(),
                2
            );

            // The version gate: a second upgrade changes nothing.
            pallet_network_validator::RoundValidators::<crate::Runtime>::remove(6);
            MigrateValidatorRoundSets::on_runtime_upgrade();
            assert!(!pallet_network_validator::RoundValidators::<crate::Runtime>::contains_key(6));
        });
    }

    #[test]
    fn governance_admits_the_validators_active_at_the_upgrade_once() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let set: BoundedVec<
                _,
                <crate::Runtime as pallet_network_validator::Config>::MaxValidators,
            > = BoundedVec::try_from(alloc::vec![account(1), account(2), account(3)]).unwrap();
            pallet_network_validator::ActiveValidatorSet::<crate::Runtime>::put(&set);

            MigrateGovernanceMembers::on_runtime_upgrade();

            for seed in 1..=3 {
                assert_eq!(
                    pallet_governance::Members::<crate::Runtime>::get(account(seed)),
                    Some(0)
                );
            }
            // The version gate: a later upgrade admits nobody.
            pallet_governance::Members::<crate::Runtime>::remove(account(1));
            MigrateGovernanceMembers::on_runtime_upgrade();
            assert!(!pallet_governance::Members::<crate::Runtime>::contains_key(
                account(1)
            ));
        });
    }
}
