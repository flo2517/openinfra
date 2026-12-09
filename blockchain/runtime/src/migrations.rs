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
//! the upgrade block's weight budget, and a panic bricks the chain. Every
//! weight below is derived from real constants, never a placeholder
//! (blockchain/AGENTS.md).

use alloc::vec::Vec;
use codec::{Decode, Encode, Input};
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
                },
            );
            migrated = migrated.saturating_add(1);
        }

        // The runtime's own `DbWeight` is the SDK's zero default (`()`) --
        // a pre-existing configuration gap (the node's storage backend is
        // RocksDB, per kvdb-rocksdb in the dependency tree) that would
        // make every weight computed through it zero -- a placeholder,
        // which blockchain/AGENTS.md prohibits. Use the RocksDB backend's
        // real benchmarked constants directly until the runtime sets
        // DbWeight properly (tracked as follow-up, issue #217); the
        // migration's own read/write shape is unchanged either way.
        let db_weight = frame_support::weights::constants::RocksDbWeight::get();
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
/// the RocksDB constants for the same reason as inside the inner
/// migration: the runtime's DbWeight is a zero placeholder (issue #217).
pub type MigrateResourceOfferAttributes = frame_support::migrations::VersionedMigration<
    0,
    1,
    ResourceOfferAttributesMigration,
    pallet_resource_market::Pallet<crate::Runtime>,
    frame_support::weights::constants::RocksDbWeight,
>;

// ---------------------------------------------------------------------------
// pallet-escrow: the pre-#248 layout gate (issue #249)
// ---------------------------------------------------------------------------

/// The pre-#248 shape of `pallet_escrow::EscrowRecord`, defined here
/// SOLELY so the gate migration below can DETECT existing on-chain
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
/// this gate runs on: a post-#248 entry carries an 8-byte
/// `last_period_end` where the legacy shape has 4, so the legacy decode
/// consumes a strict PREFIX of it and the remaining-length check rejects
/// every new-shape record -- `storage_key_iter` then skips it, and the
/// gate can never mistake current-layout state for legacy state. The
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

/// The gate's actual work: scan every `Escrows` entry for the pre-#248
/// shape and REFUSE the runtime upgrade if any is found.
///
/// Why a gate and not a rewrite (issue #249's two named options): #248
/// changed the widened field's UNIT -- `last_period_end` held a BLOCK
/// NUMBER (u32) pre-#248 and holds Unix SECONDS (u64) after. A legacy
/// record carries no chain metadata (genesis time, block time) to map its
/// block number back to a timestamp, so no faithful conversion exists,
/// and both candidate rewrites are fund-unsafe in opposite directions:
/// widening the block number as-is makes the overlap check vacuous for
/// that escrow (any real Unix-second `period_start` passes it, so an
/// already-paid period can be re-claimed), while a sentinel (e.g.
/// `u64::MAX`) blocks settlement forever and strands the provider's
/// earned funds. With no faithful conversion and no safe default, issue
/// #249's alternative applies: an explicit deploy gate refusing runtime
/// upgrades over pre-#248 state.
///
/// EVERY legacy-shaped record triggers the refusal -- `None` (whose raw
/// decode fails closed as truncated) AND `Some(last_streamed_at)` (whose
/// raw decode SILENTLY corrupts `last_period_end`: the Option tag and the
/// first value bytes land inside the widened 8-byte read, yielding
/// garbage and no decode error) alike. A `None` record cannot be vouched
/// for from bytes alone -- it can still carry a non-zero `last_period_end`
/// from a pre-#248 `complete_and_payout`, whose block-number value would
/// become a semantically wrong u64 -- so the gate's contract is that NO
/// pre-#248 state crosses the boundary. The documented remedy (chain
/// reset, blockchain/MIGRATION.md) is the standing rule at the
/// stateful-deployment boundary anyway.
///
/// This is deliberately the codebase's first migration that can panic:
/// the panic IS the gate. A panic fails the upgrade block, so the chain
/// never reaches the new runtime while pre-#248 escrow state exists --
/// refuse, never guess. On clean state (empty, or entirely post-#248
/// records) it writes nothing, and the registered VersionedMigration
/// below stamps the version.
///
/// Unchecked by design: the registered migration (below) wraps this in a
/// `VersionedMigration<0, 1>` so the pallet's on-chain storage version --
/// not this type -- decides whether it runs.
pub struct EscrowLegacyLayoutGate;

impl UncheckedOnRuntimeUpgrade for EscrowLegacyLayoutGate {
    fn on_runtime_upgrade() -> Weight {
        // The storage module name as registered in construct_runtime
        // ("Escrow") -- read through PalletInfoAccess rather than
        // hardcoded so the gate can never drift from the runtime's own
        // registration.
        let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();

        // Count, never rewrite: storage_key_iter SKIPs entries whose
        // strict legacy decode fails (the new-shape records), so every
        // entry that arrives here is pre-#248-shaped. The Escrows map is
        // bounded in practice by the funded-lease count (the dev stack
        // runs a handful; every lease carries at most one escrow), and
        // runtime-upgrade migrations iterating full maps is the
        // established pattern -- the weight below reflects the real
        // count.
        let mut legacy = 0u64;
        // The subset in the SILENT-corruption shape (Some), counted for
        // the refusal message: the operator sees at a glance how many of
        // the found records would have decoded to garbage rather than
        // failing closed at the raw read.
        let mut silently_corrupting = 0u64;
        for (_lease_id, StrictLegacyEscrowRecord(record)) in storage_key_iter::<
            pallet_escrow::LeaseId,
            StrictLegacyEscrowRecord,
            frame_support::Blake2_128Concat,
        >(module.as_bytes(), b"Escrows")
        {
            legacy = legacy.saturating_add(1);
            if record.last_streamed_at.is_some() {
                silently_corrupting = silently_corrupting.saturating_add(1);
            }
        }

        if legacy > 0 {
            let were = if legacy == 1 { "was" } else { "were" };
            panic!(
                "pallet-escrow storage-version gate (issue #249): {legacy} pre-#248-shaped \
                 EscrowRecord {were} found ({silently_corrupting} with \
                 last_streamed_at=Some -- the silent-corruption shape); refusing this \
                 runtime upgrade. #248 widened last_period_end u32 -> u64 (block number \
                 -> Unix seconds); decoding those records with the current layout \
                 corrupts last_streamed_at=Some entries SILENTLY, and no record carries \
                 enough information to convert the widened field faithfully, so the gate \
                 refuses rather than guesses. Remedy: reset chain state (the documented \
                 dev-stack remedy) or hand-migrate the records before upgrading -- see \
                 blockchain/MIGRATION.md."
            );
        }

        // The runtime's own `DbWeight` is the SDK's zero default -- a
        // pre-existing configuration gap (issue #217) that would make
        // every weight computed through it a placeholder, which
        // blockchain/AGENTS.md prohibits; the RocksDB backend's real
        // benchmarked constants are used directly instead, exactly as in
        // the migration above.
        let db_weight = frame_support::weights::constants::RocksDbWeight::get();
        // Honest accounting: one read per scanned entry (the iteration
        // pass) plus one read for the version-check bookkeeping around
        // us. The gate itself writes NOTHING -- the single write a
        // successful run produces is the version stamp the
        // VersionedMigration wrapper adds around this migration (and on
        // refusal the panic fails the block, so nothing commits at all).
        db_weight.reads_writes(legacy.saturating_add(1), 0)
    }
}

/// The registered migration: `EscrowRecord` storage version 0 (never set
/// -- pallet-escrow predates the `#[pallet::storage_version]` convention,
/// so every existing chain reads as 0) -> 1 (the post-#248 layout the
/// pallet now declares in code). Unlike `MigrateResourceOfferAttributes`
/// this is a GATE, not a rewrite: on clean state the inner migration
/// finds nothing and the wrapper stamps 1; on pre-#248 state the inner
/// migration panics, failing the upgrade block -- issue #249's explicit
/// deploy gate. The version gate makes a successful run happen EXACTLY
/// once per chain: every later upgrade reads on-chain = 1 and no-ops,
/// never re-scanning state written in between. Weight uses the RocksDB
/// constants for the same reason as inside the other migration: the
/// runtime's DbWeight is a zero placeholder (issue #217).
pub type MigrateEscrowStorageVersion = frame_support::migrations::VersionedMigration<
    0,
    1,
    EscrowLegacyLayoutGate,
    pallet_escrow::Pallet<crate::Runtime>,
    frame_support::weights::constants::RocksDbWeight,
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

    // -----------------------------------------------------------------------
    // pallet-escrow: the pre-#248 layout gate (issue #249)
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

    /// Writes a post-#248 (current-layout) escrow through the typed API, as
    /// the current runtime would -- the only shape a spec-6/7 chain can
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
                last_streamed_at,
            },
        );
    }

    fn escrow_on_chain_storage_version() -> frame_support::traits::StorageVersion {
        <pallet_escrow::Pallet<crate::Runtime> as frame_support::traits::GetStorageVersion>::on_chain_storage_version()
    }

    #[test]
    #[should_panic(expected = "refusing this runtime upgrade")]
    fn escrow_gate_refuses_a_legacy_some_last_streamed_at_record() {
        // The silent-corruption case (issue #249's core hazard): a
        // pre-#248 record with last_streamed_at=Some decodes under the
        // post-#248 layout WITHOUT error -- the Option tag and the first
        // value bytes land inside the widened 8-byte last_period_end read,
        // yielding a garbage last_period_end and last_streamed_at=None.
        // The gate must REFUSE the upgrade over it, never let the
        // corruption through.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            plant_legacy_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            EscrowLegacyLayoutGate::on_runtime_upgrade();
        });
    }

    #[test]
    #[should_panic(expected = "refusing this runtime upgrade")]
    fn escrow_gate_refuses_a_legacy_none_last_streamed_at_record() {
        // The fail-closed case: a pre-#248 record with
        // last_streamed_at=None leaves the widened u64 read three
        // bytes short (five available: the u32 plus the 0x00 tag; its
        // raw decode fails closed as truncated). The gate
        // refuses it too, and deliberately so: "None" alone does not
        // prove the record converts faithfully -- this one carries a
        // non-zero last_period_end (a pre-#248 complete_and_payout could
        // have settled it without ever streaming), whose block-number
        // value would become a semantically wrong u64. The gate's
        // contract is that NO pre-#248 state crosses the boundary.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            plant_legacy_escrow(ESCROW_LEASE_B, 777, None);
            EscrowLegacyLayoutGate::on_runtime_upgrade();
        });
    }

    #[test]
    #[should_panic(expected = "1 pre-#248-shaped EscrowRecord was found")]
    fn escrow_gate_counts_only_legacy_records_and_refuses() {
        // Mixed storage: the shape detector must skip the new-shape
        // record (its strict legacy decode fails on the trailing bytes)
        // and count only the legacy one -- the refusal message proves
        // the count, so a misdetected new-shape record would surface as
        // "2 pre-#248-shaped".
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            plant_legacy_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));
            plant_new_escrow(ESCROW_LEASE_B, 1_700_003_600, None);
            EscrowLegacyLayoutGate::on_runtime_upgrade();
        });
    }

    #[test]
    fn escrow_versioned_gate_refusal_stamps_nothing_and_rewrites_nothing() {
        // The gate at the registered (version-gated) level: a refusal
        // must leave the chain EXACTLY as it was -- no version stamp (the
        // wrapper stamps only after the inner migration returns), no
        // rewritten record -- so the next upgrade attempt faces the same
        // pre-#248 state and refuses again.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            plant_legacy_escrow(ESCROW_LEASE_A, 1_700_003_600, Some(12_345));

            // Silence the panic output: the refusal message itself is
            // asserted by the should_panic tests above.
            let default_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let result = std::panic::catch_unwind(MigrateEscrowStorageVersion::on_runtime_upgrade);
            std::panic::set_hook(default_hook);

            assert!(
                result.is_err(),
                "the gate must refuse the upgrade over pre-#248 state"
            );
            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(0),
                "a refused upgrade must not stamp the storage version"
            );
            // The record is still there, still legacy-shaped: the gate
            // writes nothing on the refusal path either.
            let module = <pallet_escrow::Pallet<crate::Runtime> as PalletInfoAccess>::name();
            let still_legacy: Vec<(pallet_escrow::LeaseId, StrictLegacyEscrowRecord)> =
                storage_key_iter::<_, _, frame_support::Blake2_128Concat>(
                    module.as_bytes(),
                    b"Escrows",
                )
                .collect();
            assert_eq!(still_legacy.len(), 1);
        });
    }

    #[test]
    fn escrow_versioned_gate_passes_the_current_layout_and_stamps_version_one() {
        // The round-trip half of issue #249's test requirement: a
        // post-#248 record -- the only shape a spec-6/7 chain can
        // legitimately hold -- passes the gate untouched (every field
        // identical through the typed API) and the wrapper stamps storage
        // version 1 so later upgrades no-op.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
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
                .expect("the post-#248 record must survive the gate through the typed API");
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

            assert_eq!(
                escrow_on_chain_storage_version(),
                frame_support::traits::StorageVersion::new(1),
                "the gate must stamp version 1 over clean state"
            );
        });
    }

    #[test]
    fn escrow_versioned_gate_noops_once_already_at_version_one() {
        // Second-upgrade-cycle semantics (the #218 precedent's
        // version-gate test, mirrored): after the stamp, the gate reads
        // on-chain = 1 != FROM = 0 and no-ops -- a record written between
        // upgrades is never re-scanned or touched.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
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
        });
    }

    #[test]
    fn escrow_gate_over_empty_storage_is_a_noop() {
        // A chain that never funded an escrow (or a fresh genesis) passes
        // the gate without a single legacy-shaped entry.
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let _weight = EscrowLegacyLayoutGate::on_runtime_upgrade();
            assert!(pallet_escrow::Escrows::<crate::Runtime>::iter()
                .next()
                .is_none());
        });
    }
}
