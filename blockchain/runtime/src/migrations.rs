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
}
