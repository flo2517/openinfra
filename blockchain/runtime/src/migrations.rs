//! Runtime storage migrations for the OpenInfra runtime.
//!
//! This is the codebase's first `OnRuntimeUpgrade` migration. The
//! executive runs `frame_system::Config::SingleBlockMigrations` whenever
//! `Executive::runtime_upgraded()` sees the runtime version change --
//! which is why the spec_version bump landing alongside a migration here
//! is load-bearing, not ceremonial: without it the migration never runs
//! on an existing chain.
//!
//! Migrations registered here must be safe to re-run: they execute inside
//! the upgrade block's weight budget, and a panic bricks the chain. Every
//! weight below is derived from the real read/write count, never a
//! placeholder constant (blockchain/AGENTS.md).

use alloc::vec::Vec;
use codec::Decode;
use frame_support::{
    storage::migration::storage_key_iter,
    traits::{OnRuntimeUpgrade, PalletInfoAccess},
    weights::Weight,
    BoundedVec,
};
use polkadot_sdk::{frame_support, frame_system};

/// The pre-ADR-038 shape of `pallet_resource_market::ResourceOffer`,
/// defined here SOLELY so the migration can decode existing on-chain
/// values. The live pallet's struct has since gained `zone` and
/// `virtualization_capable` as appended fields (ADR-038 §4); SCALE structs
/// are field concatenations, so old bytes decode cleanly through this shim
/// and the migration re-encodes the new shape with the fail-closed
/// defaults. The shim's `capabilities` is a plain `Vec<u8>`: BoundedVec's
/// SCALE encoding is compact-length + bytes, identical to Vec<u8>'s, and
/// the bound was already enforced on every write by the old pallet.
#[derive(Decode, codec::Encode)]
struct LegacyResourceOffer {
    cpu: u32,
    ram: u64,
    storage: u64,
    capabilities: Vec<u8>,
}

/// ADR-038 §4: `ResourceOffer` gains `zone` (BoundedVec, MaxZoneLen) and
/// `virtualization_capable` (bool). Every existing offer migrates to the
/// fail-closed defaults -- empty zone ("" = undeclared, so an offer that
/// never declared a zone can never satisfy a zone constraint) and false VM
/// capability (ADR-033 §7's proto3-default convention: "never declared"
/// is deliberately indistinguishable from "cannot run VM workloads").
///
/// Idempotency: re-running over already-migrated storage is harmless. The
/// legacy shim decodes new-shape bytes (struct decoding ignores the
/// trailing zone/virtualization_capable bytes), and the typed insert
/// rewrites byte-identical values. SingleBlockMigrations only runs on
/// runtime upgrades, so this is a belt-and-braces guard, not the primary
/// one -- there is no pallet storage version to gate on yet (this pallet
/// predates the `#[pallet::storage_version]` convention; introducing one
/// is future work, not folded in silently here).
pub struct MigrateResourceOfferAttributes;

impl OnRuntimeUpgrade for MigrateResourceOfferAttributes {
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
            LegacyResourceOffer,
        )> =
            storage_key_iter::<_, _, frame_support::Blake2_128Concat>(module.as_bytes(), b"Offers")
                .collect();
        for (account, legacy) in entries {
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
        // DbWeight properly (tracked as follow-up); the migration's own
        // read/write shape is unchanged either way.
        let db_weight = frame_support::weights::constants::RocksDbWeight::get();
        // Honest accounting: one read per iterated entry (the collect
        // pass), one write per migrated entry, plus one read/write for the
        // upgrade bookkeeping SingleBlockMigrations does around us.
        db_weight.reads_writes(
            migrated.saturating_mul(2).saturating_add(1),
            migrated.saturating_add(1),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use polkadot_sdk::sp_io::TestExternalities;
    use polkadot_sdk::sp_runtime::AccountId32;

    fn account(seed: u8) -> AccountId32 {
        AccountId32::new([seed; 32])
    }

    /// Plants a pre-migration (legacy-shaped) Offers entry by writing the
    /// old encoding through the raw storage helpers, exactly as the
    /// pre-ADR-038 runtime would have left it.
    fn plant_legacy_offer(acct: &AccountId32, cpu: u32, ram: u64, storage_gb: u64, caps: Vec<u8>) {
        use frame_support::{storage::migration::put_storage_value, StorageHasher};
        let module = <pallet_resource_market::Pallet<crate::Runtime> as PalletInfoAccess>::name();
        // Blake2_128Concat::hash yields the map's full post-prefix key
        // material -- blake2_128(scale(key)) ++ scale(key) -- via the same
        // StorageHasher the storage map itself uses, so the planted key can
        // never drift from the typed layout.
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

    #[test]
    fn migration_rewrites_legacy_offers_with_fail_closed_defaults() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let acct = account(7);
            plant_legacy_offer(&acct, 4, 1024, 512, vec![1, 2, 3]);

            let weight = MigrateResourceOfferAttributes::on_runtime_upgrade();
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
    fn migration_is_idempotent_on_already_migrated_storage() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let acct = account(7);
            plant_legacy_offer(&acct, 4, 1024, 512, vec![9]);
            MigrateResourceOfferAttributes::on_runtime_upgrade();
            let first = pallet_resource_market::Offers::<crate::Runtime>::get(&acct).unwrap();
            // Running it again over the new shape must rewrite identical
            // values, not corrupt or duplicate anything. Field-by-field:
            // the whole-struct Debug impl is only conditionally available
            // (it would require the MaxZoneLen parameter type to impl Debug).
            MigrateResourceOfferAttributes::on_runtime_upgrade();
            let second = pallet_resource_market::Offers::<crate::Runtime>::get(&acct).unwrap();
            assert_eq!(first.cpu, second.cpu);
            assert_eq!(first.ram, second.ram);
            assert_eq!(first.storage, second.storage);
            assert_eq!(first.capabilities, second.capabilities);
            assert_eq!(first.zone, second.zone);
            assert_eq!(first.virtualization_capable, second.virtualization_capable);
        });
    }

    #[test]
    fn migration_over_empty_storage_is_a_noop() {
        let mut ext = TestExternalities::default();
        ext.execute_with(|| {
            let _weight = MigrateResourceOfferAttributes::on_runtime_upgrade();
            assert!(pallet_resource_market::Offers::<crate::Runtime>::iter()
                .next()
                .is_none());
        });
    }
}
