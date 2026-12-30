//! Golden-byte fixtures -- the cross-workspace encoding contract (issue
//! #276 item 1, #255's working rule, ADR-044 §2's storage surface).
//!
//! The two workspaces (`blockchain/` and `provider-agent/`) cannot share
//! types: the Agent decodes the chain's storage with a hand-rolled codec
//! (`agent-chain`'s `codec.rs`, `submit.rs`, `abandon.rs`) that is a mirror,
//! not a compilation, of what this runtime actually encodes. The mirror is
//! only as correct as its last cross-check -- so the cross-check is a set of
//! **committed golden-byte files** under
//! `provider-agent/crates/agent-chain/testdata/runtime-fixtures/`, and this
//! module is one half of the contract:
//!
//! - **This side (runtime)**: regenerate every fixture byte from the REAL
//!   runtime types at test time -- the actual `pallet_openinfra_lease::Lease`
//!   / `pallet_scheduling::SchedulingRecord` structs, the actual
//!   `RuntimeCall::Scheduling(...)` encodings of BOTH provider-signed calls
//!   (`confirm_deployed_by_provider` AND `abandon_unstarted_lease`) AND the
//!   tenant-signed `schedule_workload` with two delivery locators (#296's
//!   re-encoded call -- the Go tenant client's hand-written encoder compares
//!   against it, #284's precedent extended to the tenant side), the actual
//!   `DeployConfirmations` value type, and the actual storage-map
//!   prefixes (`twox_128(pallet) ++ twox_128(item)`, the
//!   `Blake2_128Concat` enumeration prefixes `pull.rs` walks) -- and compare
//!   them byte-for-byte against the committed files. Any encoding drift on
//!   the runtime side (a field reordered, a type widened, a pallet or call
//!   index moved, a map renamed, a hasher changed) fails this test.
//! - **The Agent side**: `agent-chain`'s `tests/golden_fixtures.rs` decodes
//!   the SAME committed files with the production decoders and asserts the
//!   layouts, the call bytes, and the prefixes against what the Agent
//!   actually sends/reads. If someone regenerates the fixtures from a drifted
//!   runtime without moving the Agent, that side fails.
//!
//! The mechanism is deliberately "regenerate + compare" (not "write and
//! trust"): the committed bytes are the contract, and BOTH test suites pin
//! themselves to them independently. Moving the contract is a deliberate,
//! reviewed act on both sides at once (a runtime upgrade that changes an
//! encoding must bump `spec_version`/`transaction_version` per #255's rule,
//! which `agent-chain`'s drift test then forces the Agent's build constants
//! to follow).
//!
//! Regenerating after an INTENTIONAL encoding change:
//!
//! ```text
//! OPENINFRA_REGENERATE_RUNTIME_FIXTURES=1 cargo test -p openinfra-runtime golden_fixtures
//! ```
//!
//! rewrites the committed files from the real structs; review the diff and
//! commit it together with the Agent-side update. CI never sets the
//! variable -- the default mode is pure comparison.
//!
//! The map-prefix names are additionally tied to the runtime's own
//! declarations by a line-scan (`map_prefix_names_match_the_runtime_
//! declarations`), the same idiom control-plane's
//! `TestSupportedSpecVersionMatchesRuntime` uses: a pallet or storage-map
//! rename without a fixture regeneration fails loudly instead of silently
//! re-hashing a stale name.
//!
//! One fixture family lives OUTSIDE the agent-chain directory: the Go
//! Control Plane's blockchainbridge decodes the runtime's stored values
//! with its own hand-rolled SCALE reader, so `offer.bin`
//! (pallet-resource-market's six-field `ResourceOffer`, issue #315) is
//! committed under `control-plane/internal/blockchainbridge/testdata/`
//! next to that package's other runtime-generated fixtures (the
//! metadata blobs, spec-hash-v2.json). Same mechanism, same env var,
//! same both-sides pinning -- the Go half is blockchainbridge's
//! resourcemarket golden test. `governance-history.json` (ADR-049 Amendment
//! 7) and `runtime-names.json`, which that package also embeds, work the
//! same way.

use super::*;
use codec::Encode;
use std::path::{Path, PathBuf};

/// The fixture values -- the contract both workspaces assert. They mirror
/// the existing golden-vector inputs in `agent-chain`'s `codec.rs` tests
/// (the same sample lease/record, the same confirmation block, the same
/// lease id) so one mental model covers both stacks.
mod fixture_values {
    pub const LEASE_PROVIDER: [u8; 32] = [0x11; 32];
    pub const LEASE_CONSUMER: [u8; 32] = [0x22; 32];
    pub const LEASE_RESOURCE_HASH: [u8; 32] = [0x33; 32];
    pub const PAYOUT_RELEASE_AT: u32 = 700;
    pub const LEASE_START: u32 = 100;
    pub const LEASE_END: u32 = 200;
    // Lease state: Active (the pallet's discriminant 1 -- the only state a
    // deploy-authorized lease is in).
    pub const SCHED_WORKLOAD_ID_HASH: [u8; 32] = [0x44; 32];
    pub const SCHED_PROVIDER: [u8; 32] = [0x55; 32];
    pub const SCHED_CPU_MILLICORES: u32 = 1500;
    pub const SCHED_RAM_MB: u64 = 2048;
    pub const SCHED_STORAGE_GB: u64 = 10;
    pub const SCHED_SCHEDULED_AT: u32 = 42;
    /// The `DeployConfirmations` value: a confirming block number (u32).
    pub const CONFIRMATION_BLOCK: u32 = 1234;
    /// The lease id both call fixtures encode.
    pub const FIXTURE_LEASE_ID: u64 = 1;
    /// The round the RoundSeed storage-key fixture encodes (owner
    /// review, PR #308): the Go bridge reads RoundSeed with
    /// twox128("NetworkValidator") ++ twox128("RoundSeed") ++
    /// Twox64Concat(le64(round)) -- this fixture pins those exact bytes
    /// at this fixed round.
    pub const ROUND_SEED_FIXTURE_ROUND: u64 = 7;
    // The tenant-signed schedule_workload fixture's inputs (#296's re-encoded
    // call + ADR-045 §4's delivery argument). The Go tenant client's test
    // (control-plane/pkg/tenantclient/golden_fixture_test.go) MIRRORS
    // these exact values -- the two sides compare against the same committed
    // bytes, so one drift in either encoder fails a test instead of
    // mis-encoding a real extrinsic.
    pub const SCHED_ZONE: &[u8] = b"eu-west-1";
    pub const SCHED_MIN_REPUTATION_BPS: u16 = 5000;
    pub const SCHED_DURATION_BLOCKS: u32 = 1000;
    pub const SCHED_LOCATOR_1: &[u8] = b"http://mailbox-1.example";
    pub const SCHED_LOCATOR_2: &[u8] = b"http://mailbox-2.example";
    /// The `Offers` value fixture's inputs (issue #315): the eight fields
    /// `pallet_resource_market::ResourceOffer` has carried since
    /// ADR-038 §4 / ADR-033 §7 added `zone` + `virtualization_capable`.
    /// The capacity values mirror the existing golden-vector inputs in
    /// blockchainbridge's resourcemarket_test.go (same "gpu,fast-nvme"
    /// capabilities sample) and the zone reuses the scheduling fixture's
    /// zone -- one mental model across the whole contract.
    pub const OFFER_CPU_MILLICORES: u32 = 2000;
    pub const OFFER_RAM_MB: u64 = 4096;
    pub const OFFER_STORAGE_GB: u64 = 100;
    pub const OFFER_CAPABILITIES: &[u8] = b"gpu,fast-nvme";
    pub const OFFER_ZONE: &[u8] = b"eu-west-1";
    /// true on purpose: it pins the bool's 0x01 byte -- a fixture pinned
    /// at false could not tell a real 0x00 from a decoder that ignores
    /// the field and reads whatever byte follows.
    pub const OFFER_VIRTUALIZATION_CAPABLE: bool = true;
    /// ADR-054 §3.4. Non-zero and non-empty on purpose, like the bool above.
    pub const OFFER_GPU_COUNT: u8 = 2;
    pub const OFFER_GPU_CLASS: &[u8] = b"nvidia-a100-80g";
}

/// The committed fixture directory: `provider-agent/crates/agent-chain/
/// testdata/runtime-fixtures/`, reached from this crate's manifest dir as a
/// sibling workspace (the same cross-directory assumption control-plane's Go
/// drift test makes; a checkout without the sibling fails loudly, never
/// skips silently).
fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../provider-agent/crates/agent-chain/testdata/runtime-fixtures")
}

/// The Control Plane's committed fixture directory:
/// `control-plane/internal/blockchainbridge/testdata/` -- the same
/// sibling-directory assumption as `fixture_dir` (a checkout without the
/// sibling fails loudly, never skips silently). The Go bridge's golden
/// tests read from there with the package-relative `testdata/` path.
fn control_plane_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../control-plane/internal/blockchainbridge/testdata")
}

/// The `Offers` value fixture (issue #315): the actual
/// `pallet_resource_market::ResourceOffer::<Runtime>` -- the real
/// eight-field struct (cpu, ram, storage, capabilities, zone,
/// virtualization_capable, gpu_count, gpu_class, in the pallet's declaration order) SCALE
/// encoded by the real derive. The Go bridge's `decodeResourceOffer`
/// must decode these exact bytes field for field; a field added,
/// reordered, or retyped runtime-side changes these bytes and fails the
/// comparison test below AND the Go side's pin of them.
fn offer_fixture() -> Vec<u8> {
    use fixture_values::*;
    pallet_resource_market::ResourceOffer::<Runtime> {
        cpu: OFFER_CPU_MILLICORES,
        ram: OFFER_RAM_MB,
        storage: OFFER_STORAGE_GB,
        capabilities: frame_support::BoundedVec::try_from(OFFER_CAPABILITIES.to_vec())
            .expect("the fixture capabilities fit MaxCapabilitiesLen"),
        zone: frame_support::BoundedVec::try_from(OFFER_ZONE.to_vec())
            .expect("the fixture zone fits MaxZoneLen"),
        virtualization_capable: OFFER_VIRTUALIZATION_CAPABLE,
        gpu_count: OFFER_GPU_COUNT,
        gpu_class: frame_support::BoundedVec::try_from(OFFER_GPU_CLASS.to_vec())
            .expect("the fixture GPU class fits MaxGpuClassLen"),
    }
    .encode()
}

/// `twox_128(a) ++ twox_128(b)` -- the 32-byte enumeration prefix of a
/// `Blake2_128Concat` storage map (Substrate's own
/// `sp_crypto_hashing::twox_128`, the XXH64 seeds 0/1 little-endian
/// construction; `agent-chain`'s twox128 is the same construction over
/// twox-hash 2.x -- the fixtures pin the two implementations to the same
/// bytes across the workspace boundary).
fn map_prefix(pallet: &[u8], item: &[u8]) -> [u8; 32] {
    let mut prefix = [0u8; 32];
    prefix[..16].copy_from_slice(&polkadot_sdk::sp_crypto_hashing::twox_128(pallet));
    prefix[16..].copy_from_slice(&polkadot_sdk::sp_crypto_hashing::twox_128(item));
    prefix
}

/// Every fixture, regenerated from the REAL runtime types. Order is stable
/// (the tests iterate this); names are the committed file names.
fn regenerate_fixtures() -> Vec<(&'static str, Vec<u8>)> {
    use fixture_values::*;

    // 1. A real `pallet_openinfra_lease::Leases` value: the actual struct,
    //    the actual field types (AccountId / BlockNumberFor / LeaseState),
    //    the actual SCALE encoding.
    let lease = pallet_openinfra_lease::Lease::<Runtime> {
        provider: interface::AccountId::from(LEASE_PROVIDER),
        consumer: interface::AccountId::from(LEASE_CONSUMER),
        resource_hash: LEASE_RESOURCE_HASH,
        start: LEASE_START,
        end: LEASE_END,
        state: pallet_openinfra_lease::LeaseState::Active,
    };

    // 2. A real `pallet_scheduling::ScheduledLeases` value.
    let record = pallet_scheduling::SchedulingRecord::<Runtime> {
        workload_id_hash: SCHED_WORKLOAD_ID_HASH,
        provider: interface::AccountId::from(SCHED_PROVIDER),
        cpu: SCHED_CPU_MILLICORES,
        ram: SCHED_RAM_MB,
        storage: SCHED_STORAGE_GB,
        scheduled_at: SCHED_SCHEDULED_AT,
    };

    // 3. A real `DeployConfirmations` value: the map's value type is the
    //    runtime's block number (the confirming block) -- the same alias the
    //    pallet's storage declaration uses.
    let confirmation: frame_system::pallet_prelude::BlockNumberFor<Runtime> = CONFIRMATION_BLOCK;

    // 4. BOTH provider-signed call encodings -- the actual `RuntimeCall`
    //    SCALE encoding of the two calls the Agent signs (pallet index ++
    //    call index ++ the plain-u64 lease_id the pallets declare). These
    //    are the bytes `agent-chain`'s `confirm_deployed_call` /
    //    `abandon_unstarted_lease_call` must produce byte-for-byte.
    let confirm_call =
        RuntimeCall::Scheduling(pallet_scheduling::Call::confirm_deployed_by_provider {
            lease_id: FIXTURE_LEASE_ID,
        });
    let abandon_call = RuntimeCall::Scheduling(pallet_scheduling::Call::abandon_unstarted_lease {
        lease_id: FIXTURE_LEASE_ID,
    });

    // 4b. ADR-045 Amendment 2's provider-signed `activate_lease` (pallet 12,
    //     call index 3, plain-u64 lease_id): the bytes `agent-chain`'s
    //     `activate_lease_call` must produce. The Control Plane no longer
    //     signs it; the Agent does.
    let activate_call = RuntimeCall::Lease(pallet_openinfra_lease::Call::activate_lease {
        lease_id: FIXTURE_LEASE_ID,
    });

    // 5. The tenant-signed `schedule_workload` call WITH TWO delivery
    //    locators (#296's re-encoded call + ADR-045 §4's `delivery`
    //    argument): the actual `RuntimeCall` SCALE encoding of the call
    //    tenantctl signs (pallet 19, call 0, spec_version 2, two 128-byte
    //    zero-padded locators). The Go tenant client's hand-written encoder
    //    (`pkg/tenantclient`'s `EncodeScheduleWorkloadCall`) is compared
    //    against these committed bytes by its own test -- #284's two-sided
    //    precedent extended to the tenant side: a parallel-written encoder
    //    checked only by its own tests is exactly the drift class this
    //    mechanism exists for.
    let schedule_call = RuntimeCall::Scheduling(pallet_scheduling::Call::schedule_workload {
        workload_id_hash: SCHED_WORKLOAD_ID_HASH,
        profile: pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
        requirements: pallet_scheduling::BoundedRequirements {
            cpu_millicores: SCHED_CPU_MILLICORES,
            ram_mb: SCHED_RAM_MB,
            storage_gb: SCHED_STORAGE_GB,
            gpu_count: 0,
        },
        constraints: pallet_scheduling::BoundedConstraints {
            required_zone: frame_support::BoundedVec::try_from(SCHED_ZONE.to_vec())
                .expect("the fixture zone fits MaxZoneLen"),
            min_reputation_bps: SCHED_MIN_REPUTATION_BPS,
            requires_vm: false,
        },
        duration: SCHED_DURATION_BLOCKS,
        spec_version: pallet_scheduling::SPEC_VERSION_V2,
        delivery: pallet_scheduling::BoundedDelivery::try_from(vec![
            padded_locator(SCHED_LOCATOR_1),
            padded_locator(SCHED_LOCATOR_2),
        ])
        .expect("two locators fit the bound"),
    });

    // 8. ADR-029 Amendment 1: what the Agent reads and signs to collect a
    //    held payout. Every optional field is set, so each width is pinned,
    //    and the state is `Disputed`, the one variant the Agent acts on.
    let escrow_record = pallet_escrow::EscrowRecord::<Runtime> {
        payer: interface::AccountId::from(LEASE_CONSUMER),
        provider: interface::AccountId::from(LEASE_PROVIDER),
        lease_id: FIXTURE_LEASE_ID,
        max_charge: 1_000,
        price: pallet_escrow::PriceSchedule {
            cpu_core_second: 1,
            ram_mb_second: 2,
            storage_gb_second: 3,
            network_mb: 4,
        },
        metering_schema_version: 1,
        last_evidence_sequence: 5,
        state: pallet_escrow::EscrowState::Disputed,
        funded_at: LEASE_START,
        settled_at: Some(LEASE_END),
        disputed_once: true,
        cumulative_charged: 300,
        last_period_end: 1_700_000_000,
        last_period_end_block: Some(LEASE_END),
        last_streamed_at: Some(LEASE_END),
    };
    let payout_hold = pallet_escrow::PayoutHold {
        older: pallet_escrow::Tranche {
            amount: 200u64,
            release_at: PAYOUT_RELEASE_AT,
        },
        newer: Some(pallet_escrow::Tranche {
            amount: 100u64,
            release_at: PAYOUT_RELEASE_AT + 10,
        }),
    };
    let release_call = RuntimeCall::Escrow(pallet_escrow::Call::release_payout {
        lease_id: FIXTURE_LEASE_ID,
    });
    // The closing call the Agent signs itself when nobody else sent it.
    let complete_call = RuntimeCall::Escrow(pallet_escrow::Call::complete_and_payout {
        lease_id: FIXTURE_LEASE_ID,
        evidence: pallet_escrow::MeteringSummary {
            workload_id: b"workload-7"
                .to_vec()
                .try_into()
                .expect("ten bytes fit the bound"),
            lease_id: FIXTURE_LEASE_ID,
            sequence: 5,
            period_start: 1_700_000_000,
            period_end: 1_700_003_600,
            metering_schema_version: 1,
            cpu_core_seconds: 11,
            ram_mb_seconds: 22,
            storage_gb_seconds: 33,
            network_egress_mb: 44,
            network_ingress_mb: 55,
            gpu_seconds: 66,
            final_statement: true,
            signature: [0x77; 64],
        },
    });
    // What an Agent that lost its state starts its usage totals from.
    let settled_usage = pallet_escrow::UsageTotals {
        cpu_core_seconds: 11,
        ram_mb_seconds: 22,
        storage_gb_seconds: 33,
        network_mb: 44,
        gpu_seconds: 55,
    };

    vec![
        ("lease.bin", lease.encode()),
        ("scheduling_record.bin", record.encode()),
        ("deploy_confirmation.bin", confirmation.encode()),
        (
            "call_confirm_deployed_by_provider.bin",
            confirm_call.encode(),
        ),
        ("call_abandon_unstarted_lease.bin", abandon_call.encode()),
        ("call_activate_lease.bin", activate_call.encode()),
        ("call_schedule_workload.bin", schedule_call.encode()),
        ("escrow_record.bin", escrow_record.encode()),
        ("payout_hold.bin", payout_hold.encode()),
        ("call_release_payout.bin", release_call.encode()),
        ("call_complete_and_payout.bin", complete_call.encode()),
        ("settled_usage.bin", settled_usage.encode()),
        (
            "storage_key_settled_usage.bin",
            pallet_escrow::SettledUsage::<Runtime>::hashed_key_for(FIXTURE_LEASE_ID),
        ),
        (
            "storage_key_escrow.bin",
            pallet_escrow::Escrows::<Runtime>::hashed_key_for(FIXTURE_LEASE_ID),
        ),
        (
            "storage_key_payout_hold.bin",
            pallet_escrow::PayoutHolds::<Runtime>::hashed_key_for(FIXTURE_LEASE_ID),
        ),
        (
            "storage_key_escrow_paused.bin",
            pallet_escrow::EscrowPaused::<Runtime>::hashed_key().to_vec(),
        ),
        // 6. The `Blake2_128Concat` enumeration prefixes `pull.rs` walks
        //    (the two lease maps) plus the confirmation map's prefix.
        (
            "map_prefix_leases.bin",
            map_prefix(b"Lease", b"Leases").to_vec(),
        ),
        (
            "map_prefix_scheduled_leases.bin",
            map_prefix(b"Scheduling", b"ScheduledLeases").to_vec(),
        ),
        (
            "map_prefix_deploy_confirmations.bin",
            map_prefix(b"Scheduling", b"DeployConfirmations").to_vec(),
        ),
        // 7. The RoundSeed storage key at the fixture round (owner
        //    review, PR #308): the exact key the Go bridge reads with --
        //    twox128("NetworkValidator") ++ twox128("RoundSeed") ++ the
        //    u64 key's own Twox64Concat hasher output ++ its raw SCALE
        //    encoding. The pallet/item names are tied to the runtime's
        //    own declarations by the line-scan below; the Go side pins
        //    the same bytes in blockchainbridge's roundseed_test.go.
        ("round_seed_storage_key.bin", {
            let mut round_encoded = [0u8; 8];
            round_encoded.copy_from_slice(&ROUND_SEED_FIXTURE_ROUND.to_le_bytes());
            let mut key = map_prefix(b"NetworkValidator", b"RoundSeed").to_vec();
            key.extend_from_slice(&polkadot_sdk::sp_crypto_hashing::twox_64(&round_encoded));
            key.extend_from_slice(&round_encoded);
            key
        }),
        // 8. The RoundValidators key at the same round (ADR-047 Amendment
        //    3), built the same way; pinned on the Go side in
        //    blockchainbridge's roundvalidators_test.go.
        ("round_validators_storage_key.bin", {
            let round_encoded = ROUND_SEED_FIXTURE_ROUND.to_le_bytes();
            let mut key = map_prefix(b"NetworkValidator", b"RoundValidators").to_vec();
            key.extend_from_slice(&polkadot_sdk::sp_crypto_hashing::twox_64(&round_encoded));
            key.extend_from_slice(&round_encoded);
            key
        }),
    ]
}

/// A 128-byte delivery-locator array: the ASCII content zero-padded -- the
/// wire form the pallet's `BoundedDelivery` (`BoundedVec<[u8; 128], 2>`)
/// carries and tenantctl's encoder produces.
fn padded_locator(content: &[u8]) -> [u8; 128] {
    let mut locator = [0u8; 128];
    locator[..content.len()].copy_from_slice(content);
    locator
}

/// The committed fixture files must equal the bytes regenerated from the
/// real runtime types -- byte-for-byte. This is the runtime side's half of
/// the anti-drift mechanism (see the module doc): drift anywhere in the
/// runtime's encodings fails here; the Agent side pins the same committed
/// bytes from its own decoder.
#[test]
fn golden_fixtures_match_the_committed_files() {
    let dir = fixture_dir();
    assert!(
        dir.is_dir(),
        "the fixture directory {} does not exist -- this test assumes \
         provider-agent/ and blockchain/ are sibling directories checked out \
         from the same repo (see the module doc)",
        dir.display()
    );

    let regenerate = std::env::var("OPENINFRA_REGENERATE_RUNTIME_FIXTURES").is_ok();
    for (name, generated) in regenerate_fixtures() {
        let path = dir.join(name);
        if regenerate {
            std::fs::write(&path, &generated).unwrap_or_else(|error| {
                panic!(
                    "OPENINFRA_REGENERATE_RUNTIME_FIXTURES is set but writing {} failed: {error}",
                    path.display()
                )
            });
            println!(
                "regenerated fixture {name} ({} bytes) -- review the diff and commit it \
                 together with the agent-chain side's update",
                generated.len()
            );
            continue;
        }
        let committed = std::fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "could not read the committed fixture {} ({error}) -- the fixture files are \
                 part of the repository; if they are missing, regenerate them with \
                 OPENINFRA_REGENERATE_RUNTIME_FIXTURES=1 and commit the result",
                path.display()
            )
        });
        assert_eq!(
            committed,
            generated,
            "the golden fixture {name} does not match the bytes the REAL runtime types \
             encode -- an encoding drifted (field order/type, pallet or call index, map \
             name, hasher) or the committed file was edited by hand. The committed bytes \
             are the contract between the two workspaces: if this change is intentional, \
             regenerate (OPENINFRA_REGENERATE_RUNTIME_FIXTURES=1 cargo test -p \
             openinfra-runtime golden_fixtures) and update agent-chain in the same change; \
             if it is not, fix the encoding. committed: {} generated: {}",
            hex(&committed),
            hex(&generated),
        );
    }
}

/// offer.bin must equal the bytes the REAL `ResourceOffer` type encodes
/// (issue #315's runtime half -- the Go half is blockchainbridge's
/// resourcemarket golden test, which pins the same committed bytes from
/// the decoder side). Same regenerate+compare mechanism and same env var
/// as the agent-chain fixtures above: one command rewrites BOTH
/// directories, and the default mode is pure comparison.
#[test]
fn offer_fixture_matches_the_committed_file() {
    let dir = control_plane_fixture_dir();
    assert!(
        dir.is_dir(),
        "the Control Plane fixture directory {} does not exist -- this test assumes \
         control-plane/ and blockchain/ are sibling directories checked out from the \
         same repo (see the module doc)",
        dir.display()
    );

    let generated = offer_fixture();
    let path = dir.join("offer.bin");
    if std::env::var("OPENINFRA_REGENERATE_RUNTIME_FIXTURES").is_ok() {
        std::fs::write(&path, &generated).unwrap_or_else(|error| {
            panic!(
                "OPENINFRA_REGENERATE_RUNTIME_FIXTURES is set but writing {} failed: {error}",
                path.display()
            )
        });
        println!(
            "regenerated fixture offer.bin ({} bytes) -- review the diff and commit it \
             together with the blockchainbridge decodeResourceOffer update",
            generated.len()
        );
        return;
    }

    let committed = std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "could not read the committed fixture {} ({error}) -- the fixture files are \
             part of the repository; if they are missing, regenerate them with \
             OPENINFRA_REGENERATE_RUNTIME_FIXTURES=1 cargo test -p openinfra-runtime \
             golden_fixtures and commit the result",
            path.display()
        )
    });
    assert_eq!(
        committed,
        generated,
        "the golden fixture offer.bin does not match the bytes the REAL \
         pallet_resource_market::ResourceOffer encodes -- the eight-field layout drifted \
         (a field added, reordered, or retyped, a BoundedVec bound changed) or the \
         committed file was edited by hand. If this change is intentional, regenerate \
         (OPENINFRA_REGENERATE_RUNTIME_FIXTURES=1 cargo test -p openinfra-runtime \
         golden_fixtures) and update blockchainbridge's decodeResourceOffer in the same \
         change; if it is not, fix the encoding. committed: {} generated: {}",
        hex(&committed),
        hex(&generated),
    );
}

/// The map-prefix names must be the runtime's own: the pallet names as
/// `construct_runtime` declares them, the storage-map names as the pallets
/// declare them, with the `Blake2_128Concat` hasher the prefix construction
/// assumes. A rename without a fixture regeneration fails here (the same
/// line-scan drift-detector idiom control-plane's spec-version test uses --
/// deliberately not a Rust parser; if these declarations are ever
/// restructured, update the patterns, do not drop the check).
#[test]
fn map_prefix_names_match_the_runtime_declarations() {
    let runtime_lib =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
            .expect("this crate's own src/lib.rs");
    let lease_pallet = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../pallets/lease/src/lib.rs"),
    )
    .expect("pallet-lease's source (sibling path dependency)");
    let scheduling_pallet = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../pallets/scheduling/src/lib.rs"),
    )
    .expect("pallet-scheduling's source (sibling path dependency)");
    let network_validator_pallet = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../pallets/network-validator/src/lib.rs"),
    )
    .expect("pallet-network-validator's source (sibling path dependency)");
    let resource_market_pallet = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../pallets/resource-market/src/lib.rs"),
    )
    .expect("pallet-resource-market's source (sibling path dependency)");

    // Whitespace-collapsed containment checks: the declarations may wrap
    // across lines; the names, the hasher, and the value types may not move.
    let collapse = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let runtime_lib = collapse(&runtime_lib);
    let lease_pallet = collapse(&lease_pallet);
    let scheduling_pallet = collapse(&scheduling_pallet);
    let network_validator_pallet = collapse(&network_validator_pallet);
    let resource_market_pallet = collapse(&resource_market_pallet);

    for (source, declaration, what) in [
        (
            &runtime_lib,
            "pub type Lease = pallet_openinfra_lease::Pallet<Runtime>;",
            "the Lease pallet name in construct_runtime (the storage-key segment)",
        ),
        (
            &runtime_lib,
            "pub type Scheduling = pallet_scheduling::Pallet<Runtime>;",
            "the Scheduling pallet name in construct_runtime (the storage-key segment)",
        ),
        (
            &runtime_lib,
            "pub type NetworkValidator = pallet_network_validator::Pallet<Runtime>;",
            "the NetworkValidator pallet name in construct_runtime (the RoundSeed \
             storage-key segment -- the Go bridge's roundSeedStorageKey hashes it)",
        ),
        (
            &lease_pallet,
            "pub type Leases<T: Config> = StorageMap<_, Blake2_128Concat, LeaseId, Lease<T>, OptionQuery>;",
            "pallet-lease's Leases map name and hasher",
        ),
        (
            &scheduling_pallet,
            "pub type ScheduledLeases<T: Config> = StorageMap<_, Blake2_128Concat, u64, SchedulingRecord<T>, OptionQuery>;",
            "pallet-scheduling's ScheduledLeases map name and hasher",
        ),
        (
            &scheduling_pallet,
            "pub type DeployConfirmations<T: Config> = StorageMap<_, Blake2_128Concat, u64, BlockNumberFor<T>, ValueQuery>;",
            "pallet-scheduling's DeployConfirmations map name and hasher",
        ),
        (
            &network_validator_pallet,
            "pub type RoundSeed<T: Config> = StorageMap<_, Twox64Concat, u64, <T as frame_system::Config>::Hash, OptionQuery>;",
            "pallet-network-validator's RoundSeed map name, hasher, and key type -- \
             the key recipe the Go bridge's roundSeedStorageKey mirrors",
        ),
        (
            &runtime_lib,
            "pub type ResourceMarket = pallet_resource_market::Pallet<Runtime>;",
            "the ResourceMarket pallet name in construct_runtime (the Offers \
              storage-key segment the Go bridge's resourceMarketOfferStorageKey hashes)",
        ),
        (
            &resource_market_pallet,
            "pub type Offers<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, ResourceOffer<T>, OptionQuery>;",
            "pallet-resource-market's Offers map name, hasher, key type, and value type -- \
              the map the offer.bin fixture encodes and the Go bridge reads back after \
              announce_offer (#318's confirmation read)",
        ),
    ] {
        assert!(
            source.contains(declaration),
            "the runtime/pallet declarations moved -- {what} no longer reads \
             `{declaration}`. The map-prefix fixtures hash these exact names with \
             Blake2_128Concat; regenerate the fixtures (and the Agent's codec) in the \
             same change as any rename, and update this check's pattern"
        );
    }
}

/// Compares `generated` with a committed text file, or rewrites the file
/// when the regeneration variable is set.
fn check_text_fixture(path: &Path, generated: &str) {
    if std::env::var("OPENINFRA_REGENERATE_RUNTIME_FIXTURES").is_ok() {
        std::fs::write(path, generated).expect("write the fixture");
        return;
    }
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        committed == generated,
        "{} is not what the runtime gives: if the change is intentional, regenerate it \
         (OPENINFRA_REGENERATE_RUNTIME_FIXTURES=1 cargo test -p openinfra-runtime \
         golden_fixtures) and update the Go reader in the same change",
        path.display()
    );
}

/// `runtime-names.json`: the name of every pallet, call and pallet error by its
/// index, for readers that show a proposal or an error to people.
#[test]
fn runtime_names_match_the_committed_file() {
    use scale_info::{form::MetaForm, TypeDef, TypeInfo, Variant};

    // Each variant of the outer enum is a pallet; its one field is that
    // pallet's own enum.
    fn variants<T: TypeInfo>() -> Vec<Variant<MetaForm>> {
        match T::type_info().type_def {
            TypeDef::Variant(outer) => outer.variants,
            _ => panic!("the runtime's outer type is an enum"),
        }
    }
    fn names(pallet: &Variant<MetaForm>) -> String {
        let inner = match pallet.fields[0].ty.type_info().type_def {
            TypeDef::Variant(inner) => inner.variants,
            _ => panic!("{}'s type is an enum", pallet.name),
        };
        inner
            .iter()
            .map(|v| format!("\"{}\": \"{}\"", v.index, v.name))
            .collect::<Vec<_>>()
            .join(", ")
    }

    let mut pallets = std::collections::BTreeMap::<u8, (&str, String, String)>::new();
    for pallet in variants::<RuntimeCall>() {
        pallets.entry(pallet.index).or_default().0 = pallet.name;
        pallets.entry(pallet.index).or_default().1 = names(&pallet);
    }
    for pallet in variants::<RuntimeError>() {
        pallets.entry(pallet.index).or_default().0 = pallet.name;
        pallets.entry(pallet.index).or_default().2 = names(&pallet);
    }
    let lines: Vec<_> = pallets
        .iter()
        .map(|(index, (name, calls, errors))| {
            format!(
                "  \"{index}\": {{\"name\": \"{name}\",\n    \"calls\": {{{calls}}},\n    \
                 \"errors\": {{{errors}}}}}"
            )
        })
        .collect();
    check_text_fixture(
        &control_plane_fixture_dir().join("../runtime-names.json"),
        &format!("{{\n{}\n}}\n", lines.join(",\n")),
    );
}

/// `governance-history.json`: the storage of `pallet-governance` with live
/// proposals and one ended proposal of each kind, keys and values as a node
/// returns them. The Go reader is run against it.
#[test]
fn governance_history_fixture_matches_the_committed_file() {
    use frame_support::BoundedVec;
    use pallet_governance::{EndedProposal, Proposal, ProposalOutcome, ProposalStatus};
    use polkadot_sdk::{sp_io, sp_runtime::traits::Hash};

    let account = |seed: u8| interface::AccountId::from([seed; 32]);
    let mut ext = sp_io::TestExternalities::default();
    ext.execute_with(|| {
        let verify = RuntimeCall::ProviderRegistry(pallet_provider_registry::Call::set_status {
            provider: account(9),
            status: pallet_provider_registry::ProviderStatus::Verified,
        })
        .encode();
        let hash = |call: &[u8]| <Runtime as frame_system::Config>::Hashing::hash(call);
        let live = |created_at, status, votes: Vec<(interface::AccountId, bool)>| Proposal {
            proposer: account(1),
            call: BoundedVec::try_from(verify.clone()).unwrap(),
            call_hash: hash(&verify),
            created_at,
            status,
            votes: BoundedVec::try_from(votes).unwrap(),
        };
        // Made before the last upgrade, open, and approved.
        pallet_governance::RuntimeSince::<Runtime>::put(5_000);
        pallet_governance::NextProposalId::<Runtime>::put(12);
        for (id, proposal) in [
            (8, live(4_900, ProposalStatus::Voting, vec![])),
            (
                10,
                live(
                    9_000,
                    ProposalStatus::Voting,
                    vec![(account(1), true), (account(2), false)],
                ),
            ),
            (
                11,
                live(
                    9_100,
                    ProposalStatus::Approved {
                        executable_at: 38_000,
                        expires_at: 66_800,
                    },
                    vec![(account(1), true), (account(2), true), (account(3), true)],
                ),
            ),
        ] {
            pallet_governance::Proposals::<Runtime>::insert(id, proposal);
        }

        let upgrade = RuntimeCall::System(frame_system::Call::authorize_upgrade {
            code_hash: [7; 32].into(),
        })
        .encode();
        let admit = RuntimeCall::Governance(pallet_governance::Call::admit_validator {
            validator: account(4),
        })
        .encode();
        let ended = |slot: (bool, u32), id: u32, call: &[u8], outcome, votes: (u32, u32)| {
            pallet_governance::EndedProposals::<Runtime>::insert(
                slot,
                EndedProposal {
                    proposal_id: id,
                    call_index: [call[0], call[1]],
                    call_hash: hash(call),
                    outcome,
                    approvals: votes.0,
                    rejections: votes.1,
                    created_at: 100 + id,
                    ended_at: 1_000 + id,
                },
            );
        };
        let failed = |error| ProposalOutcome::Failed {
            as_root: false,
            error,
        };
        let refused = pallet_governance::Error::<Runtime>::AlreadyAdmitted.into();
        ended(
            (true, 0),
            0,
            &verify,
            ProposalOutcome::Executed { as_root: false },
            (3, 1),
        );
        ended(
            (true, 1),
            1,
            &upgrade,
            ProposalOutcome::Executed { as_root: true },
            (4, 0),
        );
        ended((true, 2), 2, &admit, failed(refused), (3, 0));
        ended(
            (true, 3),
            3,
            &admit,
            failed(sp_runtime::DispatchError::BadOrigin),
            (3, 0),
        );
        ended(
            (true, 4),
            4,
            &verify,
            failed(sp_runtime::DispatchError::Token(
                sp_runtime::TokenError::Frozen,
            )),
            (3, 0),
        );
        ended((true, 5), 5, &verify, ProposalOutcome::Expired, (3, 0));
        ended((false, 0), 6, &verify, ProposalOutcome::Expired, (1, 2));
        ended((false, 1), 7, &admit, ProposalOutcome::Outdated, (0, 0));
        // 300 approved ones ended in all: older results were overwritten.
        pallet_governance::EndedProposalCount::<Runtime>::insert(true, 300);
        pallet_governance::EndedProposalCount::<Runtime>::insert(false, 2);
    });

    let prefix = map_prefix(b"Governance", b"");
    ext.commit_all().expect("no open transaction");
    let backend = ext.as_backend();
    let pairs = polkadot_sdk::sp_state_machine::Backend::pairs(&backend, Default::default())
        .expect("in memory")
        .map(|pair| pair.expect("in memory"))
        .filter(|(key, _)| key.starts_with(&prefix[..16]))
        .map(|(key, value)| format!("  \"0x{}\": \"0x{}\"", hex(&key), hex(&value)))
        .collect::<Vec<_>>();
    check_text_fixture(
        &control_plane_fixture_dir().join("governance-history.json"),
        &format!("{{\n{}\n}}\n", pairs.join(",\n")),
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
