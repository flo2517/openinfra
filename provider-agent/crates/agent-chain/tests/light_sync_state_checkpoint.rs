//! Issue #274 — executable pin of the boundary that makes the issue's literal
//! ask ("the node produces a `light_sync_state` checkpoint so smoldot-light
//! can warp-sync-from-checkpoint") impossible for THIS chain, and that any
//! future attempt must re-respect.
//!
//! # What smoldot-light actually consumes as a "checkpoint"
//!
//! `add_chain` accepts an OPTIONAL `lightSyncState` field in the chain-spec
//! JSON (smoldot-0.19.4 `src/chain_spec/structs.rs:73-74`). Its decoded shape
//! is fixed and small (smoldot-0.19.4 `src/chain_spec/light_sync_state.rs:27-32`):
//!
//! ```text
//! { "babeEpochChanges": hex, "babeFinalizedBlockWeight": u32,
//!   "finalizedBlockHeader": hex, "grandpaAuthoritySet": hex }
//! ```
//!
//! i.e. exactly the SCALE-encoded Substrate BABE+GRANDPA light-sync state that
//! `sc-sync-state-rpc`'s `sync_state_genSyncSpec` produces. It is decoded at
//! spec-parse time (`chain_spec.rs:80-82`), and converted to chain information
//! by `LightSyncState::to_chain_information` (`chain_spec.rs:468`), which:
//!
//! - requires the finalized header's number > 0 (`chain_spec.rs:473-475`), and
//! - requires AT LEAST TWO regular BABE epochs in `babeEpochChanges`
//!   (`chain_spec.rs:498-500`), and
//! - UNCONDITIONALLY builds `ChainInformationConsensus::Babe`
//!   (`chain_spec.rs:506`) — there is no Aura variant on this path.
//!
//! A checkpoint with fewer than two epochs yields
//! `CheckpointToChainInformationError::GenesisBlockCheckpoint`, which
//! `add_chain` surfaces as `AddChainError::InvalidCheckpoint` for a
//! stateRootHash-only spec (smoldot-light-0.17.2 `src/lib.rs:527-530`); with
//! genesis storage present it is silently ignored in favour of the genesis
//! chain information (`lib.rs:503-527`).
//!
//! # Why the openinfra node cannot produce one
//!
//! The chain is Aura + GRANDPA (`blockchain/runtime/Cargo.toml:10`:
//! pallet-aura/pallet-grandpa; `blockchain/node/src/service.rs`:
//! sc_consensus_aura import queue + GRANDPA block import). There is NO BABE
//! worker, no BABE epoch data, and no BABE block weight on an Aura node:
//!
//! - the SDK's producer, `sc-sync-state-rpc` 0.58.0 (in the node's lockfile),
//!   documents itself "Currently only usable with BABE + GRANDPA"
//!   (`src/lib.rs:20`) and its `SyncState` helper REQUIRES a
//!   `BabeWorkerHandle` (`src/lib.rs:120-157`) — a type an Aura node never
//!   constructs;
//! - the node registers no sync-state RPC at all (`blockchain/node/src/
//!   rpc.rs:15-33` merges only the System API), matching #273's empirical
//!   "Method not found" for `sync_state_genSyncSpec`.
//!
//! Fabricating the two BABE fields would not help either: `to_chain_information`
//! would then claim BABE consensus for an Aura chain, and smoldot's block
//! import would reject the chain's Aura-sealed blocks. The format is a dead
//! end for Aura+GRANDPA — and this is true for EVERY smoldot version: the
//! format is byte-identical in smoldot 6.0.0 (the current crates.io release;
//! `lib/src/chain_spec/light_sync_state.rs`, checked 2026-12-09), with the
//! same upstream TODO ("This really should be solved by having a proper
//! format for checkpoints, but there isn't").
//!
//! # Why none is needed anyway
//!
//! smoldot's fast start on a long chain is NOT the spec-embedded checkpoint:
//! it is the NETWORK-level GRANDPA warp sync (`smoldot-0.19.4
//! src/sync/warp_sync.rs`), which:
//!
//! - starts from whatever chain information the client has (genesis storage
//!   included — `start_warp_sync` accepts `ChainInformationConsensusRef::Aura`
//!   and `::Babe`, requires only GRANDPA finality: `warp_sync.rs:189-214`),
//! - engages when peers announce a finalized head more than 32 blocks ahead
//!   (`warp_sync_minimum_gap: 32`, `sync/all.rs:192-204`),
//! - rebuilds chain information at the warp target with AURA runtime calls
//!   (`AuraApiAuthorities` + `AuraApiSlotDuration`:
//!   `warp_sync.rs:473-487`),
//! - accepts the final justification-only fragment that Substrate's proof
//!   generator emits for a STATIC authority set (`sc-consensus-grandpa
//!   src/warp_proof.rs:163-196` fallback; smoldot permits a header without an
//!   authority-set change "unless it's the very head of the chain":
//!   `warp_sync.rs:1712-1723`), and
//! - is fully wired in smoldot-light (`sync_service/standalone.rs`:
//!   `WarpSyncBuildRuntime` / `WarpSyncBuildChainInformation` /
//!   `WarpSyncFinished` -> `task.sync` replacement, `standalone.rs:318-356`).
//!
//! The openinfra node already serves the warp-sync proofs this consumes
//! (`blockchain/node/src/service.rs:153,168`: `warp_proof::NetworkProvider` +
//! `WarpSyncConfig::WithProvider` — the fact ADR-044's Context section already
//! records). Fast start on a long chain therefore needs NO node-produced
//! artifact: RAW-genesis spec + boot peers is sufficient, and #273's gated
//! integration test exercises exactly that path.
//!
//! # What this test pins
//!
//! The boundary above, against the REAL pinned smoldot-light (no mock): the
//! most faithful checkpoint an Aura+GRANDPA node could produce — a real-shaped
//! finalized header, the real GRANDPA authority-set shape, and EMPTY BABE
//! fields (the honest value: an Aura chain has no BABE data) — is refused by
//! `add_chain` with `InvalidCheckpoint(GenesisBlockCheckpoint)`. If a future
//! smoldot version (or a fork — which the ADR-044 licence amendment forbids
//! without a new owner decision) ever adds Aura checkpoint support, or the
//! export pipeline ever starts shipping a `lightSyncState`, this test fails
//! loudly and forces the re-evaluation of #274 it represents.

use std::time::Duration;

use agent_chain::{
    source_light::LightClientSource,
    verifier::{
        ChainError, ExpectedRuntimeVersion, EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION,
    },
    ChainSpecDocument,
};

/// SCALE compact encoding, single-byte mode (every length/number used in the
/// fixtures below is < 64).
fn compact(value: u64) -> Vec<u8> {
    assert!(value < 64, "fixtures only need single-byte compact mode");
    vec![(value << 2) as u8]
}

/// SCALE encoding of a Substrate header exactly as smoldot decodes it
/// (smoldot-0.19.4 `src/header.rs:143-178` `decode_partial`):
/// parent_hash (32 raw bytes) || number (SCALE compact) || state_root (32) ||
/// extrinsics_root (32) || digest (compact length + items; empty here).
fn scale_header(number: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(98);
    out.extend_from_slice(&[0xab; 32]); // parent_hash
    out.extend(compact(number)); // number
    out.extend_from_slice(&[0xcd; 32]); // state_root
    out.extend_from_slice(&[0x00; 32]); // extrinsics_root
    out.extend(compact(0)); // digest: empty log list
    out
}

/// SCALE encoding of `sc_consensus_grandpa::AuthoritySet` (derived `Encode`,
/// `sc-consensus-grandpa-0.43.0 src/authorities.rs:148-171`) exactly as
/// smoldot's `authority_set` parser consumes it
/// (`light_sync_state.rs:323-364`): authorities (compact length, then each a
/// 32-byte ed25519 id + u64-LE weight) || set_id (u64 LE) ||
/// pending_standard_changes (empty `ForkTree`: compact 0 roots + None
/// best-finalized — `fork-tree-13.0.1 src/lib.rs:86-91` derived encoding) ||
/// pending_forced_changes (compact 0) || authority_set_changes (compact 0).
///
/// This is the shape a real openinfra GRANDPA authority set has (the chain's
/// authorities are ed25519 keys; a static set records no changes).
fn grandpa_authority_set() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(compact(1)); // one authority
    out.extend_from_slice(&[0x11; 32]); // ed25519 authority id
    out.extend_from_slice(&1u64.to_le_bytes()); // weight
    out.extend_from_slice(&1u64.to_le_bytes()); // set_id
    out.extend_from_slice(&[0x00, 0x00]); // empty pending-standard ForkTree
    out.extend(compact(0)); // no pending forced changes
    out.extend(compact(0)); // no authority-set changes recorded
    out
}

/// The most faithful `lightSyncState` an Aura+GRANDPA openinfra node could
/// produce: everything the node actually has (a finalized header shape, the
/// GRANDPA authority set) plus EMPTY BABE fields — the honest encoding of
/// "this chain has no BABE data" (no epochs exist, no BABE block weight
/// exists). A chain that ran BABE would fill `babeEpochChanges` with its
/// epoch-changes tree; an Aura node structurally cannot.
fn node_producible_light_sync_state() -> serde_json::Value {
    serde_json::json!({
        "babeEpochChanges": format!("0x{}", hex::encode([0u8; 3])),
        "babeFinalizedBlockWeight": 0,
        "finalizedBlockHeader": format!("0x{}", hex::encode(scale_header(42))),
        "grandpaAuthoritySet": format!("0x{}", hex::encode(grandpa_authority_set())),
    })
}

/// The canary: a node-producible checkpoint reaches smoldot intact through
/// the Agent's spec pipeline and is refused with the named checkpoint error
/// — never silently accepted, never a hang, never a different failure that
/// would mask the boundary.
#[tokio::test]
async fn node_producible_checkpoint_is_refused_by_smoldot_light() {
    let spec_json = serde_json::json!({
        "name": "OpenInfra Local Testnet",
        "id": "openinfra-local",
        // stateRootHash-only: the variant `export-agent-chain-spec.sh
        // --rpc-endpoint` produces — the one that REQUIRES a usable
        // checkpoint (a raw-genesis spec would ignore the degenerate
        // checkpoint instead; smoldot-light `lib.rs:503-527`).
        "genesis": { "stateRootHash": format!("0x{}", hex::encode([0x5bu8; 32])) },
        "bootNodes": ["/ip4/127.0.0.1/tcp/30343/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp"],
        "lightSyncState": node_producible_light_sync_state(),
    })
    .to_string();

    // 1. The Agent's spec pipeline carries the field through untouched
    //    (ChainSpecDocument only rewrites `bootNodes`).
    let spec = ChainSpecDocument::parse(&spec_json)
        .expect("the fixture spec must parse through the Agent's pipeline");
    assert!(
        spec.sanitized_spec_json().contains("lightSyncState"),
        "the sanitized spec handed to smoldot must still carry the checkpoint"
    );

    // 2. smoldot-light refuses it: the checkpoint decodes (valid SCALE, the
    //    four exact camelCase fields) but yields no chain information,
    //    because an Aura chain has no BABE epochs to build Babe consensus
    //    from. The refusal must be the NAMED checkpoint error — not a spec
    //    parse error (which would mean the fixture drifted), and not
    //    `ChainSpecNeitherGenesisStorageNorCheckpoint` (which would mean the
    //    checkpoint was never consumed).
    let result = LightClientSource::connect_with_gates(
        spec,
        ExpectedRuntimeVersion {
            spec_version: EXPECTED_SPEC_VERSION,
            transaction_version: EXPECTED_TRANSACTION_VERSION,
        },
        agent_core::DEFAULT_MAX_FINALITY_LAG,
        Duration::from_secs(agent_core::DEFAULT_MAX_FINALITY_STALE_SECS),
    )
    .await;
    let error = match result {
        Ok(_) => panic!(
            "smoldot-light must NOT accept a checkpoint without BABE epoch data: \
             if it now does, the BABE-only boundary documented in this module's \
             header has moved (new smoldot version / Aura checkpoint support) -- \
             re-evaluate issue #274 and the ADR-044 licence decision on the \
             smoldot dependency before changing anything"
        ),
        Err(error) => error,
    };
    let message = error.to_string();
    assert!(
        matches!(error, ChainError::Source(_)),
        "the refusal must surface as the light source's spec rejection, got {error:?}"
    );
    assert!(
        message.contains("InvalidCheckpoint") && message.contains("GenesisBlockCheckpoint"),
        "the refusal must be smoldot's named checkpoint failure \
         (InvalidCheckpoint(GenesisBlockCheckpoint): fewer than two BABE \
         epochs cannot build chain information); got: {message}"
    );
}
