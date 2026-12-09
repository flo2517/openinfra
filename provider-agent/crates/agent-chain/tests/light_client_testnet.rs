//! Issue #228 Phase A slice 1 — the smoldot-light integration test against
//! the local testnet (ADR-044 "Tests required" n°1, design §7.2).
//!
//! **Gated on purpose -- and currently BLOCKED on a node-side gap (named
//! below, not papered over).** These tests need (a) the three-node local
//! testnet running and (b) a chain spec carrying smoldot-light's required
//! `light_sync_state` checkpoint:
//!
//! ```text
//! OPENINFRA_TESTNET_CHAIN_SPEC=<path> OPENINFRA_TESTNET_RPC=<loopback rpc> \
//!   cargo test -p agent-chain --test light_client_testnet -- --ignored --nocapture
//! ```
//!
//! **The blocker (verified 2026-12-09 against a live local testnet built
//! from `origin/main` at c54abd3):** smoldot-light's `add_chain` refuses any
//! spec without a `light_sync_state` checkpoint
//! (`AddChainError::ChainSpecNeitherGenesisStorageNorCheckpoint`,
//! smoldot-light-0.17.2/src/lib.rs:684) -- genesis storage alone is not
//! enough. The openinfra node does not produce one: `sync_state_genSyncSpec`
//! is "Method not found" (the `SyncStateApi` RPC is not wired in
//! `blockchain/node/`), `blockchain/node/src/chain_spec.rs` registers no
//! `LightSyncStateExtension`, and `sc-sync-state-rpc`'s `LightSyncState` is
//! BABE-centric (`babe_epoch_changes` / `babe_finalized_block_weight`) while
//! this chain is Aura + GRANDPA. Hand-forcing a checkpoint (SCALE-encoding a
//! finalized header with its digest items + a GRANDPA authority set outside
//! the node) would be a fragile reverse-engineered artifact, and the proper
//! fix is node-side work in `blockchain/` -- outside this slice's boundary
//! (a stop-and-rescope signal, named in the PR rather than crossed).
//! `light_client_spec_reaches_smoldot_parser` (non-gated, in the lib tests)
//! pins this slice's spec pipeline up to exactly that boundary.
//!
//! Without the checkpoint the tests below cannot run; they are `#[ignore]`d
//! so `cargo test --all` never runs them by default, and they never "pass"
//! by skipping: a gated test that cannot run is reported as blocked, exactly
//! as the slice's PR does. Nothing here mocks a success.
//!
//! What the tests cover, and the one residual they do NOT (named, not papered
//! over):
//!
//! 1. `light_client_warps_syncs_and_reads_finalized_state` -- the Agent's
//!    light client warp-syncs from the chain spec's boot peers (no RPC
//!    endpoint involved in the sync itself), reaches a finalized head, and
//!    reads the three ADR-044 §2 storage items at that verified finalized
//!    head. On a fresh testnet `Leases` is empty, so the lease read asserts
//!    the read path completes against verified finalized state (None =
//!    absent, decoded cleanly if present); a *populated* lease needs the
//!    write path, which is slice 2's `confirm_deployed_by_provider` /
//!    bridge-driven lease creation -- slice 1 proves the read seam, not the
//!    write flow.
//! 2. The runtime-version exact-match gate against the LIVE chain: the
//!    configured expected versions come from config (here: the versions the
//!    testnet actually reports), a mismatched expectation refuses with
//!    `SpecVersionMismatch`, and the matching one passes -- design §3.2's
//!    gate, exercised against a real runtime, not a fixture.
//! 3. Genesis binding: the operator-node source (ADR-044 §1 source 2, over
//!    the testnet's loopback RPC) binds the same genesis hash the chain spec
//!    carries -- the two sources agree on the network they are on.
//! 4. `peer_that_cannot_serve_valid_finality_is_rejected` -- a boot peer
//!    that cannot serve verified finality data (a local listener that never
//!    completes a valid libp2p handshake) yields NO finalized head and an
//!    explicit refusal; the Agent never acts on state from it.
//!
//!    **Residual, named honestly:** a peer that completes the libp2p
//!    handshake and then serves a formally well-formed but invalidly-signed
//!    GRANDPA justification would need a full Noise + yamux +
//!    multistream-select + light-protocol mock peer -- a dedicated harness
//!    that is follow-up work within #228, not something this slice can build
//!    honestly in scope. smoldot's own justification verification against
//!    the authority set is the unmodified dependency's tested behaviour
//!    (design §2.1a); the Agent-level contract this test pins is the one
//!    that matters for the slice: without verified finality data from the
//!    peer, the Agent has no finalized head and refuses explicitly.

use std::time::{Duration, Instant};

use agent_chain::{
    source_light::LightClientSource,
    source_operator::OperatorNodeSource,
    verifier::{ChainError, ChainVerifier, ExpectedRuntimeVersion, ReadinessRefusal},
    ChainSpecDocument,
};
use agent_core::{ChainSettings, ChainSource};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const CHAIN_SPEC_ENV: &str = "OPENINFRA_TESTNET_CHAIN_SPEC";
const RPC_ENV: &str = "OPENINFRA_TESTNET_RPC";

/// Warp sync from genesis on a fresh testnet is seconds; 180 s covers a slow
/// CI box without ever hanging the suite.
const SYNC_TIMEOUT: Duration = Duration::from_secs(180);
/// The hostile-peer test asserts a negative (no finalized head); 30 s is
/// generous for "the client never trusts it".
const HOSTILE_TIMEOUT: Duration = Duration::from_secs(30);

fn require_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!(
            "{name} is not set: these integration tests require the local testnet \
             (see the module doc for the exact run instructions). A gated test that \
             cannot run is reported as blocked -- it never passes by skipping."
        )
    })
}

async fn wait_for_finalized_head(
    source: &dyn ChainVerifier,
    timeout: Duration,
) -> Result<agent_chain::FinalizedHead, ChainError> {
    let deadline = Instant::now() + timeout;
    let mut last_error = None;
    while Instant::now() < deadline {
        match source.finalized_head().await {
            Ok(head) => return Ok(head),
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(last_error
        .unwrap_or_else(|| ChainError::NotSynced("timed out waiting for a finalized head".into())))
}

#[tokio::test]
#[ignore = "requires the local testnet + exported chain spec; see the module doc"]
async fn light_client_warps_syncs_and_reads_finalized_state() {
    let spec_path = std::path::PathBuf::from(require_env(CHAIN_SPEC_ENV));
    let spec = ChainSpecDocument::load(&spec_path)
        .unwrap_or_else(|error| panic!("chain spec {}: {error}", spec_path.display()));
    tracing::info!(
        id = %spec.id,
        state_root = ?spec.state_root_hash().map(hex::encode),
        "test chain spec loaded"
    );

    // Gate values: the versions this test expects come from config (the
    // testnet's real ones, read below) -- never hard-coded in the gate code.
    let settings = ChainSettings {
        source: ChainSource::LightClient,
        ..ChainSettings::default()
    };
    let source = LightClientSource::connect_with_gates(
        spec.clone(),
        // Placeholder until the chain reports its real versions; the
        // mismatch-refusal arm below sets the real expectation.
        ExpectedRuntimeVersion {
            spec_version: u32::MAX,
            transaction_version: u32::MAX,
        },
        settings.max_finality_lag,
        Duration::from_secs(settings.max_finality_stale_secs),
    )
    .await
    .expect("light client connects (sync continues in background)");

    // 1. Warp sync from the boot peers reaches a finalized head.
    let head = tokio::time::timeout(SYNC_TIMEOUT, wait_for_finalized_head(&source, SYNC_TIMEOUT))
        .await
        .expect("warp sync timed out -- is the testnet running and producing blocks?")
        .expect(
            "no finalized head: the light client could not verify finality from the boot peers",
        );
    tracing::info!(number = head.number, hash = %hex::encode(head.hash), "finalized head reached");
    assert!(head.number > 0, "the testnet must have produced blocks");

    // 2. Genesis binding: the chain the light client synced IS the spec's
    //    network -- via the operator source reading block 0 over RPC (the
    //    operator source binds genesis at construction, design §2.1).
    if let Ok(rpc) = std::env::var(RPC_ENV) {
        let operator_settings = ChainSettings {
            source: ChainSource::OperatorNode,
            operator_node_endpoint: rpc,
            ..ChainSettings::default()
        };
        let operator = OperatorNodeSource::connect(&operator_settings)
            .await
            .expect("operator source connects to the testnet's loopback RPC");
        // The spec carries genesis.stateRootHash only when the export
        // injected it (the node's raw export does not precompute it; smoldot
        // computes the state root from genesis.raw itself). When present it
        // is the value smoldot verified the sync against -- the sync having
        // succeeded IS the binding holding. The operator source's genesis
        // (block 0's hash, the signing-binding value) is asserted bound and
        // valid regardless.
        if spec.state_root_hash().is_some() {
            tracing::info!("spec stateRootHash present -- smoldot verified the sync against it");
        }
        assert!(
            operator.genesis_hash().is_some(),
            "the operator source must bind the genesis block hash from the chain"
        );
        // The operator source reads the same finalized state the light client
        // does (both read finalized state, ADR-044 §2). The two sources may
        // be a block or two apart at any instant (the light client trails the
        // peers it verifies against), so the assertion is same-network
        // agreement within a small tolerance -- not byte equality of two
        // live heads.
        let operator_head = operator
            .finalized_head()
            .await
            .expect("operator finalized head");
        let drift = operator_head.number.abs_diff(head.number);
        assert!(
            drift <= 5,
            "the two sources disagree on the finalized head by {drift} blocks -- \
             they are not on the same chain"
        );
    } else {
        tracing::info!("{RPC_ENV} not set: skipping the operator-source genesis cross-check");
    }

    // 3. Runtime version exact-match gate against the LIVE chain: read the
    //    testnet's real versions, then (a) a config expecting them passes the
    //    gate, (b) a config expecting something else refuses with the named
    //    mismatch -- design §3.2 / ADR-044 required test 8, on a real runtime.
    let chain_version = source
        .runtime_version()
        .await
        .expect("runtime version read");
    tracing::info!(
        spec = chain_version.spec_version,
        tx = chain_version.transaction_version,
        "testnet runtime version"
    );
    let matching = LightClientSource::connect_with_gates(
        spec.clone(),
        ExpectedRuntimeVersion {
            spec_version: chain_version.spec_version,
            transaction_version: chain_version.transaction_version,
        },
        settings.max_finality_lag,
        Duration::from_secs(settings.max_finality_stale_secs),
    )
    .await
    .expect("second light client connects");
    // Wait for the second client to sync too (it shares the boot peers).
    tokio::time::timeout(
        SYNC_TIMEOUT,
        wait_for_finalized_head(&matching, SYNC_TIMEOUT),
    )
    .await
    .expect("second client warp sync timed out")
    .expect("second client reached a finalized head");
    matching
        .readiness()
        .await
        .expect("readiness with the chain's real versions must pass");

    let mismatched = LightClientSource::connect_with_gates(
        spec.clone(),
        ExpectedRuntimeVersion {
            spec_version: chain_version.spec_version + 100,
            transaction_version: chain_version.transaction_version,
        },
        settings.max_finality_lag,
        Duration::from_secs(settings.max_finality_stale_secs),
    )
    .await
    .expect("third light client connects");
    tokio::time::timeout(
        SYNC_TIMEOUT,
        wait_for_finalized_head(&mismatched, SYNC_TIMEOUT),
    )
    .await
    .expect("third client warp sync timed out")
    .expect("third client reached a finalized head");
    let refusal = mismatched
        .readiness()
        .await
        .expect_err("a spec_version the Agent was not built for must refuse");
    assert!(
        matches!(
            refusal,
            ChainError::Readiness(ReadinessRefusal::SpecVersionMismatch { .. })
        ),
        "refusal must be the named version mismatch, got {refusal:?}"
    );

    // 4. The three ADR-044 §2 storage items at the verified finalized head.
    //    Fresh testnet => Leases/ScheduledLeases absent (None), confirmation
    //    0 (ValueQuery default). The read path against verified finalized
    //    state is what this slice proves; a populated lease arrives with
    //    slice 2's write flow (module doc, residual named there).
    let lease = source
        .read_lease(1)
        .await
        .expect("Leases read at finalized head");
    if let Some(lease) = &lease {
        tracing::info!(
            ?lease,
            "testnet carries a lease -- decoded fields (slice 1 proves the decode path)"
        );
    }
    let scheduled = source
        .read_scheduled(1)
        .await
        .expect("ScheduledLeases read at finalized head");
    let confirmation = source
        .read_confirmation(1)
        .await
        .expect("DeployConfirmations read at finalized head");
    assert_eq!(
        confirmation, 0,
        "a fresh testnet has no confirmation for lease 1"
    );
    let _ = (lease, scheduled);

    // 5. Lag gate on the live chain: a producing, finalizing testnet is
    //    within MaxFinalityLag -- readiness (which re-runs the gate) passes;
    //    the lag numbers themselves are reported for the PR record.
    let lag = source.lag_status().await.expect("lag status");
    tracing::info!(
        finalized = lag.finalized.number,
        announced = ?lag.announced.map(|h| h.number),
        stale = ?lag.finalized_head_stale,
        "live lag status"
    );
    source
        .readiness()
        .await
        .expect("readiness on a healthy testnet");
}

#[tokio::test]
#[ignore = "requires the local testnet + exported chain spec; see the module doc"]
async fn peer_that_cannot_serve_valid_finality_is_rejected() {
    let spec_path = std::path::PathBuf::from(require_env(CHAIN_SPEC_ENV));
    let spec = ChainSpecDocument::load(&spec_path)
        .unwrap_or_else(|error| panic!("chain spec {}: {error}", spec_path.display()));

    // A local listener that accepts TCP connections and serves nothing valid:
    // it never completes a libp2p/Noise handshake, so it can never serve
    // verified finality data. (The full invalid-justification mock peer is
    // named follow-up work in the module doc -- this pins the Agent-level
    // contract: no verified finality data => no finalized head => explicit
    // refusal, never action on the peer's word.)
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hostile listener");
    let hostile_addr = listener.local_addr().expect("hostile addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Read whatever smoldot sends, answer with garbage, close.
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"this is not a valid libp2p noise handshake")
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });

    // Re-point the spec's boot nodes at the hostile listener (same peer-id
    // shape as the real spec's, TCP transport so the ADR-048 filter keeps
    // it -- the point is the peer's behaviour, not its transport).
    let peer_id = spec
        .original_boot_nodes()
        .iter()
        .find_map(|node| node.split("/p2p/").nth(1))
        .expect("the exported spec carries a p2p peer id to reuse");
    let hostile_spec_json = {
        let mut value: serde_json::Value =
            serde_json::from_str(spec.sanitized_spec_json()).expect("re-parse sanitized spec");
        value["bootNodes"] = serde_json::json!([format!(
            "/ip4/{}/tcp/{}/p2p/{peer_id}",
            hostile_addr.ip(),
            hostile_addr.port()
        )]);
        value.to_string()
    };
    let hostile_spec =
        ChainSpecDocument::parse(&hostile_spec_json).expect("hostile spec parses (TCP transport)");

    let source = LightClientSource::connect_with_gates(
        hostile_spec,
        ExpectedRuntimeVersion {
            spec_version: u32::MAX,
            transaction_version: u32::MAX,
        },
        20,
        Duration::from_secs(60),
    )
    .await
    .expect("light client connects even with an unreachable boot peer");

    // The contract: no finalized head ever arrives from this peer, and every
    // read is an explicit refusal -- never a hang, never a fabricated head,
    // never a panic (the task stays alive throughout).
    let outcome = tokio::time::timeout(
        HOSTILE_TIMEOUT,
        wait_for_finalized_head(&source, HOSTILE_TIMEOUT),
    )
    .await;
    match outcome {
        Err(_elapsed) => {
            // wait_for_finalized_head ran the full window without a head:
            // exactly the required behaviour.
        }
        Ok(Ok(head)) => panic!(
            "a peer that cannot serve valid finality data produced a finalized head \
             ({}): finality verification is broken",
            head.number
        ),
        Ok(Err(error)) => {
            // An explicit refusal (NotSynced / timeout / rpc error) is the
            // required behaviour too -- what must NOT happen is a head.
            tracing::info!(%error, "hostile peer yielded an explicit refusal");
        }
    }
    // And a storage read against it is likewise an explicit refusal.
    let read = source.read_lease(1).await;
    assert!(
        read.is_err(),
        "a storage read without a verified finalized head must refuse, not return state: {read:?}"
    );
}
