//! Issue #228 Phase A slice 1 — the smoldot-light integration test against
//! the local testnet (ADR-044 "Tests required" n°1, design §7.2).
//!
//! **Gated on purpose** (needs a running testnet + an exported chain spec);
//! run it with:
//!
//! ```text
//! deployments/scripts/export-agent-chain-spec.sh \
//!   --node-bin blockchain/target/debug/openinfra-node \
//!   --boot-node /ip4/127.0.0.1/tcp/30343/p2p/<alice-peer-id> \
//!   --out /tmp/testnet-chain-spec-raw.json
//! # (no --rpc-endpoint: the RAW genesis export is what smoldot consumes)
//!
//! OPENINFRA_TESTNET_CHAIN_SPEC=/tmp/testnet-chain-spec-raw.json \
//! OPENINFRA_TESTNET_RPC=http://127.0.0.1:9964 \
//!   cargo test -p agent-chain --test light_client_testnet -- --ignored --nocapture
//! ```
//!
//! They are `#[ignore]`d so `cargo test --all` never runs them by default,
//! and they never "pass" by skipping: a gated test that cannot run is
//! reported as blocked, exactly as the slice's PR does. Nothing here mocks a
//! success.
//!
//! **Sync mode, stated precisely (corrected 2026-12-09 after running against
//! a live testnet; node-side residual CLOSED by the #274 investigation the
//! same day).** smoldot-light's `add_chain` accepts EITHER a
//! `light_sync_state` checkpoint OR full `genesis.raw` storage (it computes
//! the genesis state root from the storage itself --
//! smoldot-0.19.4 src/chain_spec.rs `to_chain_information`). The openinfra
//! node produces NO checkpoint (`sync_state_genSyncSpec` "Method not found",
//! no `LightSyncStateExtension` registered, and `sc-sync-state-rpc`'s
//! format is BABE-centric while this chain is Aura + GRANDPA), so these
//! tests run on the RAW genesis export: the client verifies the genesis
//! state from the spec and syncs to the chain's current finalized head via
//! the boot peers. The former "named follow-up" (a node-generated
//! WARP-SYNC-FROM-CHECKPOINT artifact) was investigated under #274 and is
//! both impossible and unnecessary: (a) impossible -- smoldot's
//! `lightSyncState` format is BABE-only in EVERY smoldot version, 0.17.2
//! through the current 6.0.0 (`to_chain_information` requires >= 2 BABE
//! epochs and unconditionally builds Babe consensus chain information), so
//! an Aura+GRANDPA node cannot produce a consumable one -- pinned
//! executably in tests/light_sync_state_checkpoint.rs; (b) unnecessary --
//! smoldot's fast start on a long chain is the NETWORK-level GRANDPA warp
//! sync (src/sync/warp_sync.rs: Aura consensus explicitly supported,
//! triggers when peers announce a head >= 32 blocks ahead, consumes the
//! warp-sync proofs this node already serves -- service.rs:153,168), which
//! needs no node-exported artifact. This test's RAW-genesis path therefore
//! IS the complete fast-start story: on a chain with a > 32-block gap the
//! client warp-syncs from the boot peers' proofs instead of replaying
//! genesis. The earlier "genesis alone is not enough" claim was wrong about
//! acceptance (it holds only for the `stateRootHash`-only variant, which is
//! what the `--rpc-endpoint` export produced); corrected here and in the PR.
//!
//! What the tests cover, and the residuals they do NOT (named, not papered
//! over):
//!
//! 1. `light_client_warps_syncs_and_reads_finalized_state` -- the Agent's
//!    light client syncs from the chain spec's boot peers (no RPC endpoint
//!    involved in the sync itself), catches up with the chain's real
//!    finalized head (read over RPC as the reference), and reads the three
//!    ADR-044 §2 storage items at that verified finalized head. On a fresh
//!    testnet `Leases` is empty, so the lease read asserts the read path
//!    completes against verified finalized state (None = absent, decoded
//!    cleanly if present); a *populated* lease needs the write path, which
//!    is slice 2's `confirm_deployed_by_provider` / bridge-driven lease
//!    creation -- slice 1 proves the read seam, not the write flow.
//! 2. The runtime-version exact-match gate against the LIVE chain: the
//!    expected versions are build constants (issue #276 item 1); here the
//!    gate is exercised against the versions the testnet actually reports,
//!    a mismatched expectation refuses with `SpecVersionMismatch`, and the
//!    matching one passes -- design §3.2's gate, exercised against a real
//!    runtime, not a fixture.
//! 3. Genesis binding: the operator-node source (ADR-044 §1 source 2, over
//!    the testnet's loopback RPC) binds the genesis block hash from the
//!    chain itself, and the two sources agree on the finalized head within
//!    a small tolerance -- same network, both sources.
//! 4. `peer_that_cannot_serve_valid_finality_is_rejected` -- a boot peer
//!    that cannot serve verified finality data (a local listener that never
//!    completes a valid libp2p handshake) yields EXPLICIT BOUNDED REFUSALS
//!    (`readiness` refuses; diagnosed behaviour: smoldot's
//!    `chain_getFinalizedHead` waits for peer finality data that cannot
//!    come, so reads refuse with the bounded RPC timeout -- design §3.4's
//!    "a verification that cannot complete is a refusal, never a pass").
//!    The Agent never acts on state from such a peer, never fabricates a
//!    head, never hangs unbounded.
//!
//!    **Residuals, named honestly:** (a) a peer that completes the libp2p
//!    handshake and then serves a formally well-formed but invalidly-signed
//!    GRANDPA justification would need a full Noise + yamux +
//!    multistream-select + light-protocol mock peer -- a dedicated harness
//!    that is follow-up work within #228, not something this slice can build
//!    honestly in scope. smoldot's own justification verification against
//!    the authority set is the unmodified dependency's tested behaviour
//!    (design §2.1a); the Agent-level contract this test pins is the one
//!    that matters for the slice: without verified finality data from the
//!    peer, the Agent refuses explicitly. (b) The `FinalityStalled` gate
//!    mechanism needs an OBSERVABLE frozen finalized head; a peer-less
//!    client cannot observe one (its reads refuse instead), so the
//!    mid-stream scenario -- synced, then peers go bad -> frozen head ->
//!    staleness refusal -- is named follow-up work; the staleness mechanism
//!    itself is unit-tested in verifier.rs and wired on both sources.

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
/// The hostile-peer test's bound on `readiness`: it must exceed the
/// source's RPC_TIMEOUT (60 s) so the inner BOUNDED refusal fires first --
/// the assertion is "refused, bounded", not "hit the outer bound".
const HOSTILE_READINESS_BOUND: Duration = Duration::from_secs(90);

fn require_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!(
            "{name} is not set: these integration tests require the local testnet \
             (see the module doc for the exact run instructions). A gated test that \
             cannot run is reported as blocked -- it never passes by skipping."
        )
    })
}

/// How close (blocks) the light client's finalized head must get to the
/// chain's real finalized head (read over RPC) to count as caught up. The
/// light client trails the peers it verifies against by a block or two at
/// any instant; 5 absorbs that without weakening the claim (a client stuck
/// at genesis against a multi-block-old chain never passes).
const CAUGHT_UP_TOLERANCE: u64 = 5;

/// Waits until the light client's finalized head is CAUGHT UP: with a
/// reference number (the chain's real finalized head, read over RPC), until
/// it is within [`CAUGHT_UP_TOLERANCE`] blocks of it; without one, until it
/// advances past genesis -- the weakest signal that sync is progressing.
///
/// Why "caught up" and not "has a head": a light client started from a
/// genesis-storage spec legitimately reports block 0 immediately (genesis IS
/// finalized from the start); reading right after `add_chain` would pass on
/// block 0 while sync is still in flight. The caught-up wait is what proves
/// the client verified finality from the boot peers and followed the chain.
async fn wait_for_caught_up_head(
    source: &LightClientSource,
    reference: Option<u64>,
    timeout: Duration,
) -> Result<agent_chain::FinalizedHead, ChainError> {
    let deadline = Instant::now() + timeout;
    let mut last_error = None;
    let mut last_head = None;
    while Instant::now() < deadline {
        match source.finalized_head().await {
            Ok(head) => {
                last_head = Some(head);
                let caught_up = match reference {
                    Some(reference) => head.number + CAUGHT_UP_TOLERANCE >= reference,
                    None => head.number > 0,
                };
                if caught_up {
                    return Ok(head);
                }
            }
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(last_error.unwrap_or_else(|| {
        ChainError::NotSynced(format!(
            "timed out: light client finalized head stuck at {} (reference: {:?})",
            last_head.map(|head| head.number).unwrap_or(0),
            reference
        ))
    }))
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

    // Gate values: the lag bounds come from the configured settings; the
    // expected runtime versions are build constants (issue #276 item 1) --
    // this test feeds them explicitly to exercise the gate against the live
    // chain's real versions (read below).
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

    // 1+2. Sync from the boot peers, proven by catching up with the chain's
    // REAL finalized head. This spec carries genesis storage (the
    // `lightSyncState` checkpoint format is BABE-only -- #274, see
    // tests/light_sync_state_checkpoint.rs -- so the RAW export is the only
    // spec form this chain can use): the client starts from the spec's
    // genesis and must verify its way to the chain's current finalized head
    // -- via smoldot's network-level GRANDPA warp sync once the peers'
    // announced head is >= 32 blocks ahead (the fast path a long-running
    // chain gets for free), via block-by-block sync on a fresh chain. The
    // operator source (ADR-044 §1 source 2, over the testnet's loopback RPC)
    // supplies the reference head and the genesis cross-check (design §2.1):
    // its construction binds the genesis block hash from the chain itself.
    let mut reference_head: Option<u64> = None;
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
            operator.signing_genesis_hash().await.is_ok(),
            "the operator source must bind the genesis block hash from the chain"
        );
        let rpc_head = operator
            .finalized_head()
            .await
            .expect("operator finalized head");
        tracing::info!(
            number = rpc_head.number,
            "testnet finalized head (reference)"
        );
        reference_head = Some(rpc_head.number);
    } else {
        tracing::info!(
            "{RPC_ENV} not set: no reference head -- waiting for the light client \
             to advance past genesis only"
        );
    }

    let head = tokio::time::timeout(
        SYNC_TIMEOUT,
        wait_for_caught_up_head(&source, reference_head, SYNC_TIMEOUT),
    )
    .await
    .expect(
        "light-client sync timed out -- is the testnet running, producing AND finalizing blocks?",
    )
    .expect("the light client never caught up with the chain's finalized head");
    tracing::info!(
        number = head.number,
        hash = %hex::encode(head.hash),
        "light client caught up with the finalized head"
    );
    if let Some(reference) = reference_head {
        let drift = head.number.abs_diff(reference);
        assert!(
            drift <= CAUGHT_UP_TOLERANCE,
            "the two sources disagree on the finalized head by {drift} blocks -- \
             they are not on the same chain"
        );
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
    // Wait for the second client to catch up too (it shares the boot peers
    // and starts from the same genesis).
    tokio::time::timeout(
        SYNC_TIMEOUT,
        wait_for_caught_up_head(&matching, reference_head, SYNC_TIMEOUT),
    )
    .await
    .expect("second client sync timed out")
    .expect("second client caught up with the finalized head");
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
        wait_for_caught_up_head(&mismatched, reference_head, SYNC_TIMEOUT),
    )
    .await
    .expect("third client sync timed out")
    .expect("third client caught up with the finalized head");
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
    //    within MaxFinalityLag -- the lag numbers are reported for the PR
    //    record and the block-count lag is asserted within the bound. (The
    //    composed readiness gate on a healthy testnet is asserted in step 3
    //    via the correctly-configured client; this client carries the
    //    u32::MAX placeholder expectation, so its readiness would -- and
    //    must -- refuse on the version gate.)
    let lag = source.lag_status().await.expect("lag status");
    tracing::info!(
        finalized = lag.finalized.number,
        announced = ?lag.announced.map(|h| h.number),
        stale = ?lag.finalized_head_stale,
        "live lag status"
    );
    if let Some(announced) = lag.announced {
        let lag_blocks = announced.number.saturating_sub(lag.finalized.number);
        assert!(
            lag_blocks <= settings.max_finality_lag,
            "a healthy testnet must stay within MaxFinalityLag: lag {lag_blocks} > {}",
            settings.max_finality_lag
        );
    }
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

    // Connect the hostile client. The gate values here are deliberately
    // permissive: the placeholder version expectation makes the version gate
    // refuse ANY head this client could somehow produce -- the point of this
    // test is that the client REFUSES, never that one specific gate fires.
    let source = LightClientSource::connect_with_gates(
        hostile_spec,
        ExpectedRuntimeVersion {
            spec_version: u32::MAX,
            transaction_version: u32::MAX,
        },
        20,
        Duration::from_secs(5),
    )
    .await
    .expect("light client connects even with a hostile boot peer");

    // The contract (ADR-044 required test 1, Agent level): a peer that
    // cannot serve verified finality data yields EXPLICIT REFUSALS -- never
    // a fabricated head, never action on the peer's word, never an unbounded
    // hang. What actually fires for a peer-less client (diagnosed against
    // the live testnet): smoldot's `chain_getFinalizedHead` waits for peer
    // finality data that can never come, so every read -- including the ones
    // inside `readiness` -- refuses with the bounded RPC timeout (design
    // §3.4: "a verification that cannot complete ... is a refusal, never a
    // pass"). The FinalityStalled mechanism needs an OBSERVABLE frozen
    // finalized head; a peer-less client cannot observe one, so it cannot
    // fire here -- the mid-stream scenario (synced, then peers go bad ->
    // frozen head -> staleness refusal) is named follow-up work, and the
    // staleness mechanism itself is unit-tested in verifier.rs.
    //
    // The bound (HOSTILE_READINESS_BOUND) exceeds RPC_TIMEOUT so the inner
    // bounded refusal fires first: the assertion is "refused, bounded", not
    // "hit the outer bound".
    let readiness = tokio::time::timeout(HOSTILE_READINESS_BOUND, source.readiness()).await;
    match readiness {
        Err(_elapsed) => panic!(
            "readiness did not refuse within the bound -- an unbounded hang \
             is a contract violation (design §3.4)"
        ),
        Ok(Ok(())) => panic!(
            "a client with no valid peer PASSED the readiness gate -- it must \
             refuse, never act on a hostile peer's word"
        ),
        Ok(Err(error)) => {
            tracing::info!(%error, "hostile peer yielded an explicit refusal");
            // The refusal must be an explicit chain-level one (the bounded
            // RPC timeout for a peer-less client, or a named gate refusal if
            // reads ever answer) -- never a pass, never a panic.
            assert!(
                matches!(
                    error,
                    ChainError::Timeout
                        | ChainError::Rpc(_)
                        | ChainError::NotSynced(_)
                        | ChainError::Readiness(_)
                        | ChainError::MalformedResponse(_)
                        | ChainError::Decode(_)
                ),
                "the refusal must be an explicit chain-level refusal, got {error:?}"
            );
        }
    }
}
