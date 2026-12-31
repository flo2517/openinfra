//! `agent-chain` -- the Provider Agent's chain access layer.
//!
//! Issue #228 Phase A (ADR-044): the [`ChainVerifier`] seam (verifier.rs)
//! with its two ADR-044 §1-allowed transports -- the embedded smoldot-light
//! client (source_light.rs, the default, the only source that verifies
//! GRANDPA finality itself) and the operator's own full node
//! (source_operator.rs, fenced to loopback/local sockets) -- plus the
//! hand-rolled SCALE codec and storage-key derivations (codec.rs),
//! cross-checked against the Go bridge's encoders, and the
//! provider-signed confirmation flow (submit.rs: single-flight queue,
//! nonce, submission through the configured source's channel, finality
//! wait, restart rescan).
//!
//! Slice 1 (merged #273) shipped the seam with `chain_mode = off` as the
//! only mode. Slice 2 (this crate's `submit` module + agent-api's deploy
//! path) wires `chain_mode = verify`: the four pre-deploy checks and the
//! confirmation flow run against this seam. Phase B (issue #228, this
//! crate's `pull` + `abandon` modules) wires `chain_mode = pull`: the
//! watcher discovers the leases naming this Agent at the verified finalized
//! head (the storage-equivalent of ADR-044 §4's event watch), dedupes
//! push+pull on `lease_id` (one deployment), and fails closed on undeliverable
//! on-chain-scheduled leases by reusing the permissionless
//! `abandon_unstarted_lease` release path (ADR-044 §2's write-set row 2,
//! open question 4 resolved as "reuse after timeout only"). `chain_mode =
//! off` still builds nothing and changes nothing (ADR-044 §8's release-N
//! posture).
//!
//! Licence note (ADR-044 Status-section licence amendment, J11): smoldot and
//! smoldot-light are `GPL-3.0-or-later WITH Classpath-exception-2.0`, accepted
//! by the repository owner as unmodified, pinned crates.io dependencies. The
//! Classpath exception keeps this crate's own code under its own licence when
//! linked. Any distributed Agent binary must ship the GPL-3.0 text with the
//! exception and name the exact smoldot/smoldot-light versions (GPL-3.0 §6) --
//! that distribution obligation is recorded against the Agent's packaging, not
//! this crate's code.

pub mod abandon;
pub mod activate;
pub mod bond;
pub mod callerauth_leases;
pub mod chain_records;
pub mod challenge_answer;
pub mod closing;
pub mod codec;
pub mod delivery;
pub mod eclipse;
pub mod encryption;
pub mod epoch_reader;
pub mod fee_reserve;
pub mod finalized_cache;
pub mod gateway_registry;
pub mod granted_store;
pub mod hybridkem;
pub mod image_layers_part;
pub mod ingress_slots;
pub mod ingress_status;
pub mod ingress_wiring;
pub mod key_change_period;
pub mod key_change_store;
pub mod log_grant_part;
pub mod log_session;
pub mod mesh_chain;
pub mod mesh_exchange;
pub mod metering;
pub mod observation_chain;
pub mod observation_head;
pub mod observation_pipeline;
pub mod observation_positions;
pub mod observation_seal;
pub mod offer;
pub mod order_channel;
pub mod partial;
pub mod payout;
pub mod peer_mailbox;
pub mod peer_record;
pub mod previous_keys;
pub mod provided_leases;
pub mod published_ports;
pub mod pull;
pub mod register;
pub mod relay_link;
pub mod relay_opening;
pub mod relay_wire;
pub mod return_channel;
pub mod rotation;
pub mod secret_opener;
pub mod secret_round;
pub mod source_light;
pub mod source_operator;
pub mod ss58;
pub mod storage_directory;
pub mod storage_duty;
pub mod storage_mailboxes;
pub mod storage_node_key;
pub mod submit;
pub mod terms;
#[cfg(test)]
pub(crate) mod testutil;
pub mod verifier;

use std::sync::Arc;

use agent_core::ChainSettings;
use sha2::Digest;

pub use verifier::{ChainError, ChainVerifier, FinalizedHead, LagStatus, RuntimeVersionInfo};

/// ADR-048 §3 (docs/adr/048-no-nist-p256.md): the chain transports the Agent
/// may dial are TCP and WebSocket with Noise. libp2p's QUIC and WebRTC
/// transports authenticate with ECDSA P-256 certificates -- a NIST curve
/// ADR-048 §1 prohibits -- so a boot-node multiaddr carrying any `/quic*` or
/// `/webrtc*` protocol is never dialled: it is dropped at chain-spec load
/// (with a warning), and a spec whose boot list would be emptied by that
/// filter is refused outright (fail-closed: an Agent with no reachable
/// ADR-048-compliant peer must not silently start with none).
///
/// Required test: docs/228-phase-a-design.md §6/§7.2 ("a chain spec whose
/// boot-node list carries a `/webrtc-direct` or `/quic-v1` multiaddr is
/// ignored or refused at config load").
pub fn multiaddr_is_adr048_compliant(multiaddr: &str) -> bool {
    // Multiaddr protocol names are lowercase and appear as "/name" or
    // "/name/code" segments; a substring match on the transport names is
    // deliberately broad (covers /quic-v1, future /quic-v2, /webrtc,
    // /webrtc-direct, /certhash variants) -- over-filtering a legitimate
    // TCP/WS multiaddr is impossible because neither "quic" nor "webrtc"
    // appears in any TCP/WebSockets/DNS/IP/p2p protocol name.
    let lowered = multiaddr.to_ascii_lowercase();
    !(lowered.contains("/quic") || lowered.contains("/webrtc"))
}

/// The chain spec the Agent connects with: the exported `openinfra-local`
/// (or production) spec JSON, loaded and validated at config load.
///
/// Genesis binding (docs/228-phase-a-design.md §2.1 "chain spec management",
/// §7.2): the spec's `genesis.stateRootHash` is parsed here and exposed via
/// [`ChainSpecDocument::state_root_hash`] -- the value smoldot verifies the
/// synced chain against (the spec-level binding; smoldot will not sync a
/// chain whose genesis differs from the spec it was given). Slice 2's
/// extrinsic signing binds the genesis BLOCK hash instead (ADR-044 §7) -- a
/// different value the sources bind themselves: the operator-node source
/// reads it at construction (`chain_getBlockHash(0)`, fail-closed), the light
/// source reads it post-sync. The integration test exercises both bindings,
/// so a spec from another network can never become this Agent's trust anchor
/// undetected.
#[derive(Debug, Clone)]
pub struct ChainSpecDocument {
    /// The spec's `chainType` is `Development` or `Local`: a test network.
    pub development: bool,
    /// The spec's `name` field (e.g. "OpenInfra Local Testnet").
    pub name: String,
    /// The spec's `id` field (e.g. "openinfra-local").
    pub id: String,
    /// The spec's `genesis.stateRootHash`, when the export carries one. The
    /// node's current `export-chain-spec --raw` emits `genesis.raw` WITHOUT
    /// a precomputed hash (the legacy `build-spec --raw` emitted
    /// `genesis.hash`); smoldot computes the genesis state root from
    /// `genesis.raw` itself, so a missing value is not an error --
    /// `deployments/scripts/export-agent-chain-spec.sh --rpc-endpoint`
    /// injects it from a running node's `chain_getHeader(0).stateRoot`.
    ///
    /// NOTE this is the state ROOT, not the genesis BLOCK hash: slice 2's
    /// extrinsic signing binds the block hash (`chain_getBlockHash(0)`), a
    /// different value the sources bind themselves (the operator source at
    /// construction; the light source post-sync). The state root is what
    /// smoldot verifies the synced chain against -- the spec-level binding.
    state_root_hash: Option<[u8; 32]>,
    /// The boot-node multiaddrs as they appear in the source spec (before
    /// ADR-048 filtering) -- kept for logging/diagnostics only.
    original_boot_nodes: Vec<String>,
    /// The sanitized spec JSON handed to smoldot: identical to the loaded
    /// document except `bootNodes` carries only ADR-048 §3-compliant
    /// (TCP/WebSocket + Noise) multiaddrs.
    sanitized_json: String,
    /// See [`ChainSpecDocument::genesis_sha256`].
    genesis_sha256: [u8; 32],
    /// The `endpointMailboxes` property, unchecked (ADR-013 Amendment 2).
    endpoint_mailboxes: Option<serde_json::Value>,
}

/// The chain spec file the operator configured, whichever source is used, or `None`
/// when none is. A pinned `chain_spec_sha256` must match here too.
pub fn configured_chain_spec(
    settings: &ChainSettings,
) -> Result<Option<ChainSpecDocument>, ChainError> {
    if settings.chain_spec_path.as_os_str().is_empty() {
        return Ok(None);
    }
    let contents = std::fs::read_to_string(&settings.chain_spec_path).map_err(|error| {
        ChainError::ChainSpec(format!(
            "read chain spec {}: {error}",
            settings.chain_spec_path.display()
        ))
    })?;
    if let Some(pin) = settings.chain_spec_sha256.as_deref() {
        if !eclipse::pin_matches(&eclipse::spec_sha256_hex(contents.as_bytes()), pin) {
            return Err(ChainError::ChainSpec(
                "the chain spec does not match the pinned chain_spec_sha256".into(),
            ));
        }
    }
    ChainSpecDocument::parse(&contents).map(Some)
}

impl ChainSpecDocument {
    /// Loads and validates a chain spec from a JSON file (the
    /// `chain_spec_path` config field).
    pub fn load(path: &std::path::Path) -> Result<Self, ChainError> {
        let contents = std::fs::read_to_string(path).map_err(|error| {
            ChainError::ChainSpec(format!("read chain spec {}: {error}", path.display()))
        })?;
        Self::parse(&contents)
    }

    /// Parses and validates chain spec JSON. Refuses (fail-closed) a spec
    /// that: is not valid JSON; lacks `name`/`id`; carries a `genesis` with
    /// neither `stateRootHash` nor `raw`; has a `genesis.stateRootHash` that
    /// is not 32 bytes of hex; or whose entire boot-node list would be
    /// removed by the ADR-048 §3 filter.
    pub fn parse(spec_json: &str) -> Result<Self, ChainError> {
        let mut value: serde_json::Value = serde_json::from_str(spec_json).map_err(|error| {
            ChainError::ChainSpec(format!("chain spec is not valid JSON: {error}"))
        })?;

        let name = value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ChainError::ChainSpec("chain spec has no \"name\"".into()))?
            .to_string();
        let id = value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ChainError::ChainSpec("chain spec has no \"id\"".into()))?
            .to_string();

        // genesis.stateRootHash is OPTIONAL: the node's current
        // `export-chain-spec --raw` emits `genesis.raw` without it (smoldot
        // computes the state root itself); a present value must still be a
        // valid 32-byte hex -- a malformed one is refused, never ignored.
        let state_root_hash = match value
            .get("genesis")
            .and_then(|genesis| genesis.get("stateRootHash"))
        {
            None | Some(serde_json::Value::Null) => None,
            Some(hash) => {
                let state_root_hex = hash.as_str().ok_or_else(|| {
                    ChainError::ChainSpec("chain spec genesis.stateRootHash is not a string".into())
                })?;
                Some(parse_hash32(state_root_hex).map_err(|error| {
                    ChainError::ChainSpec(format!("chain spec genesis.stateRootHash: {error}"))
                })?)
            }
        };
        if state_root_hash.is_none()
            && value
                .get("genesis")
                .and_then(|genesis| genesis.get("raw"))
                .is_none()
        {
            return Err(ChainError::ChainSpec(
                "chain spec has neither genesis.stateRootHash nor genesis.raw (raw export required)"
                    .into(),
            ));
        }

        // ADR-048 §3: filter the boot-node list. smoldot dials exactly what
        // the spec's bootNodes say, so the filter is applied to the JSON
        // itself (the sanitized copy), not merely reported.
        let original_boot_nodes: Vec<String> = value
            .get("bootNodes")
            .and_then(serde_json::Value::as_array)
            .map(|nodes| {
                nodes
                    .iter()
                    .filter_map(|node| node.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let kept: Vec<String> = original_boot_nodes
            .iter()
            .filter(|node| multiaddr_is_adr048_compliant(node))
            .cloned()
            .collect();
        for dropped in original_boot_nodes
            .iter()
            .filter(|node| !multiaddr_is_adr048_compliant(node))
        {
            tracing::warn!(
                multiaddr = %dropped,
                "chain spec boot node dropped: QUIC/WebRTC transports use P-256 \
                 certificates, prohibited by ADR-048 §3 (TCP/WebSocket + Noise only)"
            );
        }
        if !original_boot_nodes.is_empty() && kept.is_empty() {
            return Err(ChainError::ChainSpec(format!(
                "chain spec \"{id}\" has no ADR-048 §3-compliant boot node: every boot \
                 multiaddr uses a prohibited QUIC/WebRTC transport"
            )));
        }
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "bootNodes".to_string(),
                serde_json::Value::Array(
                    kept.iter()
                        .map(|node| serde_json::Value::String(node.clone()))
                        .collect(),
                ),
            );
        }
        let genesis_sha256 = sha2::Sha256::digest(
            serde_json::to_vec(&serde_json::json!([id, value.get("genesis")]))
                .map_err(|error| ChainError::ChainSpec(format!("re-serialize genesis: {error}")))?,
        )
        .into();
        let endpoint_mailboxes = value
            .get("properties")
            .and_then(|properties| properties.get("endpointMailboxes"))
            .cloned();
        let sanitized_json = serde_json::to_string(&value)
            .map_err(|error| ChainError::ChainSpec(format!("re-serialize chain spec: {error}")))?;

        let development = matches!(
            value.get("chainType").and_then(serde_json::Value::as_str),
            Some("Development" | "Local")
        );
        Ok(Self {
            development,
            name,
            id,
            state_root_hash,
            original_boot_nodes,
            sanitized_json,
            genesis_sha256,
            endpoint_mailboxes,
        })
    }

    /// SHA-256 over the spec's `id` and `genesis`: which chain the file describes.
    /// Known before any sync, and unchanged when only the properties or the boot
    /// nodes change. It is not the genesis block hash.
    pub fn genesis_sha256(&self) -> [u8; 32] {
        self.genesis_sha256
    }

    /// The network's published mailbox list, as written. The caller checks it.
    pub fn endpoint_mailboxes(&self) -> Option<&serde_json::Value> {
        self.endpoint_mailboxes.as_ref()
    }

    /// The spec's genesis state root when the export carries one (see the
    /// field's doc for the state-root-vs-block-hash distinction and how the
    /// script injects it).
    pub fn state_root_hash(&self) -> Option<[u8; 32]> {
        self.state_root_hash
    }

    /// The spec JSON with ADR-048 §3-filtered boot nodes -- what the light
    /// client is configured with.
    pub fn sanitized_spec_json(&self) -> &str {
        &self.sanitized_json
    }

    /// Boot nodes as loaded, before filtering (diagnostics/logging).
    pub fn original_boot_nodes(&self) -> &[String] {
        &self.original_boot_nodes
    }
}

/// Parses a `0x`-prefixed (or bare) 32-byte hex hash.
fn parse_hash32(hex_value: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_value.strip_prefix("0x").unwrap_or(hex_value);
    let bytes = hex::decode(trimmed).map_err(|error| format!("not hex: {error}"))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("expected 32 bytes, got {}", bytes.len()))
}

/// Builds the [`ChainVerifier`] this Agent's config selects (design §3.5's
/// dependency direction: agent-cli constructs, agent-chain implements).
///
/// - `chain_mode = off` (the default): `Ok(None)` -- no chain connection, no
///   behaviour change (ADR-044 §8's release-N posture; the deploy path's
///   `chain`/`confirmations` stay `None`, today's behaviour exactly).
/// - `chain_mode = verify`: the configured source is constructed and its
///   config validated end-to-end (chain spec parsed and ADR-048-filtered, or
///   the operator endpoint fenced); agent-cli pairs it with the
///   confirmation submitter and injects both into the deploy path, which
///   runs the four pre-deploy checks (ADR-044 §3) against it.
/// - `chain_mode = pull` (Phase B, ADR-044 §4): the SAME verifier as
///   `verify` -- pull is verify's checks and confirmations PLUS the watch
///   loop and the fail-closed abandon path, which agent-cli adds on top
///   (`pull::PullWatcher` + `abandon::AbandonSubmitter`, both built from
///   this verifier). The mode difference lives in agent-cli's wiring and in
///   the deploy handler's disconnect gate (ADR-044 §5: pull drops the
///   Control Plane gate for new work -- the chain is the anchor), never in
///   the verifier's construction.
pub async fn build_verifier(
    settings: &ChainSettings,
) -> Result<Option<Arc<dyn ChainVerifier>>, ChainError> {
    match settings.chain_mode {
        agent_core::ChainMode::Off => Ok(None),
        agent_core::ChainMode::Verify | agent_core::ChainMode::Pull => {
            Ok(Some(build_source_verifier(settings, None).await?))
        }
    }
}

/// Builds the configured source's [`ChainVerifier`] regardless of
/// `chain_mode` -- the one-shot entry point ADR-044 Amendment 1 rule 3 names
/// for `agent-cli bond` (any mode, `off` included) and for the join flow's
/// bond retry (rule 4).
///
/// The `off` promise is untouched by this: the DAEMON's chain machinery
/// still goes through [`build_verifier`], which builds nothing in `off` mode
/// (required test 9 / ADR-044 §8's release-N posture). This function is
/// called by the operator's explicit one-shot commands, and by a daemon that
/// starts in `off` for one thing: to withdraw the offer left on the chain
/// ([`offer::withdraw_left_offer`], ADR-044 Amendment 8). It fails closed on any
/// source the mode-gated path would have refused (an unconfigured or remote
/// source is a loud config error here too).
pub async fn build_verifier_any_mode(
    settings: &ChainSettings,
) -> Result<Arc<dyn ChainVerifier>, ChainError> {
    // A one-shot command may rebuild the light client once, then fails with
    // a named message (the daemon rebuilds as often as a wedge needs).
    build_source_verifier(settings, Some(1)).await
}

/// The source construction shared by [`build_verifier`] (mode-gated) and
/// [`build_verifier_any_mode`] (one-shots): identical validation and gates
/// for both callers -- only the mode decision differs.
async fn build_source_verifier(
    settings: &ChainSettings,
    rebuild_budget: Option<u32>,
) -> Result<Arc<dyn ChainVerifier>, ChainError> {
    match settings.source {
        agent_core::ChainSource::LightClient => {
            // ADR-044 Amendment 5: the pin is checked against the file's exact
            // bytes before the spec is trusted; a mismatch refuses the source.
            let spec_bytes = std::fs::read(&settings.chain_spec_path).map_err(|error| {
                ChainError::ChainSpec(format!("read chain spec for the pin check: {error}"))
            })?;
            let digest = eclipse::spec_sha256_hex(&spec_bytes);
            let pinned = match settings.chain_spec_sha256.as_deref() {
                Some(pin) if !eclipse::pin_matches(&digest, pin) => {
                    return Err(ChainError::ChainSpec(format!(
                        "chain spec sha256 {digest} does not match the pinned chain_spec_sha256 \
                         (ADR-044 Amendment 5): refusing to start the light-client source"
                    )));
                }
                Some(_) => true,
                None => false,
            };
            let spec = ChainSpecDocument::load(&settings.chain_spec_path)?;
            tracing::info!(
                chain = %spec.name,
                id = %spec.id,
                boot_nodes = spec.original_boot_nodes().len(),
                "loaded chain spec for the light-client source"
            );
            let compliant_boot_nodes: Vec<String> = spec
                .original_boot_nodes()
                .iter()
                .filter(|node| multiaddr_is_adr048_compliant(node))
                .cloned()
                .collect();
            let guard = eclipse::EclipseGuard {
                boot_peers: eclipse::distinct_boot_peers(&compliant_boot_nodes),
                minimum: settings.min_boot_peers,
                pinned,
                refuse: settings.eclipse_enforcement == agent_core::EclipseEnforcement::Refuse,
            };
            if guard.below_minimum() {
                tracing::warn!(
                    boot_peers = guard.boot_peers,
                    minimum = guard.minimum,
                    pinned = guard.pinned,
                    enforcement = ?settings.eclipse_enforcement,
                    "ECLIPSE_RISK: the light client is below the eclipse rule (ADR-044 Amendment 5): \
                     fewer distinct boot peers than min_boot_peers, or no chain_spec_sha256 pin. \
                     Under enforcement=warn new work is still taken; under refuse it is refused"
                );
            }
            // R2 (PR #273 review): the gate values come from the
            // CONFIGURED settings -- never from the DEFAULT_*
            // constants. The bare `connect()` convenience that
            // hard-coded the defaults was removed for exactly this
            // reason: an operator who configures max_finality_lag=50
            // or custom expected versions must get them on the
            // default source, not the defaults (verifier.rs's
            // config-driven contract).
            let (expected, max_finality_lag, max_finality_stale) =
                source_light::LightClientSource::gates_from_settings(settings);
            Ok(Arc::new(
                source_light::LightClientSource::connect_with_policy(
                    spec,
                    expected,
                    max_finality_lag,
                    max_finality_stale,
                    rebuild_budget,
                )
                .await
                .map_err(|error| ChainError::Source(format!("light client: {error}")))?
                .with_eclipse_guard(guard),
            ))
        }
        agent_core::ChainSource::OperatorNode => Ok(Arc::new(
            source_operator::OperatorNodeSource::connect(settings).await?,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec_json(boot_nodes: Vec<&str>) -> String {
        serde_json::json!({
            "name": "OpenInfra Local Testnet",
            "id": "openinfra-local",
            "genesis": { "stateRootHash": format!("0x{}", "ab".repeat(32)) },
            "bootNodes": boot_nodes,
        })
        .to_string()
    }

    /// The saved validator list is bound to `genesis_sha256` (ADR-013 Amendment 2): a
    /// new mailbox list or boot node must not change it, another chain must.
    #[test]
    fn the_genesis_digest_ignores_the_properties_and_the_boot_nodes() {
        let base: serde_json::Value = serde_json::from_str(&spec_json(vec![])).unwrap();
        let digest = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut spec = base.clone();
            change(&mut spec);
            ChainSpecDocument::parse(&spec.to_string())
                .unwrap()
                .genesis_sha256()
        };
        let original = digest(&|_| {});
        assert_eq!(
            original,
            digest(&|spec| {
                spec["properties"] = serde_json::json!({"endpointMailboxes": [1]});
                spec["bootNodes"] = serde_json::json!(["/ip4/192.0.2.1/tcp/30333"]);
            })
        );
        assert_ne!(
            original,
            digest(&|spec| spec["genesis"]["stateRootHash"] = "cd".repeat(32).into())
        );
        assert_ne!(original, digest(&|spec| spec["id"] = "other".into()));
    }

    #[test]
    fn the_configured_spec_gives_the_mailbox_list_and_obeys_the_pin() {
        let file = std::env::temp_dir().join(format!("mailbox-spec-{}", std::process::id()));
        let mut spec: serde_json::Value = serde_json::from_str(&spec_json(vec![])).unwrap();
        spec["properties"] = serde_json::json!({"endpointMailboxes": ["entry"]});
        std::fs::write(&file, spec.to_string()).unwrap();
        let mut settings = ChainSettings::default();
        assert!(configured_chain_spec(&settings).unwrap().is_none());
        settings.chain_spec_path = file.clone();
        let list = configured_chain_spec(&settings).unwrap().unwrap();
        assert_eq!(
            list.endpoint_mailboxes(),
            Some(&serde_json::json!(["entry"]))
        );
        settings.chain_spec_sha256 = Some("00".repeat(32));
        assert!(configured_chain_spec(&settings).is_err());
        std::fs::remove_file(&file).unwrap();
        assert!(configured_chain_spec(&settings).is_err());
    }

    #[test]
    fn adr048_multiaddr_filter_keeps_tcp_and_websocket_drops_quic_and_webrtc() {
        // The transports ADR-048 §3 allows.
        assert!(multiaddr_is_adr048_compliant(
            "/dns4/alice/tcp/30333/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp"
        ));
        assert!(multiaddr_is_adr048_compliant(
            "/ip4/127.0.0.1/tcp/9944/ws/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp"
        ));
        assert!(multiaddr_is_adr048_compliant(
            "/ip6/::1/tcp/30333/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp"
        ));
        // The transports ADR-048 §3 refuses (P-256 certificate auth).
        assert!(!multiaddr_is_adr048_compliant(
            "/ip4/1.2.3.4/udp/1234/quic-v1/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp"
        ));
        assert!(!multiaddr_is_adr048_compliant(
            "/ip4/1.2.3.4/udp/1234/quic-v1/webtransport/certhash/uEiD/p2p/12D3KooW"
        ));
        assert!(!multiaddr_is_adr048_compliant(
            "/ip4/1.2.3.4/tcp/443/webrtc-direct/p2p/12D3KooW"
        ));
        assert!(!multiaddr_is_adr048_compliant(
            "/ip4/1.2.3.4/udp/1234/webrtc/p2p/12D3KooW"
        ));
    }

    #[test]
    fn chain_spec_with_webrtc_boot_node_is_dropped_and_survivors_kept() {
        let spec = ChainSpecDocument::parse(&spec_json(vec![
            "/dns4/alice/tcp/30333/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp",
            "/ip4/1.2.3.4/udp/1234/quic-v1/p2p/12D3KooWRejected",
            "/ip4/1.2.3.5/tcp/443/webrtc-direct/p2p/12D3KooWRejected",
        ]))
        .expect("spec with one compliant boot node must load");
        assert_eq!(spec.original_boot_nodes().len(), 3);
        let sanitized: serde_json::Value =
            serde_json::from_str(spec.sanitized_spec_json()).unwrap();
        let kept = sanitized["bootNodes"].as_array().unwrap();
        assert_eq!(kept.len(), 1, "only the TCP multiaddr survives: {kept:?}");
        assert!(kept[0].as_str().unwrap().contains("/tcp/30333"));
    }

    #[test]
    fn chain_spec_whose_boot_list_is_all_prohibited_is_refused() {
        let error = ChainSpecDocument::parse(&spec_json(vec![
            "/ip4/1.2.3.4/udp/1234/quic-v1/p2p/12D3KooWRejected",
            "/ip4/1.2.3.5/tcp/443/webrtc-direct/p2p/12D3KooWRejected",
        ]))
        .expect_err("a spec with no compliant boot node must be refused");
        assert!(
            error.to_string().contains("ADR-048"),
            "refusal must name the rule: {error}"
        );
    }

    #[test]
    fn chain_spec_without_boot_nodes_loads() {
        // An empty boot list is not an ADR-048 violation (the spec may rely
        // on reserved peers added at runtime); only a list that the filter
        // EMPTIES is refused.
        let spec = ChainSpecDocument::parse(&spec_json(vec![])).expect("empty boot list must load");
        assert!(spec.original_boot_nodes().is_empty());
    }

    #[test]
    fn state_root_hash_is_parsed_and_bound() {
        let spec = ChainSpecDocument::parse(&spec_json(vec![])).expect("load");
        assert_eq!(spec.state_root_hash(), Some([0xabu8; 32]));
        assert_eq!(spec.name, "OpenInfra Local Testnet");
        assert_eq!(spec.id, "openinfra-local");
    }

    #[test]
    fn raw_genesis_without_a_precomputed_hash_is_accepted() {
        // The node's current `export-chain-spec --raw` emits genesis.raw with
        // no precomputed stateRootHash (smoldot computes the state root
        // itself): accepted, state_root_hash() = None.
        let spec = ChainSpecDocument::parse(
            r#"{"name":"x","id":"openinfra-local","genesis":{"raw":{"top":{}}},"bootNodes":[]}"#,
        )
        .expect("raw genesis without hash must load");
        assert_eq!(spec.state_root_hash(), None);
    }

    #[test]
    fn genesis_with_neither_hash_nor_raw_is_refused() {
        assert!(ChainSpecDocument::parse(r#"{"name":"x","id":"y","genesis":{}}"#).is_err());
        assert!(ChainSpecDocument::parse(r#"{"name":"x","id":"y"}"#).is_err());
    }

    #[test]
    fn malformed_chain_specs_are_refused() {
        assert!(ChainSpecDocument::parse("not json").is_err());
        assert!(ChainSpecDocument::parse(r#"{"name":"x","id":"y"}"#).is_err()); // no genesis
        assert!(ChainSpecDocument::parse(
            r#"{"name":"x","id":"y","genesis":{"hash":"0x00"},"bootNodes":[]}"#
        )
        .is_err()); // genesis hash not 32 bytes
    }

    // --- build_verifier mode handling (design §3.5, ADR-044 §8) ------------

    #[tokio::test]
    async fn build_verifier_off_builds_nothing_and_changes_nothing() {
        // The default config: no chain connection, no behaviour change --
        // slice 1's guarantee (design §7.2's boundary).
        let settings = ChainSettings::default();
        assert_eq!(settings.chain_mode, agent_core::ChainMode::Off);
        let verifier = build_verifier(&settings).await.expect("off must not fail");
        assert!(verifier.is_none());
    }

    #[tokio::test]
    async fn build_verifier_pull_builds_the_same_verifier_as_verify() {
        // Phase B (issue #228, ADR-044 §4): `pull` is no longer refused --
        // it builds the SAME verifier as `verify` (the mode difference lives
        // in agent-cli's wiring: the watcher + the abandon submitter, and in
        // the deploy handler's disconnect gate per ADR-044 §5). Proven here
        // with the R2 test's fake loopback operator node: pull + a reachable
        // source constructs a working verifier, with the configured gates.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let genesis_hex = format!("0x{}", "cd".repeat(32));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake operator node");
        let addr = listener.local_addr().expect("fake operator node addr");
        let response_genesis = genesis_hex.clone();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8192];
            let read = socket.read(&mut buf).await.expect("read request");
            let request = String::from_utf8_lossy(&buf[..read]).to_string();
            assert!(
                request.contains("chain_getBlockHash"),
                "construction must bind the genesis: {request}"
            );
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{response_genesis}"}}"#);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
            socket.shutdown().await.ok();
        });

        let settings = ChainSettings {
            chain_mode: agent_core::ChainMode::Pull,
            source: agent_core::ChainSource::OperatorNode,
            operator_node_endpoint: format!("http://{addr}"),
            ..ChainSettings::default()
        };
        let verifier = build_verifier(&settings)
            .await
            .expect("pull must build, not refuse")
            .expect("chain_mode=pull builds a verifier");
        assert_eq!(verifier.source_name(), "operator_node");
        assert_eq!(
            verifier.signing_genesis_hash().await.ok(),
            Some([0xcdu8; 32]),
            "the genesis binding must come from the chain, not the config"
        );
    }

    #[tokio::test]
    async fn the_operator_source_reads_block_zero_again_when_asked() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake operator node");
        let addr = listener.local_addr().expect("fake operator node addr");
        // The node is wiped and started on a new chain after the first answer.
        tokio::spawn(async move {
            for byte in ["cd", "ef"] {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 8192];
                let _ = socket.read(&mut buf).await.expect("read request");
                let body = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                    byte.repeat(32)
                );
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket
                    .write_all(response.as_bytes())
                    .await
                    .expect("write response");
                socket.shutdown().await.ok();
            }
        });

        let settings = ChainSettings {
            chain_mode: agent_core::ChainMode::Verify,
            source: agent_core::ChainSource::OperatorNode,
            operator_node_endpoint: format!("http://{addr}"),
            ..ChainSettings::default()
        };
        let verifier = build_verifier(&settings)
            .await
            .expect("build")
            .expect("a verifier");
        assert_eq!(
            verifier.current_genesis_hash().await.ok(),
            Some([0xefu8; 32])
        );
        // Signatures stay bound to the chain of the start.
        assert_eq!(
            verifier.signing_genesis_hash().await.ok(),
            Some([0xcdu8; 32])
        );
    }

    #[tokio::test]
    async fn build_verifier_light_client_without_a_spec_path_fails_closed() {
        // verify + light_client but no configured spec: a config error,
        // refused at construction -- never a silent no-op verifier.
        let settings = ChainSettings {
            chain_mode: agent_core::ChainMode::Verify,
            source: agent_core::ChainSource::LightClient,
            ..ChainSettings::default()
        };
        let result = build_verifier(&settings).await;
        assert!(result.is_err(), "a missing chain spec must be refused");
        if let Err(error) = result {
            assert!(
                matches!(error, ChainError::ChainSpec(_)),
                "refusal must name the chain spec problem, got {error}"
            );
        }
    }

    #[tokio::test]
    async fn build_verifier_operator_node_refuses_remote_endpoints() {
        // verify + operator_node with a remote endpoint: the ADR-044 §1
        // fencing fires at construction (config-load time), never at runtime.
        let settings = ChainSettings {
            chain_mode: agent_core::ChainMode::Verify,
            source: agent_core::ChainSource::OperatorNode,
            operator_node_endpoint: "http://192.0.2.10:9944".to_string(),
            ..ChainSettings::default()
        };
        let result = build_verifier(&settings).await;
        assert!(
            result.is_err(),
            "a remote operator endpoint must be refused"
        );
        if let Err(error) = result {
            assert!(
                matches!(error, ChainError::EndpointRefused(_)),
                "refusal must be the endpoint fencing, got {error}"
            );
        }
    }

    // --- R2 (PR #273 review): configured gates reach the constructed source

    #[test]
    fn gates_from_settings_extracts_the_configured_values() {
        // The light-client source's lag gates come from the CONFIGURED
        // settings, never from the DEFAULT_* constants: a non-default config
        // must surface non-default gates. (R2's root cause was a convenience
        // constructor that hard-coded the defaults; it is gone, and this
        // pins the extraction contract.) The expected runtime versions are
        // the exception since issue #276 item 1: they are build constants
        // (an encoding contract), NOT config -- no ChainSettings field can
        // move them anymore.
        let settings = ChainSettings {
            max_finality_lag: 5,
            max_finality_stale_secs: 7,
            ..ChainSettings::default()
        };
        let (expected, max_finality_lag, max_finality_stale) =
            source_light::LightClientSource::gates_from_settings(&settings);
        assert_eq!(
            expected.spec_version,
            crate::verifier::EXPECTED_SPEC_VERSION
        );
        assert_eq!(
            expected.transaction_version,
            crate::verifier::EXPECTED_TRANSACTION_VERSION
        );
        assert_eq!(max_finality_lag, 5);
        assert_eq!(max_finality_stale, std::time::Duration::from_secs(7));
    }

    #[tokio::test]
    async fn build_verifier_exposes_the_configured_gates_on_the_constructed_source() {
        // R2's end-to-end proof at the level a non-gated test can reach:
        // build_verifier(verify + a source + NON-DEFAULT gate config) must
        // expose exactly the configured values on the constructed verifier
        // -- not the defaults. The operator source is exercised over a real
        // loopback connection (a fake JSON-RPC node answering the single
        // chain_getBlockHash(0) that construction makes); the light-client
        // branch uses the same gates_from_settings extraction (pinned above)
        // and its end-to-end proof rides with the gated testnet test --
        // smoldot only accepts a spec carrying a real genesis/checkpoint,
        // which no non-gated fixture can carry (the named node-side gap).
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let genesis_hex = format!("0x{}", "cd".repeat(32));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake operator node");
        let addr = listener.local_addr().expect("fake operator node addr");
        let response_genesis = genesis_hex.clone();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8192];
            let read = socket.read(&mut buf).await.expect("read request");
            let request = String::from_utf8_lossy(&buf[..read]).to_string();
            assert!(
                request.contains("chain_getBlockHash"),
                "construction must bind the genesis: {request}"
            );
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{response_genesis}"}}"#);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
            socket.shutdown().await.ok();
        });

        let settings = ChainSettings {
            chain_mode: agent_core::ChainMode::Verify,
            source: agent_core::ChainSource::OperatorNode,
            operator_node_endpoint: format!("http://{addr}"),
            // Non-default on purpose: the constructed source must expose
            // exactly these lag bounds, never the shipped defaults. (The
            // expected runtime versions are build constants since issue
            // #276 item 1 -- not configurable, asserted as such below.)
            max_finality_lag: 5,
            max_finality_stale_secs: 7,
            ..ChainSettings::default()
        };
        let verifier = build_verifier(&settings)
            .await
            .expect("a reachable loopback operator node must build")
            .expect("chain_mode=verify builds a verifier");
        assert_eq!(
            verifier.expected_runtime_version(),
            crate::verifier::ExpectedRuntimeVersion {
                spec_version: crate::verifier::EXPECTED_SPEC_VERSION,
                transaction_version: crate::verifier::EXPECTED_TRANSACTION_VERSION,
            },
            "the build-constant expected versions must reach the source"
        );
        assert_eq!(
            verifier.max_finality_lag(),
            5,
            "the configured MaxFinalityLag must reach the source"
        );
        assert_eq!(
            verifier.max_finality_stale(),
            std::time::Duration::from_secs(7),
            "the configured wall-clock bound must reach the source"
        );
        assert_eq!(
            verifier.signing_genesis_hash().await.ok(),
            Some([0xcdu8; 32]),
            "the genesis binding must come from the chain, not the config"
        );
    }
}
