//! ADR-044 §1 source 1 (the default chain source): the embedded smoldot-light
//! client -- the only source that verifies GRANDPA finality itself. Warp-syncs
//! from the chain spec's boot peers and verifies every storage read against
//! the finalized block's state root, so a malicious boot node can withhold
//! blocks (the lag gate turns that into an explicit refusal) but cannot forge
//! finality or state (design §2.1a/§2.2).
//!
//! **Tokio bridge (design §2.1 "runtime glue").** smoldot-light's
//! `DefaultPlatform` runs its background tasks on its own smol-based executor
//! (it spawns dedicated threads in `DefaultPlatform::new`); the Agent's JSON-RPC
//! surface is bridged into the Tokio runtime by the small task in this module:
//! it owns the `Client` (whose methods take `&mut self`), receives request
//! commands over an mpsc channel, and forwards each response back over a
//! oneshot. `JsonRpcResponses::next()` is an executor-agnostic future
//! (event-listener based), so it is awaited directly on Tokio -- no framework
//! change, per the design's "small adapter, not a framework change".
//!
//! Licence (ADR-044 Status-section licence amendment, J11): smoldot-light is
//! an unmodified, pinned crates.io dependency
//! (`GPL-3.0-or-later WITH Classpath-exception-2.0`, owner-accepted); the
//! Classpath exception keeps this crate's own code under its own licence.

use std::num::NonZero;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};

use crate::verifier::{
    ChainError, ChainVerifier, ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
};
use crate::ChainSpecDocument;

/// Per-RPC bound on waiting for smoldot's response. Reads are sequential and
/// infrequent (the Agent's read set is three storage items per verification);
/// the first warp-sync read may take a few seconds on a fresh client, which
/// this comfortably covers while still never hanging (design §3.4: expiry is
/// a refusal, never a hang and never a pass).
const RPC_TIMEOUT: Duration = Duration::from_secs(60);

/// The client name/version smoldot reports in `system_name`/`system_version`
/// and uses in its p2p handshake.
const CLIENT_NAME: &str = "openinfra-agent";

struct RpcCommand {
    request: String,
    id: u64,
    responder: oneshot::Sender<Result<String, ChainError>>,
}

/// Finality-tracking state, updated on every finalized-head observation:
/// when the finalized head's number last advanced. The wall-clock half of
/// ADR-044 §5's lag gate (design §4.3 concept 1).
struct FinalityTracker {
    last_number: u64,
    last_advance: Instant,
    initialized: bool,
}

impl FinalityTracker {
    fn observe(&mut self, number: u64, now: Instant) -> Duration {
        if !self.initialized || number > self.last_number {
            self.last_number = number;
            self.last_advance = now;
            self.initialized = true;
        }
        now.saturating_duration_since(self.last_advance)
    }

    fn staleness(&self, now: Instant) -> Option<Duration> {
        self.initialized
            .then(|| now.saturating_duration_since(self.last_advance))
    }
}

/// The embedded light-client chain source.
pub struct LightClientSource {
    /// The spec's `genesis.stateRootHash` when the export carried one --
    /// smoldot verifies the synced chain against it (the spec-level genesis
    /// binding). NOT the signing genesis hash (see [`ChainVerifier::genesis_hash`]).
    state_root_hash: Option<[u8; 32]>,
    expected: ExpectedRuntimeVersion,
    max_finality_lag: u64,
    max_finality_stale: Duration,
    commands: mpsc::UnboundedSender<RpcCommand>,
    next_id: std::sync::atomic::AtomicU64,
    tracker: Arc<Mutex<FinalityTracker>>,
}

impl LightClientSource {
    /// Connects the light client to the chain the spec describes: validates
    /// and ADR-048 §3-filters the spec's boot nodes (crate-level
    /// [`ChainSpecDocument::parse`]), then spawns the smoldot task. Returns
    /// as soon as the client is queued for sync -- syncing continues in the
    /// background; reads before the first finalized head are explicit
    /// `NotSynced` refusals, never hangs (design §3.2).
    ///
    /// Gate values default to [`agent_core`]'s constants (the same defaults
    /// `ChainSettings` carries); the production path uses
    /// [`LightClientSource::connect_with_gates`] with the configured values.
    pub async fn connect(spec: ChainSpecDocument) -> Result<Self, ChainError> {
        Self::connect_with_gates(
            spec,
            ExpectedRuntimeVersion {
                spec_version: agent_core::DEFAULT_SUPPORTED_SPEC_VERSION,
                transaction_version: agent_core::DEFAULT_SUPPORTED_TRANSACTION_VERSION,
            },
            agent_core::DEFAULT_MAX_FINALITY_LAG,
            std::time::Duration::from_secs(agent_core::DEFAULT_MAX_FINALITY_STALE_SECS),
        )
        .await
    }

    /// [`LightClientSource::connect`] with explicit gate configuration (the
    /// config-driven path: `ChainSettings`' expected versions and lag bounds
    /// -- never hard-coded, design §3.5).
    pub async fn connect_with_gates(
        spec: ChainSpecDocument,
        expected: ExpectedRuntimeVersion,
        max_finality_lag: u64,
        max_finality_stale: Duration,
    ) -> Result<Self, ChainError> {
        use smoldot_light::platform::default::DefaultPlatform;
        use smoldot_light::{AddChainConfig, AddChainConfigJsonRpc, AddChainSuccess, Client};

        let state_root_hash = spec.state_root_hash();
        let specification = spec.sanitized_spec_json().to_string();

        let platform = DefaultPlatform::new(
            CLIENT_NAME.to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
        );
        let mut client = Client::new(platform);
        let AddChainSuccess {
            chain_id,
            json_rpc_responses,
        } = client
            .add_chain(AddChainConfig {
                user_data: (),
                specification: &specification,
                database_content: "",
                potential_relay_chains: std::iter::empty(),
                json_rpc: AddChainConfigJsonRpc::Enabled {
                    // The Agent is its own only JSON-RPC client: it issues
                    // requests sequentially and drains every response, so an
                    // unbounded queue cannot be abused by an untrusted party.
                    max_pending_requests: NonZero::new(u32::MAX).expect("non-zero"),
                    max_subscriptions: 8,
                },
            })
            .map_err(|error| {
                ChainError::Source(format!("smoldot rejected the chain spec: {error:?}"))
            })?;
        let mut responses = json_rpc_responses.ok_or_else(|| {
            ChainError::Source("smoldot returned no JSON-RPC endpoint".to_string())
        })?;

        let (commands_tx, mut commands_rx) = mpsc::unbounded_channel();
        let tracker = Arc::new(Mutex::new(FinalityTracker {
            last_number: 0,
            last_advance: Instant::now(),
            initialized: false,
        }));
        tokio::spawn(async move {
            // Owns the Client for the source's lifetime; every command is
            // one JSON-RPC request whose response is matched by id and
            // forwarded to the caller exactly once. A request that times out
            // or whose service ends is an explicit refusal for that caller;
            // the loop then serves the next command (smoldot-light always
            // answers every request it is given, so a stuck response means
            // the client itself is wedged -- every later read fails the same
            // bounded way, and the readiness gate refuses: fail-closed, per
            // design §3.4's no-silent-fallback rule).
            while let Some(command) = commands_rx.recv().await {
                let RpcCommand {
                    request,
                    id,
                    responder,
                } = command;
                if let Err(error) = client.json_rpc_request(request, chain_id) {
                    let _ = responder.send(Err(ChainError::Source(format!(
                        "smoldot queue rejected the request: {error:?}"
                    ))));
                    continue;
                }
                // One request in flight per command: wait for the response
                // whose id matches, skipping anything else, then hand the
                // result to the caller exactly once.
                let response = loop {
                    match tokio::time::timeout(RPC_TIMEOUT, responses.next()).await {
                        Err(_elapsed) => break Err(ChainError::Timeout),
                        // The chain was removed / the service ended.
                        Ok(None) => {
                            break Err(ChainError::Source(
                                "the light client's JSON-RPC service ended".to_string(),
                            ))
                        }
                        Ok(Some(text)) => {
                            // Notifications and stale responses (id mismatch
                            // or unparseable) are skipped: the Agent issues no
                            // subscriptions in this slice, so any unsolicited
                            // notification is not its concern.
                            if parse_response_id(&text) == Some(id) {
                                break Ok(text);
                            }
                        }
                    }
                };
                let _ = responder.send(response);
            }
            // Channel closed: tear the chain down so smoldot's services stop.
            // The typed binding satisfies remove_chain's #[must_use] without
            // clippy::let_unit_value (the user data IS unit here).
            let _removed_user_data: () = client.remove_chain(chain_id);
        });

        Ok(Self {
            state_root_hash,
            expected,
            max_finality_lag,
            max_finality_stale,
            commands: commands_tx,
            next_id: std::sync::atomic::AtomicU64::new(1),
            tracker,
        })
    }

    async fn rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ChainError> {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        let (responder, responder_rx) = oneshot::channel();
        self.commands
            .send(RpcCommand {
                request,
                id,
                responder,
            })
            .map_err(|_| ChainError::Source("the light client task is gone".to_string()))?;
        let text = responder_rx.await.map_err(|_| {
            ChainError::Source("the light client task dropped the response".to_string())
        })??;
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
            ChainError::MalformedResponse(format!("{method}: non-JSON response: {error}"))
        })?;
        if let Some(error) = value.get("error") {
            return Err(ChainError::Rpc(format!("{method}: {error}")));
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| ChainError::MalformedResponse(format!("{method}: no result field")))
    }

    /// The spec's `genesis.stateRootHash` when the export carried one (the
    /// spec-level genesis binding smoldot verifies against; `None` for a raw
    /// export without it -- smoldot then computes the state root from
    /// `genesis.raw` itself).
    pub fn spec_state_root_hash(&self) -> Option<[u8; 32]> {
        self.state_root_hash
    }

    /// Observes the finalized head and updates the staleness tracker.
    async fn observed_finalized_head(&self) -> Result<FinalizedHead, ChainError> {
        let value = self
            .rpc("chain_getFinalizedHead", serde_json::json!([]))
            .await?;
        // Before the first finalized block smoldot answers null: an explicit
        // NotSynced refusal (design §3.2 item 1), never a hang and never a
        // mis-parse.
        if value.is_null() {
            return Err(ChainError::NotSynced(
                "the light client has not synced a finalized head yet".into(),
            ));
        }
        let hash_hex = value.as_str().ok_or_else(|| {
            ChainError::MalformedResponse("chain_getFinalizedHead: expected a hex string".into())
        })?;
        let hash = parse_hash32(hash_hex)?;
        // The header of the finalized head gives its number.
        let header = self
            .rpc(
                "chain_getHeader",
                serde_json::json!([format!("0x{}", hex::encode(hash))]),
            )
            .await?;
        let number = parse_block_number(header.get("number").ok_or_else(|| {
            ChainError::MalformedResponse("chain_getHeader: no number field".into())
        })?)?;
        let head = FinalizedHead { hash, number };
        {
            let mut tracker = self
                .tracker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracker.observe(head.number, Instant::now());
        }
        Ok(head)
    }
}

#[async_trait::async_trait]
impl ChainVerifier for LightClientSource {
    fn source_name(&self) -> &'static str {
        "light_client"
    }

    async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
        self.observed_finalized_head().await
    }

    async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
        let value = self
            .rpc("state_getRuntimeVersion", serde_json::json!([]))
            .await?;
        Ok(RuntimeVersionInfo {
            spec_version: parse_u32_field(&value, "specVersion")?,
            transaction_version: parse_u32_field(&value, "transactionVersion")?,
        })
    }

    async fn lag_status(&self) -> Result<LagStatus, ChainError> {
        let finalized = self.observed_finalized_head().await?;
        // The best block the peers announce: smoldot's latest-known best
        // block (its sync service tracks the head chain up to the finality
        // target). Absent/unparseable => no announcement measured; the gate
        // then relies on the wall-clock bound alone (verifier.rs documents
        // this).
        let announced = async {
            let hash = self
                .rpc("chain_getBlockHash", serde_json::json!([]))
                .await
                .ok()?;
            let hash_hex = hash.as_str()?;
            let header = self
                .rpc("chain_getHeader", serde_json::json!([hash_hex]))
                .await
                .ok()?;
            let number = parse_block_number(header.get("number")?).ok()?;
            Some(FinalizedHead {
                hash: parse_hash32(hash_hex).ok()?,
                number,
            })
        }
        .await;
        let staleness = self
            .tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .staleness(Instant::now());
        Ok(LagStatus {
            finalized,
            announced,
            finalized_head_stale: staleness,
        })
    }

    async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
        // Finalized-only, always (ADR-044 §2): the verified finalized head's
        // hash is the block argument of every storage read.
        let head = self.observed_finalized_head().await?;
        let value = self
            .rpc(
                "state_getStorage",
                serde_json::json!([
                    format!("0x{}", hex::encode(key)),
                    format!("0x{}", hex::encode(head.hash))
                ]),
            )
            .await?;
        match value {
            serde_json::Value::Null => Ok(None),
            serde_json::Value::String(hex_value) => {
                let trimmed = hex_value.strip_prefix("0x").unwrap_or(&hex_value);
                let bytes = hex::decode(trimmed).map_err(|error| {
                    ChainError::MalformedResponse(format!("state_getStorage: {error}"))
                })?;
                Ok(Some(bytes))
            }
            other => Err(ChainError::MalformedResponse(format!(
                "state_getStorage: unexpected response shape {other}"
            ))),
        }
    }

    fn genesis_hash(&self) -> Option<[u8; 32]> {
        // The signing genesis hash is the genesis BLOCK hash
        // (`chain_getBlockHash(0)`), a value this source can only read once
        // synced -- slice 2 binds it post-sync (named there). Slice 1
        // honestly answers None rather than substituting the spec's state
        // root (a different value) or fabricating a zero hash.
        None
    }

    fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
        self.expected
    }

    fn max_finality_lag(&self) -> u64 {
        self.max_finality_lag
    }

    fn max_finality_stale(&self) -> Duration {
        self.max_finality_stale
    }
}

/// Parses a JSON-RPC response's `id` field (numeric or string).
fn parse_response_id(text: &str) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    match value.get("id")? {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// Parses a `0x`-prefixed 32-byte hash from a JSON-RPC response.
fn parse_hash32(hex_value: &str) -> Result<[u8; 32], ChainError> {
    let trimmed = hex_value.strip_prefix("0x").unwrap_or(hex_value);
    let bytes = hex::decode(trimmed)
        .map_err(|error| ChainError::MalformedResponse(format!("hash is not hex: {error}")))?;
    bytes.as_slice().try_into().map_err(|_| {
        ChainError::MalformedResponse(format!("hash is {} bytes, expected 32", bytes.len()))
    })
}

/// Parses a Substrate block number: a JSON number or a hex quantity string.
fn parse_block_number(value: &serde_json::Value) -> Result<u64, ChainError> {
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| ChainError::MalformedResponse("block number out of u64 range".into())),
        serde_json::Value::String(text) => {
            let trimmed = text.strip_prefix("0x").unwrap_or(text);
            u64::from_str_radix(trimmed, 16).map_err(|error| {
                ChainError::MalformedResponse(format!("block number {text:?}: {error}"))
            })
        }
        other => Err(ChainError::MalformedResponse(format!(
            "block number: unexpected JSON shape {other}"
        ))),
    }
}

/// Parses a `state_getRuntimeVersion` version field (JSON number or hex
/// quantity).
fn parse_u32_field(value: &serde_json::Value, field: &str) -> Result<u32, ChainError> {
    let raw = value.get(field).ok_or_else(|| {
        ChainError::MalformedResponse(format!("state_getRuntimeVersion: no {field}"))
    })?;
    match raw {
        serde_json::Value::Number(number) => number
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| ChainError::MalformedResponse(format!("{field} out of u32 range"))),
        serde_json::Value::String(text) => {
            let trimmed = text.strip_prefix("0x").unwrap_or(text);
            u32::from_str_radix(trimmed, 16).map_err(|error| {
                ChainError::MalformedResponse(format!("{field} {text:?}: {error}"))
            })
        }
        other => Err(ChainError::MalformedResponse(format!(
            "{field}: unexpected JSON shape {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_block_number_accepts_hex_and_json_numbers() {
        assert_eq!(
            parse_block_number(&serde_json::json!("0x1a4")).unwrap(),
            420
        );
        assert_eq!(parse_block_number(&serde_json::json!(420)).unwrap(), 420);
        assert!(parse_block_number(&serde_json::json!(null)).is_err());
        assert!(parse_block_number(&serde_json::json!("not-a-number")).is_err());
    }

    #[test]
    fn parse_response_id_handles_numeric_and_string_ids() {
        assert_eq!(
            parse_response_id(r#"{"jsonrpc":"2.0","id":7,"result":"0x"}"#),
            Some(7)
        );
        assert_eq!(
            parse_response_id(r#"{"jsonrpc":"2.0","id":"9","result":"0x"}"#),
            Some(9)
        );
        assert_eq!(
            parse_response_id(r#"{"jsonrpc":"2.0","method":"x","params":[]}"#),
            None
        );
    }

    #[test]
    fn finality_tracker_resets_on_advance_and_holds_on_stall() {
        let mut tracker = FinalityTracker {
            last_number: 0,
            last_advance: Instant::now(),
            initialized: false,
        };
        let now = Instant::now();
        let stale = tracker.observe(100, now);
        assert_eq!(stale, Duration::ZERO, "first observation is fresh");
        // Same number later: staleness grows.
        let later = now + Duration::from_secs(30);
        let stale = tracker.observe(100, later);
        assert_eq!(stale, Duration::from_secs(30));
        // A higher number: fresh again.
        let stale = tracker.observe(101, later + Duration::from_secs(1));
        assert_eq!(stale, Duration::ZERO);
        // A lower number (a reorg below the finalized head cannot happen,
        // but the tracker must not go negative or reset spuriously): keeps
        // the newer head's clock.
        let stale = tracker.observe(50, later + Duration::from_secs(2));
        assert_eq!(stale, Duration::from_secs(1));
    }

    /// Pins this slice's chain-spec pipeline up to smoldot's parser boundary
    /// -- the part of the light-client path that does NOT need a running
    /// testnet. The spec below (stateRootHash variant, ADR-048-compliant
    /// boot nodes) is serialized by [`ChainSpecDocument`] and handed to
    /// smoldot; smoldot's parser accepts it and refuses only for the
    /// MISSING `light_sync_state` checkpoint -- the node-side gap named in
    /// tests/light_client_testnet.rs's module doc (the openinfra node does
    /// not generate one; producing it is `blockchain/` work outside this
    /// slice). A malformed serialization from THIS crate would surface here
    /// as a Serde parse error instead -- so this test guards the sanitizing
    /// re-serialization end to end. If smoldot ever accepts genesis-only
    /// specs (or the node grows the checkpoint), this test's expectation
    /// changes with it -- deliberately, so the real testnet test un-gates.
    #[tokio::test]
    async fn light_client_spec_reaches_smoldot_parser() {
        let spec = crate::ChainSpecDocument::parse(
            r#"{
                "name": "OpenInfra Local Testnet",
                "id": "openinfra-local",
                "genesis": { "stateRootHash": "0x5b17857635c1f76fdcd7d4c17d21432988a4642903ebd3cca94341386257b855" },
                "bootNodes": ["/ip4/127.0.0.1/tcp/30343/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp"]
            }"#,
        )
        .expect("the fixture spec parses");
        let error = match LightClientSource::connect(spec).await {
            Ok(_) => panic!(
                "smoldot accepted a spec without a light_sync_state checkpoint -- \
                 update this test: the node-side gap it pinned is closed"
            ),
            Err(error) => error,
        };
        let message = error.to_string();
        assert!(
            message.contains("ChainSpecNeitherGenesisStorageNorCheckpoint"),
            "the spec pipeline must reach smoldot's parser intact and fail ONLY on the \
             missing checkpoint (the named node-side gap); got: {message}"
        );
    }
}
