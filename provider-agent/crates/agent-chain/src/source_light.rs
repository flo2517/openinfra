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

use agent_core::ChainSettings;
use smoldot_light::platform::default::DefaultPlatform;
use smoldot_light::{
    AddChainConfig, AddChainConfigJsonRpc, AddChainSuccess, ChainId, Client, JsonRpcResponses,
};
use tokio::sync::{mpsc, oneshot};

use crate::verifier::{
    parse_keys_response, ChainError, ChainVerifier, ExpectedRuntimeVersion, FinalityTracker,
    FinalizedHead, LagStatus, RuntimeVersionInfo, EXPECTED_SPEC_VERSION,
    EXPECTED_TRANSACTION_VERSION,
};
use crate::ChainSpecDocument;

/// Per-RPC bound on waiting for smoldot's response. Reads are sequential and
/// infrequent (the Agent's read set is three storage items per verification);
/// the first warp-sync read may take a few seconds on a fresh client, which
/// this comfortably covers while still never hanging (design §3.4: expiry is
/// a refusal, never a hang and never a pass).
const RPC_TIMEOUT: Duration = Duration::from_secs(60);

/// Bound on the best-effort "announced best block" measurement in
/// `lag_status`: a peer-less chain may never answer it (smoldot waits for a
/// peer announcement), and an optional measurement must not inherit the full
/// RPC_TIMEOUT -- the gate's wall-clock half covers the stall instead.
const ANNOUNCED_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// The client name/version smoldot reports in `system_name`/`system_version`
/// and uses in its p2p handshake.
const CLIENT_NAME: &str = "openinfra-agent";

/// How long the embedded client may go without a usable response before the
/// Agent rebuilds it, when the silence is timeouts. A synced client answers
/// the Agent's reads in seconds, and one read is bounded by RPC_TIMEOUT, so
/// five minutes of timeouts means the client is wedged.
const WEDGE_WINDOW: Duration = Duration::from_secs(300);

/// The wait before the first rebuild attempt after a failure. It doubles after
/// each attempt up to BACKOFF_CAP, and a usable response resets it.
const BACKOFF_FIRST: Duration = Duration::from_secs(5);
const BACKOFF_CAP: Duration = Duration::from_secs(30 * 60);

/// How far past the gate's own staleness bound the finalized head may be
/// before the client is rebuilt on its own schedule. A stale head with
/// answering RPCs is the case a lost event leaves behind in release builds.
const STALE_GRACE: Duration = Duration::from_secs(5 * 60);

/// The least time a freshly started client gets to sync before a silence or a
/// stale head may rebuild it. A closed response stream is not waited for: it
/// is certain. Ten minutes covers a warp sync on a slow network.
const MIN_SYNC: Duration = Duration::from_secs(10 * 60);

/// The first wait between stale-head rebuilds. It doubles up to BACKOFF_CAP.
/// Five minutes keeps a head that is really frozen from rebuilding a client
/// that is still syncing.
const STALE_BACKOFF_FIRST: Duration = Duration::from_secs(5 * 60);

/// What the Agent answers while the client is being rebuilt, and after a
/// one-shot command has spent its single rebuild.
const REBUILDING_MESSAGE: &str =
    "the light client is being rebuilt; reads are refused until it syncs again";
const SPENT_MESSAGE: &str =
    "the light client stopped answering and its one rebuild is spent; run the command again";

/// The embedded client and the handles that drive it, kept together so a
/// rebuild replaces all of them at once.
struct StartedClient {
    client: Client<Arc<DefaultPlatform>, ()>,
    chain_id: ChainId,
    responses: JsonRpcResponses<Arc<DefaultPlatform>>,
}

/// Starts a fresh embedded smoldot client for the sanitized spec. Used once at
/// connect and again on each rebuild, always from the same spec bytes, so the
/// genesis pin and the boot-peer census of ADR-044 Amendment 5 apply unchanged.
fn start_client(specification: &str) -> Result<StartedClient, ChainError> {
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
            specification,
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
    let responses = json_rpc_responses
        .ok_or_else(|| ChainError::Source("smoldot returned no JSON-RPC endpoint".to_string()))?;
    Ok(StartedClient {
        client,
        chain_id,
        responses,
    })
}

/// What one exchange with the embedded client told the watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exchange {
    /// A response with the request's id arrived.
    Responded,
    /// The read timed out, or smoldot refused the request.
    Silent,
    /// The response stream ended: the client's services are gone.
    Ended,
}

/// One JSON-RPC exchange on the live client: send the request, then wait for
/// the response whose id matches. Notifications and stale responses are
/// skipped. A timeout or a closed stream is an explicit refusal for this
/// caller, and the exchange reports what it says about the client.
async fn send_and_wait(
    live: &mut StartedClient,
    request: String,
    id: u64,
) -> (Result<String, ChainError>, Exchange) {
    if let Err(error) = live.client.json_rpc_request(request, live.chain_id) {
        return (
            Err(ChainError::Source(format!(
                "smoldot queue rejected the request: {error:?}"
            ))),
            Exchange::Silent,
        );
    }
    loop {
        match tokio::time::timeout(RPC_TIMEOUT, live.responses.next()).await {
            Err(_elapsed) => return (Err(ChainError::Timeout), Exchange::Silent),
            // The chain was removed / the service ended.
            Ok(None) => {
                return (
                    Err(ChainError::Source(
                        "the light client's JSON-RPC service ended".to_string(),
                    )),
                    Exchange::Ended,
                )
            }
            Ok(Some(text)) => {
                if parse_response_id(&text) == Some(id) {
                    return (Ok(text), Exchange::Responded);
                }
            }
        }
    }
}

/// The verdict of the watch on one exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchAction {
    Keep,
    /// Rebuild the embedded client now.
    Rebuild,
    /// Stop rebuilding: a one-shot command has spent its single rebuild.
    GiveUp,
}

/// Decides when the embedded client must be rebuilt. Three triggers:
/// - a closed response stream rebuilds at once, then waits grow;
/// - repeated timeouts rebuild only after WEDGE_WINDOW without a usable
///   response, and only once the client has had MIN_SYNC to sync;
/// - a finalized head stale beyond the gate's bound plus STALE_GRACE rebuilds
///   on its own schedule (STALE_BACKOFF_FIRST, doubling up to BACKOFF_CAP), and
///   only once the client has had MIN_SYNC to sync.
///
/// A usable response resets only the exchange schedule, never the stale one,
/// so answering RPCs cannot turn a stale head into a rebuild loop. The stale
/// schedule resets only when the head moves again. Every rebuild, whatever its
/// trigger, uses the one-shot budget.
#[derive(Debug)]
struct WedgeWatch {
    /// When the current client was started (or the source connected).
    booted_at: Instant,
    /// Start of the current run of timeouts, if one is open.
    failing_since: Option<Instant>,
    /// The earliest moment the next exchange-triggered rebuild may run.
    next_attempt: Option<Instant>,
    backoff: Duration,
    /// The finalized head is stale beyond the bound, as of the last check.
    stale: bool,
    /// The earliest moment the next stale-triggered rebuild may run.
    stale_next: Option<Instant>,
    stale_backoff: Duration,
    rebuilds_left: Option<u32>,
    given_up: bool,
}

impl WedgeWatch {
    fn new(rebuild_budget: Option<u32>, booted_at: Instant) -> Self {
        Self {
            booted_at,
            failing_since: None,
            next_attempt: None,
            backoff: BACKOFF_FIRST,
            stale: false,
            stale_next: None,
            stale_backoff: STALE_BACKOFF_FIRST,
            rebuilds_left: rebuild_budget,
            given_up: false,
        }
    }

    /// Whether the current client has had its sync time.
    fn past_sync(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.booted_at) >= MIN_SYNC
    }

    /// Records one exchange and says what must happen now.
    fn observe(&mut self, now: Instant, exchange: Exchange) -> WatchAction {
        if self.given_up {
            return WatchAction::Keep;
        }
        if exchange == Exchange::Responded {
            self.failing_since = None;
            self.next_attempt = None;
            self.backoff = BACKOFF_FIRST;
            return WatchAction::Keep;
        }
        let since = *self.failing_since.get_or_insert(now);
        let due = exchange == Exchange::Ended
            || (now.saturating_duration_since(since) >= WEDGE_WINDOW && self.past_sync(now));
        if !due || self.next_attempt.is_some_and(|at| now < at) {
            return WatchAction::Keep;
        }
        match self.take_rebuild() {
            WatchAction::Rebuild => {
                self.failing_since = None;
                self.next_attempt = Some(now + self.backoff);
                self.backoff = (self.backoff * 2).min(BACKOFF_CAP);
                WatchAction::Rebuild
            }
            other => other,
        }
    }

    /// Records the finalized head's age and says whether a stale rebuild is
    /// due. `stale_for` is None until the client has synced, which is never
    /// stale. `may_rebuild` is false when another trigger already rebuilt in
    /// this step: the flag is still updated, but no second rebuild runs.
    fn observe_stale(
        &mut self,
        now: Instant,
        stale_for: Option<Duration>,
        limit: Duration,
        may_rebuild: bool,
    ) -> WatchAction {
        self.stale = stale_for.is_some_and(|age| age >= limit + STALE_GRACE);
        if !self.stale {
            self.stale_next = None;
            self.stale_backoff = STALE_BACKOFF_FIRST;
            return WatchAction::Keep;
        }
        if self.given_up
            || !may_rebuild
            || !self.past_sync(now)
            || self.stale_next.is_some_and(|at| now < at)
        {
            return WatchAction::Keep;
        }
        match self.take_rebuild() {
            WatchAction::Rebuild => {
                self.stale_next = Some(now + self.stale_backoff);
                self.stale_backoff = (self.stale_backoff * 2).min(BACKOFF_CAP);
                WatchAction::Rebuild
            }
            other => other,
        }
    }

    /// Spends one rebuild from the budget, or gives up when none is left.
    fn take_rebuild(&mut self) -> WatchAction {
        if self.rebuilds_left == Some(0) {
            self.given_up = true;
            return WatchAction::GiveUp;
        }
        if let Some(left) = self.rebuilds_left.as_mut() {
            *left -= 1;
        }
        WatchAction::Rebuild
    }
}

/// Records one exchange and the head's age, then carries out the watch's
/// verdict. A rebuild tears the old chain down first (its response stream ends
/// and smoldot's services stop) and then starts a fresh client from the same
/// spec; a successful start restarts the sync clock. If the rebuild fails,
/// `live` stays empty: reads are refused, and the next attempt follows the
/// backoff. Running workloads are never touched here. The stale trigger's state
/// changes are logged once each, not per rebuild.
fn act_on(
    watch: &mut WedgeWatch,
    now: Instant,
    exchange: Exchange,
    stale_for: Option<Duration>,
    stale_limit: Duration,
    live: &mut Option<StartedClient>,
    specification: &str,
) {
    let was_stale = watch.stale;
    let exchange_action = watch.observe(now, exchange);
    let stale_action = watch.observe_stale(
        now,
        stale_for,
        stale_limit,
        exchange_action == WatchAction::Keep,
    );
    if watch.stale && !was_stale {
        tracing::warn!(
            "finalized head is stale beyond the readiness bound plus grace; \
             rebuilding the embedded client once it has had its sync time"
        );
    } else if !watch.stale && was_stale {
        tracing::info!("finalized head is moving again; stale rebuild schedule cleared");
    }
    let action = if exchange_action == WatchAction::Keep {
        stale_action
    } else {
        exchange_action
    };
    if action == WatchAction::Keep {
        return;
    }
    if let Some(mut dead) = live.take() {
        let _removed_user_data: () = dead.client.remove_chain(dead.chain_id);
    }
    if action == WatchAction::GiveUp {
        tracing::error!(
            "light client stopped answering and its one rebuild is spent; \
             the one-shot command fails"
        );
        return;
    }
    tracing::warn!("rebuilding the embedded light client; reads are refused until it syncs again");
    match start_client(specification) {
        Ok(fresh) => {
            *live = Some(fresh);
            watch.booted_at = now;
        }
        Err(error) => tracing::error!(
            %error,
            "light client rebuild failed; the next attempt follows the backoff"
        ),
    }
}

/// Refuses a finalized head below the floor this source has already trusted,
/// or a different block at the floor's number. A rebuilt client starts from
/// whatever its peers report, so such a head is refused rather than taken: a
/// rebuild is not a way around the eclipse rule (ADR-044 Amendment 5).
fn check_not_below_floor(
    floor: Option<(u64, [u8; 32])>,
    number: u64,
    hash: [u8; 32],
) -> Result<(), ChainError> {
    match floor {
        Some((floor_number, _)) if number < floor_number => Err(ChainError::Source(format!(
            "the finalized head went backwards: #{number} is below the trusted #{floor_number}; refusing it"
        ))),
        Some((floor_number, floor_hash)) if number == floor_number && hash != floor_hash => {
            Err(ChainError::Source(format!(
                "the finalized head at the trusted #{number} is a different block; refusing it"
            )))
        }
        _ => Ok(()),
    }
}

struct RpcCommand {
    request: String,
    id: u64,
    responder: oneshot::Sender<Result<String, ChainError>>,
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
    /// The genesis BLOCK hash extrinsic signatures bind to (ADR-044 §7,
    /// design §4.2), bound post-sync via `chain_getBlockHash(0)` and cached
    /// (the value never changes for a synced chain). `None` = not bound yet:
    /// [`ChainVerifier::signing_genesis_hash`] reads and caches it on first
    /// use, refusing with `NotSynced` until the chain answers.
    signing_genesis: Mutex<Option<[u8; 32]>>,
    /// The Agent's provider-signed submissions through this source (see
    /// [`crate::submit::SubmitLedger`]).
    submit_ledger: crate::submit::SubmitLedger,
    /// ADR-044 Amendment 5: the eclipse rule's state, set by the source's
    /// builder. `None` until built with one.
    eclipse: Option<crate::eclipse::EclipseGuard>,
}

impl LightClientSource {
    /// The gate values this source runs with: the expected runtime versions
    /// are the build constants ([`EXPECTED_SPEC_VERSION`] /
    /// [`EXPECTED_TRANSACTION_VERSION`], issue #276 item 1 -- an encoding
    /// contract, never config), while `MaxFinalityLag` and the wall-clock
    /// staleness bound come from the CONFIGURED [`ChainSettings`] (operation
    /// bounds; PR #273 review R2: never hard-coded, a non-default config must
    /// surface non-default gates).
    pub fn gates_from_settings(
        settings: &ChainSettings,
    ) -> (ExpectedRuntimeVersion, u64, Duration) {
        (
            ExpectedRuntimeVersion {
                spec_version: EXPECTED_SPEC_VERSION,
                transaction_version: EXPECTED_TRANSACTION_VERSION,
            },
            settings.max_finality_lag,
            Duration::from_secs(settings.max_finality_stale_secs),
        )
    }

    /// Connects the light client to the chain the spec describes with
    /// explicit gate configuration: the spec is validated and ADR-048 §3
    /// boot-node filtered (crate-level [`ChainSpecDocument::parse`]), then
    /// the smoldot task is spawned. Returns as soon as the client is queued
    /// for sync -- syncing continues in the background; reads before the
    /// first finalized head are explicit `NotSynced` refusals, never hangs
    /// (design §3.2).
    ///
    /// This is the ONLY constructor: the gate values are always passed
    /// explicitly (production: [`LightClientSource::gates_from_settings`]
    /// from the configured `ChainSettings` -- PR #273 review R2 removed the
    /// defaults-taking convenience that silently ignored them).
    /// ADR-044 Amendment 5: attaches the eclipse rule's state built from the
    /// chain spec and config.
    pub fn with_eclipse_guard(mut self, guard: crate::eclipse::EclipseGuard) -> Self {
        self.eclipse = Some(guard);
        self
    }

    pub async fn connect_with_gates(
        spec: ChainSpecDocument,
        expected: ExpectedRuntimeVersion,
        max_finality_lag: u64,
        max_finality_stale: Duration,
    ) -> Result<Self, ChainError> {
        Self::connect_with_policy(spec, expected, max_finality_lag, max_finality_stale, None).await
    }

    /// [`LightClientSource::connect_with_gates`] with the rebuild budget made
    /// explicit: `None` for the daemon (rebuilds as often as a wedge needs),
    /// `Some(n)` for one-shot commands (at most `n` rebuilds, then they fail
    /// with a named message).
    pub async fn connect_with_policy(
        spec: ChainSpecDocument,
        expected: ExpectedRuntimeVersion,
        max_finality_lag: u64,
        max_finality_stale: Duration,
        rebuild_budget: Option<u32>,
    ) -> Result<Self, ChainError> {
        let state_root_hash = spec.state_root_hash();
        let specification = spec.sanitized_spec_json().to_string();

        let mut live = Some(start_client(&specification)?);
        let (commands_tx, mut commands_rx) = mpsc::unbounded_channel();
        let tracker = Arc::new(Mutex::new(FinalityTracker::new()));
        let watch_tracker = Arc::clone(&tracker);
        let stale_limit = max_finality_stale;
        tokio::spawn(async move {
            // Owns the embedded client for the source's lifetime; every command
            // is one JSON-RPC request whose response is matched by id and
            // forwarded to the caller exactly once. A request that times out or
            // whose service ends is an explicit refusal for that caller. A dead
            // client is rebuilt in place (WedgeWatch): smoldot's background
            // threads can stop while the response stream stays open, so a dead
            // client must not refuse forever. Until a rebuilt client syncs,
            // every read is refused, so the readiness gate fails closed (design
            // §3.4).
            let mut watch = WedgeWatch::new(rebuild_budget, Instant::now());
            while let Some(command) = commands_rx.recv().await {
                let RpcCommand {
                    request,
                    id,
                    responder,
                } = command;
                let (outcome, exchange) = match live.as_mut() {
                    Some(current) => send_and_wait(current, request, id).await,
                    None => (
                        Err(ChainError::Source(
                            if watch.given_up {
                                SPENT_MESSAGE
                            } else {
                                REBUILDING_MESSAGE
                            }
                            .to_string(),
                        )),
                        Exchange::Ended,
                    ),
                };
                let _ = responder.send(outcome);
                let stale_for = watch_tracker
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .staleness(Instant::now());
                act_on(
                    &mut watch,
                    Instant::now(),
                    exchange,
                    stale_for,
                    stale_limit,
                    &mut live,
                    &specification,
                );
            }
            // Channel closed: tear the chain down so smoldot's services stop.
            // The typed binding satisfies remove_chain's #[must_use] without
            // clippy::let_unit_value (the user data IS unit here).
            if let Some(mut last) = live.take() {
                let _removed_user_data: () = last.client.remove_chain(last.chain_id);
            }
        });

        Ok(Self {
            state_root_hash,
            expected,
            max_finality_lag,
            max_finality_stale,
            commands: commands_tx,
            next_id: std::sync::atomic::AtomicU64::new(1),
            tracker,
            signing_genesis: Mutex::new(None),
            submit_ledger: crate::submit::SubmitLedger::default(),
            eclipse: None,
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
            check_not_below_floor(tracker.floor(), head.number, head.hash)?;
            tracker.record_head(head.number, head.hash, Instant::now());
        }
        Ok(head)
    }
}

#[async_trait::async_trait]
impl ChainVerifier for LightClientSource {
    fn source_name(&self) -> &'static str {
        "light_client"
    }

    fn submit_ledger(&self) -> Option<&crate::submit::SubmitLedger> {
        Some(&self.submit_ledger)
    }

    fn eclipse_guard(&self) -> Option<crate::eclipse::EclipseGuard> {
        self.eclipse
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
        //
        // Bounded separately from RPC_TIMEOUT: a chain with no reachable
        // peer may never answer `chain_getBlockHash(None)` (smoldot waits
        // for a peer announcement that cannot come), and an OPTIONAL
        // measurement must not inherit the full RPC timeout -- the gate's
        // wall-clock half is the mechanism designed for exactly this
        // peer-less stall. (Nuance for slice 2: the smoldot task stays
        // occupied by the abandoned request until its own RPC_TIMEOUT
        // expires; request cancellation belongs with slice 2's submit
        // queue, named there.)
        let announced = tokio::time::timeout(ANNOUNCED_QUERY_TIMEOUT, async {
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
        })
        .await
        .ok()
        .flatten();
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

    async fn read_storage_keys_paged(
        &self,
        prefix: &[u8],
        count: u32,
        start_key: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, ChainError> {
        // Finalized-only, like every read here (ADR-044 §2): the verified
        // finalized head's hash is the block argument. smoldot's signature
        // (smoldot-0.19.4 src/json_rpc/methods.rs:430):
        // state_getKeysPaged(prefix: Option<HexString>, count: u32,
        // start_key: Option<HexString>, hash: Option<HashHexString>).
        let head = self.observed_finalized_head().await?;
        let value = self
            .rpc(
                "state_getKeysPaged",
                serde_json::json!([
                    format!("0x{}", hex::encode(prefix)),
                    count,
                    start_key.map(|key| format!("0x{}", hex::encode(key))),
                    format!("0x{}", hex::encode(head.hash))
                ]),
            )
            .await?;
        parse_keys_response("state_getKeysPaged", &value)
    }

    fn genesis_hash(&self) -> Option<[u8; 32]> {
        // The signing genesis hash is the genesis BLOCK hash
        // (`chain_getBlockHash(0)`), a value this source can only read once
        // synced -- [`ChainVerifier::signing_genesis_hash`] binds it
        // post-sync and caches it. Slice 1 honestly answers None rather than
        // substituting the spec's state root (a different value) or
        // fabricating a zero hash.
        None
    }

    async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
        // Bound once, post-sync, and cached (design §4.2): the genesis block
        // hash never changes for a synced chain, so the first successful read
        // is the only read. Before the chain answers, this is an explicit
        // NotSynced refusal -- a signature is never computed over an unbound
        // or zero genesis hash (ADR-044 §7's domain binding).
        if let Some(genesis) = *self
            .signing_genesis
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
        {
            return Ok(genesis);
        }
        let value = self
            .rpc("chain_getBlockHash", serde_json::json!([0]))
            .await?;
        if value.is_null() {
            return Err(ChainError::NotSynced(
                "the light client cannot answer chain_getBlockHash(0) yet".into(),
            ));
        }
        let hash_hex = value.as_str().ok_or_else(|| {
            ChainError::MalformedResponse("chain_getBlockHash(0): expected a hex string".into())
        })?;
        let genesis = parse_hash32(hash_hex)?;
        *self
            .signing_genesis
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(genesis);
        Ok(genesis)
    }

    async fn account_nonce(&self, account: &[u8; 32]) -> Result<u64, ChainError> {
        // smoldot's JSON-RPC takes the account as an SS58 address ONLY
        // (its AccountId deserializer runs ss58::decode -- no hex
        // fallback): the hex form fails with "Invalid method parameter(s)"
        // (-32602), which killed every light-client provider-signed write
        // in #305's first live run. See the ss58 module's doc.
        let value = self
            .rpc(
                "system_accountNextIndex",
                serde_json::json!([crate::ss58::ss58_address(account)]),
            )
            .await?;
        parse_account_index(&value)
    }

    async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError> {
        // smoldot-light's own JSON-RPC write surface: its transactions
        // service gossips the signed transaction to the chain spec's boot
        // peers over p2p -- the same trust anchor as this source's reads, no
        // separate full-node RPC client on the default path (design §4.2,
        // §2.1a). The result (the transaction hash) is NOT evidence of
        // inclusion: the submitter verifies the effect by re-reading
        // finalized state (design §4.4).
        let value = self
            .rpc(
                "author_submitExtrinsic",
                serde_json::json!([format!("0x{}", hex::encode(extrinsic))]),
            )
            .await?;
        if value.is_null() {
            return Err(ChainError::MalformedResponse(
                "author_submitExtrinsic: null result".into(),
            ));
        }
        Ok(())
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

/// Parses a `system_accountNextIndex` result: a JSON number or a hex
/// quantity string (the two shapes Substrate-family nodes answer across
/// versions; smoldot answers a number). Refuses anything else -- a nonce is
/// never guessed.
fn parse_account_index(value: &serde_json::Value) -> Result<u64, ChainError> {
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| ChainError::MalformedResponse("account nonce out of u64 range".into())),
        serde_json::Value::String(text) => {
            let trimmed = text.strip_prefix("0x").unwrap_or(text);
            u64::from_str_radix(trimmed, 16).map_err(|error| {
                ChainError::MalformedResponse(format!("account nonce {text:?}: {error}"))
            })
        }
        other => Err(ChainError::MalformedResponse(format!(
            "account nonce: unexpected JSON shape {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_account_index_accepts_numbers_and_hex_strings() {
        assert_eq!(parse_account_index(&serde_json::json!(7)).unwrap(), 7);
        assert_eq!(parse_account_index(&serde_json::json!("0x1a")).unwrap(), 26);
        assert!(parse_account_index(&serde_json::json!(null)).is_err());
        assert!(parse_account_index(&serde_json::json!("not-a-number")).is_err());
        assert!(parse_account_index(&serde_json::json!(-1)).is_err());
    }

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

    /// Pins this slice's chain-spec pipeline up to smoldot's parser boundary
    /// -- the part of the light-client path that does NOT need a running
    /// testnet. The spec below (stateRootHash-only variant, ADR-048-compliant
    /// boot nodes) is serialized by [`ChainSpecDocument`] and handed to
    /// smoldot; smoldot's parser accepts it and refuses only for the
    /// MISSING genesis storage AND checkpoint -- a stateRootHash-only spec
    /// carries neither (smoldot computes the state root from `genesis.raw`
    /// storage, which this variant omits; the node-side checkpoint gap is
    /// named in tests/light_client_testnet.rs's module doc). A malformed
    /// serialization from THIS crate would surface here as a Serde parse
    /// error instead -- so this test guards the sanitizing re-serialization
    /// end to end. The real testnet test runs with the RAW genesis export,
    /// which smoldot accepts (module doc, "sync mode" paragraph); this
    /// fixture pins the stateRootHash-only variant's behaviour specifically.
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
        let error = match LightClientSource::connect_with_gates(
            spec,
            ExpectedRuntimeVersion {
                spec_version: EXPECTED_SPEC_VERSION,
                transaction_version: EXPECTED_TRANSACTION_VERSION,
            },
            agent_core::DEFAULT_MAX_FINALITY_LAG,
            Duration::from_secs(agent_core::DEFAULT_MAX_FINALITY_STALE_SECS),
        )
        .await
        {
            Ok(_) => panic!(
                "smoldot accepted a stateRootHash-only spec (neither genesis \
                 storage nor a checkpoint) -- update this test: the behaviour \
                 it pinned has moved"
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

#[cfg(test)]
mod wedge_tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    const LIMIT: Duration = Duration::from_secs(300);

    /// A watch whose client has had its sync time, and the instant that is.
    fn synced(rebuild_budget: Option<u32>) -> (WedgeWatch, Instant) {
        let booted = Instant::now();
        (WedgeWatch::new(rebuild_budget, booted), booted + MIN_SYNC)
    }

    /// A stale head age: past the bound plus the grace.
    fn stale_age() -> Option<Duration> {
        Some(LIMIT + STALE_GRACE + secs(1))
    }

    #[test]
    fn a_client_that_keeps_answering_is_never_rebuilt() {
        let (mut watch, base) = synced(None);
        for step in 0..100u64 {
            assert_eq!(
                watch.observe(base + secs(step * 60), Exchange::Responded),
                WatchAction::Keep
            );
        }
    }

    #[test]
    fn timeouts_shorter_than_the_window_do_not_rebuild() {
        let (mut watch, base) = synced(None);
        assert_eq!(watch.observe(base, Exchange::Silent), WatchAction::Keep);
        assert_eq!(
            watch.observe(base + secs(60), Exchange::Silent),
            WatchAction::Keep
        );
        assert_eq!(
            watch.observe(base + WEDGE_WINDOW - secs(1), Exchange::Silent),
            WatchAction::Keep
        );
    }

    #[test]
    fn timeouts_for_the_whole_window_rebuild_the_synced_client() {
        let (mut watch, base) = synced(None);
        assert_eq!(watch.observe(base, Exchange::Silent), WatchAction::Keep);
        assert_eq!(
            watch.observe(base + WEDGE_WINDOW, Exchange::Silent),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn a_silent_client_still_syncing_is_not_rebuilt_before_its_sync_time() {
        let booted = Instant::now();
        let mut watch = WedgeWatch::new(None, booted);
        // The silence has lasted longer than the window, but the client has not
        // had its sync time yet: no rebuild.
        assert_eq!(watch.observe(booted, Exchange::Silent), WatchAction::Keep);
        assert_eq!(
            watch.observe(booted + MIN_SYNC - secs(1), Exchange::Silent),
            WatchAction::Keep
        );
        // Once the sync time has passed, the same silence rebuilds.
        assert_eq!(
            watch.observe(booted + MIN_SYNC, Exchange::Silent),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn a_closed_stream_rebuilds_at_once_even_while_syncing() {
        let booted = Instant::now();
        let mut watch = WedgeWatch::new(None, booted);
        assert_eq!(watch.observe(booted, Exchange::Ended), WatchAction::Rebuild);
    }

    #[test]
    fn repeated_closed_streams_wait_a_growing_delay() {
        let (mut watch, base) = synced(None);
        // Rebuilt at +0; the next attempt may run at +5 s.
        assert_eq!(watch.observe(base, Exchange::Ended), WatchAction::Rebuild);
        assert_eq!(
            watch.observe(base + secs(1), Exchange::Ended),
            WatchAction::Keep
        );
        // Rebuilt at +5 s; the next attempt may run at +15 s (wait doubled to 10 s).
        assert_eq!(
            watch.observe(base + secs(5), Exchange::Ended),
            WatchAction::Rebuild
        );
        assert_eq!(
            watch.observe(base + secs(14), Exchange::Ended),
            WatchAction::Keep
        );
        // Rebuilt at +15 s; the next attempt may run at +35 s (wait 20 s).
        assert_eq!(
            watch.observe(base + secs(15), Exchange::Ended),
            WatchAction::Rebuild
        );
        assert_eq!(
            watch.observe(base + secs(34), Exchange::Ended),
            WatchAction::Keep
        );
    }

    #[test]
    fn the_backoff_is_capped_at_thirty_minutes() {
        assert_eq!(BACKOFF_CAP, Duration::from_secs(30 * 60));
        let (mut watch, base) = synced(None);
        let mut now = base;
        for _ in 0..20 {
            assert_eq!(watch.observe(now, Exchange::Ended), WatchAction::Rebuild);
            assert!(watch.backoff <= BACKOFF_CAP);
            now += BACKOFF_CAP;
        }
        assert_eq!(watch.backoff, BACKOFF_CAP);
    }

    #[test]
    fn a_response_resets_the_backoff_and_the_window() {
        let (mut watch, base) = synced(None);
        assert_eq!(watch.observe(base, Exchange::Ended), WatchAction::Rebuild);
        assert_eq!(
            watch.observe(base + secs(1), Exchange::Responded),
            WatchAction::Keep
        );
        assert_eq!(watch.backoff, BACKOFF_FIRST);
        assert_eq!(
            watch.observe(base + secs(2), Exchange::Ended),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn a_rebuild_starts_a_fresh_window() {
        let (mut watch, base) = synced(None);
        assert_eq!(watch.observe(base, Exchange::Silent), WatchAction::Keep);
        assert_eq!(
            watch.observe(base + WEDGE_WINDOW, Exchange::Silent),
            WatchAction::Rebuild
        );
        // The rebuilt client's sync clock restarts at the rebuild.
        let rebuilt = base + WEDGE_WINDOW;
        watch.booted_at = rebuilt;
        let again = rebuilt + MIN_SYNC + secs(1);
        assert_eq!(watch.observe(again, Exchange::Silent), WatchAction::Keep);
        assert_eq!(
            watch.observe(again + WEDGE_WINDOW - secs(1), Exchange::Silent),
            WatchAction::Keep
        );
        assert_eq!(
            watch.observe(again + WEDGE_WINDOW, Exchange::Silent),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn a_head_within_the_bound_plus_grace_is_not_rebuilt() {
        let (mut watch, base) = synced(None);
        let age = Some(LIMIT + STALE_GRACE - secs(1));
        assert_eq!(
            watch.observe_stale(base, age, LIMIT, true),
            WatchAction::Keep
        );
        assert!(!watch.stale);
    }

    #[test]
    fn a_stale_head_does_not_rebuild_a_client_still_syncing() {
        let booted = Instant::now();
        let mut watch = WedgeWatch::new(None, booted);
        assert_eq!(
            watch.observe_stale(booted + secs(60), stale_age(), LIMIT, true),
            WatchAction::Keep
        );
        assert!(watch.stale, "the state is still recorded");
        assert_eq!(
            watch.observe_stale(booted + MIN_SYNC, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn the_first_stale_rebuild_waits_five_minutes_before_the_next() {
        let (mut watch, base) = synced(None);
        assert_eq!(
            watch.observe_stale(base, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
        assert_eq!(watch.stale_next, Some(base + STALE_BACKOFF_FIRST));
        assert_eq!(
            watch.observe_stale(base + secs(299), stale_age(), LIMIT, true),
            WatchAction::Keep
        );
        assert_eq!(
            watch.observe_stale(base + STALE_BACKOFF_FIRST, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn stale_rebuilds_follow_a_growing_delay_capped_at_thirty_minutes() {
        let (mut watch, base) = synced(None);
        let mut now = base;
        for _ in 0..20 {
            assert_eq!(
                watch.observe_stale(now, stale_age(), LIMIT, true),
                WatchAction::Rebuild
            );
            assert!(watch.stale_backoff <= BACKOFF_CAP);
            now += BACKOFF_CAP;
        }
        assert_eq!(watch.stale_backoff, BACKOFF_CAP);
        assert_eq!(
            watch.observe_stale(now, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
        assert_eq!(
            watch.observe_stale(now + secs(1), stale_age(), LIMIT, true),
            WatchAction::Keep
        );
    }

    #[test]
    fn answering_reads_do_not_reset_the_stale_schedule() {
        let (mut watch, base) = synced(None);
        assert_eq!(
            watch.observe_stale(base, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
        assert_eq!(
            watch.observe(base + secs(1), Exchange::Responded),
            WatchAction::Keep
        );
        assert_eq!(
            watch.observe_stale(base + secs(2), stale_age(), LIMIT, true),
            WatchAction::Keep
        );
        assert_eq!(
            watch.observe_stale(base + STALE_BACKOFF_FIRST, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn a_head_moving_again_clears_the_stale_state_and_its_schedule() {
        let (mut watch, base) = synced(None);
        assert_eq!(
            watch.observe_stale(base, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
        assert_eq!(
            watch.observe_stale(base + secs(1), Some(secs(10)), LIMIT, true),
            WatchAction::Keep
        );
        assert!(!watch.stale);
        assert_eq!(watch.stale_backoff, STALE_BACKOFF_FIRST);
        assert_eq!(
            watch.observe_stale(base + secs(2), stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn no_staleness_is_reported_before_the_client_has_synced() {
        let (mut watch, base) = synced(None);
        assert_eq!(
            watch.observe_stale(base, None, LIMIT, true),
            WatchAction::Keep
        );
        assert!(!watch.stale);
    }

    #[test]
    fn a_stale_head_flags_the_state_even_when_another_trigger_rebuilt() {
        let (mut watch, base) = synced(None);
        assert_eq!(
            watch.observe_stale(base, stale_age(), LIMIT, false),
            WatchAction::Keep
        );
        assert!(watch.stale);
        assert_eq!(
            watch.observe_stale(base, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
    }

    #[test]
    fn stale_rebuilds_spend_the_one_shot_budget() {
        let (mut watch, base) = synced(Some(1));
        assert_eq!(
            watch.observe_stale(base, stale_age(), LIMIT, true),
            WatchAction::Rebuild
        );
        assert_eq!(
            watch.observe_stale(base + STALE_BACKOFF_FIRST, stale_age(), LIMIT, true),
            WatchAction::GiveUp
        );
        assert!(watch.given_up);
    }

    #[test]
    fn a_one_shot_rebuilds_once_then_gives_up() {
        let (mut watch, base) = synced(Some(1));
        assert_eq!(watch.observe(base, Exchange::Silent), WatchAction::Keep);
        assert_eq!(
            watch.observe(base + WEDGE_WINDOW, Exchange::Silent),
            WatchAction::Rebuild
        );
        assert!(!watch.given_up);
        let again = base + WEDGE_WINDOW + secs(1);
        assert_eq!(watch.observe(again, Exchange::Silent), WatchAction::Keep);
        assert_eq!(
            watch.observe(again + WEDGE_WINDOW, Exchange::Silent),
            WatchAction::GiveUp
        );
        assert!(watch.given_up);
        assert_eq!(
            watch.observe(again + WEDGE_WINDOW + secs(1), Exchange::Ended),
            WatchAction::Keep
        );
    }

    #[test]
    fn a_finalized_head_below_the_trusted_one_is_refused() {
        let trusted = [7u8; 32];
        assert!(check_not_below_floor(None, 3, [1u8; 32]).is_ok());
        assert!(check_not_below_floor(Some((10, trusted)), 10, trusted).is_ok());
        assert!(check_not_below_floor(Some((10, trusted)), 11, [1u8; 32]).is_ok());
        assert!(check_not_below_floor(Some((10, trusted)), 9, trusted).is_err());
    }

    #[test]
    fn a_different_block_at_the_trusted_number_is_refused() {
        let trusted = [7u8; 32];
        let other = [8u8; 32];
        assert!(check_not_below_floor(Some((10, trusted)), 10, other).is_err());
    }

    /// A source whose JSON-RPC answers report `head` (number, block hash), so
    /// the real `observed_finalized_head` read path runs against it.
    fn source_reporting(head: Arc<Mutex<(u64, [u8; 32])>>) -> LightClientSource {
        let (commands, mut requests) = mpsc::unbounded_channel::<RpcCommand>();
        tokio::spawn(async move {
            while let Some(command) = requests.recv().await {
                let (number, hash) = *head.lock().unwrap();
                let request: serde_json::Value =
                    serde_json::from_str(&command.request).expect("a JSON request");
                let result = match request["method"].as_str() {
                    Some("chain_getFinalizedHead") => {
                        serde_json::json!(format!("0x{}", hex::encode(hash)))
                    }
                    Some("chain_getHeader") => {
                        serde_json::json!({ "number": format!("0x{number:x}") })
                    }
                    other => panic!("unexpected method {other:?}"),
                };
                let text =
                    serde_json::json!({ "jsonrpc": "2.0", "id": command.id, "result": result })
                        .to_string();
                let _ = command.responder.send(Ok(text));
            }
        });
        LightClientSource {
            state_root_hash: None,
            expected: ExpectedRuntimeVersion {
                spec_version: EXPECTED_SPEC_VERSION,
                transaction_version: EXPECTED_TRANSACTION_VERSION,
            },
            max_finality_lag: agent_core::DEFAULT_MAX_FINALITY_LAG,
            max_finality_stale: Duration::from_secs(agent_core::DEFAULT_MAX_FINALITY_STALE_SECS),
            commands,
            next_id: std::sync::atomic::AtomicU64::new(1),
            tracker: Arc::new(Mutex::new(FinalityTracker::new())),
            signing_genesis: Mutex::new(None),
            submit_ledger: crate::submit::SubmitLedger::default(),
            eclipse: None,
        }
    }

    #[tokio::test]
    async fn reading_the_head_applies_the_floor() {
        let head = Arc::new(Mutex::new((10u64, [1u8; 32])));
        let source = source_reporting(Arc::clone(&head));
        let trusted = source
            .observed_finalized_head()
            .await
            .expect("the first head is trusted");
        assert_eq!(trusted.number, 10);

        // A lower head is refused through the real read path.
        *head.lock().unwrap() = (9, [2u8; 32]);
        assert!(source.observed_finalized_head().await.is_err());

        // The same number with another block is refused.
        *head.lock().unwrap() = (10, [3u8; 32]);
        assert!(source.observed_finalized_head().await.is_err());

        // The trusted block again, and a higher head, are accepted.
        *head.lock().unwrap() = (10, [1u8; 32]);
        assert!(source.observed_finalized_head().await.is_ok());
        *head.lock().unwrap() = (11, [4u8; 32]);
        assert_eq!(source.observed_finalized_head().await.unwrap().number, 11);
    }
}
