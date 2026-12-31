//! The [`ChainVerifier`] seam (design §3.5) and the readiness gates (design
//! §3.2, ADR-044 §1's runtime-compatibility rule and §5's chain lag gate).
//!
//! The trait is transport-agnostic: the embedded light client
//! ([`crate::source_light`]) and the operator's own node
//! ([`crate::source_operator`]) implement the same finalized-read surface, so
//! slice 2's four pre-deploy checks and the confirmation flow are written
//! once against this seam and are identical for both sources.
//!
//! **Finalized-only, always.** Every read here targets the source's verified
//! finalized head (ADR-044 §2's rule): a reorg can never invalidate a
//! decision already made against a finalized head.

use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::codec::{Lease, SchedulingRecord};

/// A verified finalized head: block hash + number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizedHead {
    pub hash: [u8; 32],
    pub number: u64,
}

/// The runtime version a finalized head reports (the two fields the
/// exact-match gate consumes -- design §3.2, ADR-044 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeVersionInfo {
    pub spec_version: u32,
    pub transaction_version: u32,
}

/// What a source reports about its finality freshness (design §4.3 concept
/// 1). `announced` is the best block the source's peers announce (the light
/// client's latest-known best block; the operator node's `chain_getHeader`
/// height); `finalized_head_stale` is how long the finalized head has not
/// advanced as observed by this Agent -- the wall-clock half of ADR-044 §5's
/// gate, which catches a total finality stall that a block-count lag alone
/// would miss (withholding peers can freeze both numbers equally).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LagStatus {
    pub finalized: FinalizedHead,
    pub announced: Option<FinalizedHead>,
    pub finalized_head_stale: Option<Duration>,
}

/// Finality-tracking state shared by both sources (design §4.3 concept 1,
/// D1 of PR #273's review: the operator source measures the wall-clock half
/// too -- a frozen node whose best == finalized but whose head is old passes
/// a block-count-only gate). Updated on every finalized-head observation:
/// records when the finalized head's number last advanced.
#[derive(Debug)]
pub(crate) struct FinalityTracker {
    last_number: u64,
    /// The block hash at `last_number`, when the head was recorded with one.
    last_hash: Option<[u8; 32]>,
    last_advance: Instant,
    initialized: bool,
}

impl FinalityTracker {
    pub(crate) fn new() -> Self {
        Self {
            last_number: 0,
            last_hash: None,
            last_advance: Instant::now(),
            initialized: false,
        }
    }

    /// Records a finalized head by number and block hash. The hash is kept
    /// with the floor, so a later head at the same number must be the same block.
    pub(crate) fn record_head(&mut self, number: u64, hash: [u8; 32], now: Instant) -> Duration {
        if !self.initialized || number > self.last_number {
            self.last_hash = Some(hash);
        }
        self.observe(number, now)
    }

    /// The highest finalized head this source has trusted, once it has seen one:
    /// its number and block hash. A rebuilt client may not report a head below it,
    /// or a different block at the same number.
    pub(crate) fn floor(&self) -> Option<(u64, [u8; 32])> {
        match (self.initialized, self.last_hash) {
            (true, Some(hash)) => Some((self.last_number, hash)),
            _ => None,
        }
    }

    /// Records an observation of the finalized head's number; returns how
    /// long ago the head last advanced (zero right after an advance).
    pub(crate) fn observe(&mut self, number: u64, now: Instant) -> Duration {
        if !self.initialized || number > self.last_number {
            self.last_number = number;
            self.last_advance = now;
            self.initialized = true;
        }
        now.saturating_duration_since(self.last_advance)
    }

    /// The staleness since the finalized head last advanced, `None` before
    /// the first observation.
    pub(crate) fn staleness(&self, now: Instant) -> Option<Duration> {
        self.initialized
            .then(|| now.saturating_duration_since(self.last_advance))
    }
}

/// The runtime versions this Agent build was compiled for -- the exact-match
/// gate's expected side (design §3.5's `supported_spec_versions`, ADR-044
/// §1's runtime-compatibility rule, the Control Plane bridge's
/// `supportedSpecVersion` rule extended to the Agent).
///
/// **Build constants, not config** (issue #276 item 1): the Agent decodes
/// `Leases`/`ScheduledLeases`/`DeployConfirmations` with fixed layouts and
/// signs `confirm_deployed_by_provider`/`abandon_unstarted_lease` with fixed
/// pallet/call indices -- all valid for exactly one runtime. While the
/// expected versions were operator-editable config, editing them to "match a
/// newer chain" bypassed the only defence against silently mis-decoding the
/// lease that authorizes a deploy (and, in `pull` mode, against autonomous
/// signed writes). A runtime bump is therefore an Agent REBUILD: update
/// these two constants, the golden-byte fixtures in
/// `crates/agent-chain/testdata/runtime-fixtures/`, and redeploy. The drift
/// tests below (`expected_spec_version_matches_the_runtime_source` /
/// `expected_transaction_version_matches_the_runtime_source`) fail the build
/// when these constants fall behind `blockchain/runtime/src/lib.rs` -- the
/// Rust mirror of control-plane's `TestSupportedSpecVersionMatchesRuntime`.
///
/// The values track `origin/main`'s runtime: spec 20 / transaction 12
/// (#333, below). Before that: spec 19 / transaction 11
/// (#231 slice 6/6, ADR-047 §7 step 4: pallet-rewards loses calculate_reward
/// (call_index 0, a hole) and RewardOrigin -- a call REMOVAL moves
/// transaction_version 10 -> 11 under #255's rule; no layout this Agent
/// decodes or signs changed, so the golden-byte fixtures do not move.
/// Before that: spec 18 / transaction 10 (#231 slice 3/6, ADR-047 §4 + Amendment 1 + Amendment 2 --
/// settle_provider_reward: pallet-rewards gains the permissionless
/// settle_provider_reward (call_index 2), a NEW call encoding joins the
/// chain's call space, so transaction_version moves 9 -> 10 under #255's
/// rule; pallet-escrow's EscrowRecord gains the block-number field
/// last_period_end_block (a storage-layout change behind the versioned
/// MigrateEscrowPeriodBlock) -- no layout this Agent decodes or signs
/// changed, so the golden-byte fixtures do not move. Before that:
/// #231 slice 2/6, ADR-047 §3 -- remove root-issued challenges:
/// pallet-availability loses `issue_challenge` (call_index 1) and
/// `submit_response` (call_index 2) and their storage; the call REMOVALS
/// change the chain's call encoding, so transaction_version moves 8 -> 9
/// under #255's rule. `submit_proof` keeps call_index 3 -- the hole is
/// not a renumbering -- and none of the layouts this Agent decodes or
/// signs changed, so the golden-byte fixtures do not move. Before that:
/// #231 slice 1, ADR-047 §2 -- RoundSeed: pallet-network-validator's
/// per-round committee seed -- the RoundSeed storage map, the
/// on_initialize hook that writes parent_hash at each round's first
/// block, and committee()'s draw folding the seed in. A storage + logic
/// change with NO call-encoding change, so transaction_version stayed 8
/// and the golden-byte fixtures did not move. Before that: #230's ADR-046 (the fee
/// mechanism -- ChargeTransactionPayment replaces ChargeTip, the tip's
/// wire format kept, the extension's identity changed, which is what
/// transaction_version signals -- the MORTAL-only era
/// (CheckMortalEra refuses Immortal; the signature payload binds the
/// anchor block's hash instead of the genesis an Immortal era
/// contributed -- this Agent's codec signs that shape), the §3
/// deposits + §4 pending bound, and the §2 duty refunds; renumbered at
/// integration per the owner's 2026-12-09 directive: #295 (the escrow
/// legacy quarantine) landed the 13/6 -> 14/7 bump first, so that PR
/// took main+1 = 15/8 (the convention #291's renumber note
/// established)). Before that: #229 slice 2's
/// 12 -> 13 / 5 -> 6: schedule_workload re-encoded with ADR-045 §4's
/// bounded `delivery` argument plus the DeliveryLocators storage and the
/// #252 hook's third effect; #229 slice 1's 11 -> 12 / 4 -> 5 -- two new
/// call encodings plus a re-encoded schedule_workload, renumbered at
/// integration after #294 merged first; #285's 10 -> 11 for #275's
/// runtime-code change that had landed under spec 10; and the #264 bump
/// to 7/4 plus the #268/#269/#272 bumps that followed it on main.
///
/// Issue #333 (ADR-049 stage A): 18/10 -> 20/12 -- the inert
/// pallet-governance joins the runtime at pallet index 21 (new calls, so
/// transaction_version moves; 19/11 is PR #354's, this change is numbered on
/// top of it). No call this Agent signs changes.
/// Issue #334 (ADR-049 stage B): 20 -> 21 -- five adjudication origins become
/// governance-OR-root; no call is re-encoded, transaction_version stays 12.
/// Issue #335 (ADR-049 stage C): 21/12 -> 22/13 -- provider-registry gains
/// `activate` (call_index 7, a new call encoding). No call this Agent signs changes.
/// Issue #336 (ADR-049 stage D part 1): 22 -> 23 -- the sudo key can no longer
/// upgrade the runtime or rotate itself; no call is re-encoded (transaction
/// version stays 13).
/// Issue #337 (ADR-049 §2 slice 1): 23/13 -> 24/14 -- resource-market loses
/// its three root-gated `_for` calls (call_index 2, 3, 5); this Agent now
/// signs its own `announce_offer`.
/// ADR-045 Amendment 2 (issue #337, the signed lease lifecycle): 25/15 -> 26/16 --
/// pallet-lease loses the root-gated `update_lease_state` (call_index 1, retired)
/// and gains the provider-signed `activate_lease` (call_index 3, `Created ->
/// Active`), plus `expire_lease` (4), `dispute_lease` (5) and
/// `resolve_lease_dispute` (6). This Agent now signs `activate_lease` itself
/// ([`crate::submit::activate_lease_call`]).
/// ADR-049 Amendment 3 (issue #337): 26 -> 27 (transaction version stays 16) --
/// pallet-provider-registry loses `StatusOrigin`; provider verification is a
/// governance act and `set_status(Verified -> Active)` is refused for every
/// origin. No call is re-encoded.
/// ADR-029 Amendment 1: 28/17 -> 29/18 -- pallet-escrow's calls change shape.
/// This Agent signs none of them; its pins move with the runtime.
/// spec_version 30 -> 31, transaction_version 19 -> 20: ADR-049 Amendment 4
/// (new calls Governance::admit_validator and remove_member).
/// ADR-045 Amendment 7: 31/20 -> 32/21 -- the tenant cancels an unstarted
/// lease (new call). This Agent does not sign it.
/// 32/21 -> 33/21: the runtime gains the `finality-recovery` build feature.
/// ADR-049 Amendment 6: 33/21 -> 34/22 -- pallet-keys. The Agent's calls are
/// not re-encoded.
/// 34/22 -> 35/22: measured call weights.
/// 35/22 -> 36/23: schedule_replica_group (ADR-038 Amendments 1 and 2). This
/// Agent does not sign it.
/// 36/23 -> 37/24: pallet-mesh (ADR-065). No call this Agent signs changes.
/// 37/24 -> 38/25: the Agent signs declare_offer_gpu and reads the GPUs reserved
/// for a lease (ADR-054). It signs none of the calls of pallet-storage (ADR-074),
/// pallet-queue-registry (ADR-073), pallet-epoch (ADR-076) or pallet-gateway
/// (ADR-069).
/// 38/25 -> 39/26: the validators' clear_round and the gateway's update. No call
/// this Agent signs changes. 39 -> 40: a metering statement names its chain
/// (ADR-029 Amendment 3). 40 -> 41: storage for ended governance proposals
/// (ADR-049 Amendment 7). 41/26 -> 42/27: submit_proof is removed (ADR-047
/// Amendment 6); this Agent never signed it. 42/27 -> 43/27: a validator's
/// suspension follows its account (ADR-018 Amendment 1); no call changes.
/// 43/27 -> 44/28: storage commitments and the validators' service addresses
/// (ADR-080); this Agent signs none of their calls yet. 44/28 -> 45/29: a
/// dispute ruling names the score (ADR-018 Amendment 2) and an ended lease says
/// why (ADR-045 Amendment 10); no call this Agent signs changes. 45 -> 46: a
/// ruling that upholds a dispute sets the score (ADR-018 Amendment 3).
/// 46 -> 47: what a signed call costs (ADR-046 Amendment 3).
/// 47 -> 48: rules corrected after a review; no call changes.
/// 48 -> 49 / 29 -> 30: pallet-authorities (ADR-085); the Agent signs none of its calls.
/// 49 -> 50 / 30 -> 31: a deposit for each queue record (ADR-073 Amendment 4); the Agent signs no queue call.
pub const EXPECTED_SPEC_VERSION: u32 = 50;
pub const EXPECTED_TRANSACTION_VERSION: u32 = 31;

/// The runtime version pair an Agent build was compiled for (see
/// [`EXPECTED_SPEC_VERSION`]/[`EXPECTED_TRANSACTION_VERSION`]): what a source
/// reports about the finalized chain is compared against these, exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedRuntimeVersion {
    pub spec_version: u32,
    pub transaction_version: u32,
}

/// Why the readiness gate refused (design §3.2: every refusal names its
/// check; never a silent continuation).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadinessRefusal {
    #[error("no finalized head: the chain source has not synced a finalized block yet")]
    NoFinalizedHead,
    #[error("runtime spec_version mismatch: chain reports {actual}, this Agent was built for {expected}")]
    SpecVersionMismatch { expected: u32, actual: u32 },
    #[error("runtime transaction_version mismatch: chain reports {actual}, this Agent was built for {expected}")]
    TransactionVersionMismatch { expected: u32, actual: u32 },
    #[error("finality lag {lag} blocks exceeds MaxFinalityLag {max}: the finalized view is too stale to act on")]
    FinalityLag { lag: u64, max: u64 },
    #[error("finalized head has not advanced for {stale_secs}s (bound {bound_secs}s): finality appears stalled")]
    FinalityStalled { stale_secs: u64, bound_secs: u64 },
    #[error("ECLIPSE_RISK: {boot_peers} distinct boot peers (minimum {minimum}), chain spec pinned: {pinned}; new deployments are refused until the minimum and a pin are met (ADR-044 Amendment 5)")]
    EclipseRisk {
        boot_peers: usize,
        minimum: usize,
        pinned: bool,
    },
}

/// The readiness gate as a pure function (design §3.2 check 0): runtime
/// version exact-match, then the lag gate. Testable without any node.
///
/// Lag semantics (ADR-044 §5, design §4.3): refuse while the finalized head
/// is more than `max_finality_lag` blocks behind what peers announce, or the
/// finalized head has not advanced for longer than `max_finality_stale`.
/// Lifts the moment either recovers -- the gate is re-evaluated per call,
/// never latched.
pub fn check_readiness(
    version: &RuntimeVersionInfo,
    expected: &ExpectedRuntimeVersion,
    lag: &LagStatus,
    max_finality_lag: u64,
    max_finality_stale: Duration,
) -> Result<(), ReadinessRefusal> {
    if version.spec_version != expected.spec_version {
        return Err(ReadinessRefusal::SpecVersionMismatch {
            expected: expected.spec_version,
            actual: version.spec_version,
        });
    }
    if version.transaction_version != expected.transaction_version {
        return Err(ReadinessRefusal::TransactionVersionMismatch {
            expected: expected.transaction_version,
            actual: version.transaction_version,
        });
    }
    check_finality(lag, max_finality_lag, max_finality_stale)
}

/// The lag gate alone (ADR-044 §5): the finalized head is neither too many blocks behind the announced one nor
/// too long without moving. For a check that reads the chain and does not depend on the runtime's version.
pub fn check_finality(
    lag: &LagStatus,
    max_finality_lag: u64,
    max_finality_stale: Duration,
) -> Result<(), ReadinessRefusal> {
    if let Some(announced) = lag.announced {
        let lag_blocks = announced.number.saturating_sub(lag.finalized.number);
        if lag_blocks > max_finality_lag {
            return Err(ReadinessRefusal::FinalityLag {
                lag: lag_blocks,
                max: max_finality_lag,
            });
        }
    }
    if let Some(stale) = lag.finalized_head_stale {
        if stale > max_finality_stale {
            return Err(ReadinessRefusal::FinalityStalled {
                stale_secs: stale.as_secs(),
                bound_secs: max_finality_stale.as_secs(),
            });
        }
    }
    Ok(())
}

/// The parameters of `state_queryStorageAt(keys, hash)`.
pub(crate) fn query_storage_params(keys: &[Vec<u8>], head: &FinalizedHead) -> serde_json::Value {
    let keys: Vec<String> = keys
        .iter()
        .map(|key| format!("0x{}", hex::encode(key)))
        .collect();
    serde_json::json!([keys, format!("0x{}", hex::encode(head.hash))])
}

/// The answer to `state_queryStorageAt`: one change set, of the asked block, with
/// `[key, value or null]` pairs in any order. A key it leaves out is an error,
/// never an absent value.
pub(crate) fn parse_query_storage_response(
    keys: &[Vec<u8>],
    head: &FinalizedHead,
    value: &serde_json::Value,
) -> Result<Vec<Option<Vec<u8>>>, ChainError> {
    let malformed =
        |what: &str| ChainError::MalformedResponse(format!("state_queryStorageAt: {what}"));
    let bytes = |value: &serde_json::Value| {
        let text = value.as_str().ok_or_else(|| malformed("expected hex"))?;
        hex::decode(text.strip_prefix("0x").unwrap_or(text))
            .map_err(|error| malformed(&error.to_string()))
    };
    let set = match value.as_array().map(Vec::as_slice) {
        Some([set]) => set,
        _ => return Err(malformed("expected one change set")),
    };
    if bytes(&set["block"])? != head.hash {
        return Err(malformed("the answer is of another block"));
    }
    let changes = set["changes"]
        .as_array()
        .ok_or_else(|| malformed("no changes"))?;
    let mut found = std::collections::HashMap::with_capacity(changes.len());
    for change in changes {
        let value = match &change[1] {
            serde_json::Value::Null => None,
            value => Some(bytes(value)?),
        };
        found.insert(bytes(&change[0])?, value);
    }
    keys.iter()
        .map(|key| {
            found
                .get(key)
                .cloned()
                .ok_or_else(|| malformed("a key has no answer"))
        })
        .collect()
}

/// Parses a `state_getKeysPaged` JSON-RPC result: an array of `0x`-prefixed
/// hex key strings. Shared by both sources' enumeration implementations so
/// the response contract (and its refusals) is written once.
pub(crate) fn parse_keys_response(
    method: &str,
    value: &serde_json::Value,
) -> Result<Vec<Vec<u8>>, ChainError> {
    let entries = value.as_array().ok_or_else(|| {
        ChainError::MalformedResponse(format!("{method}: expected an array of keys"))
    })?;
    let mut keys = Vec::with_capacity(entries.len());
    for entry in entries {
        let text = entry.as_str().ok_or_else(|| {
            ChainError::MalformedResponse(format!("{method}: a key is not a hex string"))
        })?;
        let trimmed = text.strip_prefix("0x").unwrap_or(text);
        let bytes = hex::decode(trimmed)
            .map_err(|error| ChainError::MalformedResponse(format!("{method}: {error}")))?;
        keys.push(bytes);
    }
    Ok(keys)
}

/// The chain-source errors. Every one is a refusal for the caller: a chain
/// read that cannot complete is never a pass (design §3.4's no-silent-
/// fallback rule; AGENTS.md: never report success before authoritative
/// confirmation).
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("chain spec: {0}")]
    ChainSpec(String),
    #[error("chain source configuration: {0}")]
    Source(String),
    #[error("JSON-RPC against the chain source failed: {0}")]
    Rpc(String),
    #[error("chain source response is malformed: {0}")]
    MalformedResponse(String),
    #[error("chain state decode failed: {0}")]
    Decode(#[from] crate::codec::CodecError),
    #[error("chain source endpoint refused: {0}")]
    EndpointRefused(String),
    #[error("chain source timed out")]
    Timeout,
    #[error("chain source is not synced: {0}")]
    NotSynced(String),
    #[error("readiness gate refused: {0}")]
    Readiness(#[from] ReadinessRefusal),
    #[error("{0}")]
    UnsupportedMode(String),
}

/// The chain access seam (design §3.5): finalized reads of the three ADR-044
/// §2 storage items, the runtime version, the finalized head and the lag
/// status -- plus the composed readiness gate slice 2's check 0 calls.
///
/// Implemented by both ADR-044 §1 sources; identical semantics, different
/// trust anchors (the light client verifies GRANDPA finality itself; the
/// operator node is the operator's own trusted node, fenced to loopback /
/// local sockets).
/// The genesis the secret-sync pass checks each lease's binding against: the value
/// the verifier binds after sync (`signing_genesis_hash`). `genesis_hash` is the
/// synchronous view and answers None on a source that binds only after sync (the
/// light source), so the pass must not read it. None = the chain has not answered.
pub async fn bound_genesis_for_sync(verifier: &dyn ChainVerifier) -> Option<[u8; 32]> {
    verifier.signing_genesis_hash().await.ok()
}

#[async_trait]
pub trait ChainVerifier: Send + Sync {
    /// The source's human-readable name (logging/diagnostics).
    fn source_name(&self) -> &'static str;

    /// The submission ledger a real source keeps (see
    /// [`SubmitLedger`](crate::submit::SubmitLedger)). `None` for a double:
    /// it signs with the nonce its read returns.
    fn submit_ledger(&self) -> Option<&crate::submit::SubmitLedger> {
        None
    }

    /// The current verified finalized head.
    async fn finalized_head(&self) -> Result<FinalizedHead, ChainError>;

    /// The runtime version at the finalized head.
    async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError>;

    /// Finality freshness (design §4.3 concept 1).
    async fn lag_status(&self) -> Result<LagStatus, ChainError>;

    /// Read a raw storage value at the verified finalized head. The
    /// finalized-head hash is the block argument of every read (ADR-044 §2's
    /// finalized-only rule). `None` = the key has no value at that head
    /// (OptionQuery/ValueQuery absence), never an error.
    async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError>;

    /// The keys of the active Network Validator set at the verified finalized
    /// head (`pallet_network_validator::ActiveValidatorSet`), each validator's
    /// present key: the set names identities, and a rotated one signs with
    /// another key (ADR-049 Amendment 6). The chain is the only
    /// authority for who may challenge an Agent when the source is a chain
    /// client (ADR-013 amendment, validator allowlist). An absent value is an
    /// empty set, never an error.
    async fn read_active_validator_set(&self) -> Result<Vec<[u8; 32]>, ChainError> {
        let value = self
            .read_storage_finalized(&crate::codec::active_validator_set_storage_key())
            .await?;
        let Some(bytes) = value else {
            return Ok(Vec::new());
        };
        let mut keys =
            crate::codec::decode_active_validator_set(&bytes).map_err(ChainError::Decode)?;
        for key in &mut keys {
            *key = crate::rotation::present_key(self, key).await?;
        }
        Ok(keys)
    }

    /// The values of several storage keys, in the order of `keys`, all read at one
    /// finalized head. The sources answer with one request (`state_queryStorageAt`).
    async fn read_storage_many_finalized(
        &self,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<Vec<u8>>>, ChainError> {
        let mut values = Vec::with_capacity(keys.len());
        for key in keys {
            values.push(self.read_storage_finalized(key).await?);
        }
        Ok(values)
    }

    /// Enumerate storage keys under a prefix at the verified finalized head
    /// (`state_getKeysPaged`), at most `count` per call, optionally resuming
    /// after `start_key` (the pagination seam; `None` = from the beginning of
    /// the prefix's key range). Returns the keys in ascending byte order.
    ///
    /// Phase B's pull watcher (ADR-044 §4) uses it to discover the leases
    /// naming this Agent -- the `ScheduledLeases` map (the on-chain
    /// scheduling path; the storage equivalent of the `WorkloadScheduled`
    /// event) and the `Leases` map (the off-chain path). Finalized-only,
    /// like every read here: a forged or unfinalized lease is never
    /// discoverable through this seam.
    async fn read_storage_keys_paged(
        &self,
        prefix: &[u8],
        count: u32,
        start_key: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, ChainError>;

    /// `pallet_lease::Leases[lease_id]` at the finalized head.
    async fn read_lease(&self, lease_id: u64) -> Result<Option<Lease>, ChainError> {
        let value = self
            .read_storage_finalized(&crate::codec::leases_storage_key(lease_id))
            .await?;
        value
            .map(|bytes| Lease::decode(&bytes))
            .transpose()
            .map_err(ChainError::Decode)
    }

    /// `pallet_scheduling::ScheduledLeases[lease_id]` at the finalized head.
    async fn read_scheduled(&self, lease_id: u64) -> Result<Option<SchedulingRecord>, ChainError> {
        let value = self
            .read_storage_finalized(&crate::codec::scheduled_leases_storage_key(lease_id))
            .await?;
        value
            .map(|bytes| SchedulingRecord::decode(&bytes))
            .transpose()
            .map_err(ChainError::Decode)
    }

    /// `pallet_scheduling::NextLeaseId` at the finalized head: every lease the
    /// chain placed has a lower number. An absent key is 0.
    async fn read_next_lease_id(&self) -> Result<u64, ChainError> {
        let value = self
            .read_storage_finalized(&crate::codec::next_lease_id_storage_key())
            .await?;
        let Some(bytes) = value else { return Ok(0) };
        let bytes = <[u8; 8]>::try_from(bytes.as_slice()).map_err(|_| {
            crate::codec::CodecError::InvalidFormat(format!(
                "NextLeaseId value is {} bytes, expected 8",
                bytes.len()
            ))
        })?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// `pallet_scheduling::ScheduledGpus[lease_id]` at the finalized head:
    /// the whole GPUs the chain reserved. An absent key is 0.
    async fn read_scheduled_gpus(&self, lease_id: u64) -> Result<u8, ChainError> {
        let value = self
            .read_storage_finalized(&crate::codec::scheduled_gpus_storage_key(lease_id))
            .await?;
        match value.as_deref() {
            None => Ok(0),
            Some([count]) => Ok(*count),
            Some(bytes) => Err(ChainError::Decode(crate::codec::CodecError::InvalidFormat(
                format!("ScheduledGpus value is {} bytes, expected 1", bytes.len()),
            ))),
        }
    }

    /// `pallet_scheduling::DeployConfirmations[lease_id]` at the finalized
    /// head: the confirming block number, `0` = unconfirmed (ValueQuery
    /// default -- an absent key reads as 0, not as an error).
    async fn read_confirmation(&self, lease_id: u64) -> Result<u32, ChainError> {
        let value = self
            .read_storage_finalized(&crate::codec::deploy_confirmations_storage_key(lease_id))
            .await?;
        match value {
            Some(bytes) => Ok(crate::codec::decode_deploy_confirmation(&bytes)?),
            None => Ok(0),
        }
    }

    /// The genesis BLOCK hash extrinsic signatures are bound to (ADR-044
    /// §7's domain-binding value, design §4.2). The async companion of
    /// [`ChainVerifier::genesis_hash`]: the operator-node source answers its
    /// construction-bound value immediately; the light-client source reads
    /// `chain_getBlockHash(0)` once (post-sync) and caches it, refusing with
    /// `NotSynced` until the chain answers -- a signature is never computed
    /// over an unbound or zero genesis hash.
    async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError>;

    /// Block 0's hash as the source answers it now. An operator's node can be
    /// wiped and started on a new chain behind the same address while the Agent
    /// runs, so that source asks again. A source tied to its chain spec keeps
    /// this default.
    async fn current_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
        self.signing_genesis_hash().await
    }

    /// The account's nonce at the finalized head (`system_accountNextIndex`,
    /// design §4.2): the sequential submission counter the confirmation
    /// submitter fetches per extrinsic. Read through the source's own
    /// verified channel -- never a separate RPC client.
    async fn account_nonce(&self, account: &[u8; 32]) -> Result<u64, ChainError>;

    /// ADR-044 §2's write channel (design §4.2): submit a fully signed
    /// extrinsic through THIS source's own transport. The light-client
    /// source hands it to smoldot-light's transactions service, which
    /// gossips it to the chain spec's boot peers over p2p -- the same trust
    /// anchor as its reads, no separate full-node RPC endpoint on the
    /// default path; the operator-node source relays it over JSON-RPC
    /// `author_submitExtrinsic` to the operator's own node.
    ///
    /// `Ok(())` means the transaction was ACCEPTED FOR RELAY by the source's
    /// channel -- never that it was included: per design §4.4 the evidence
    /// of inclusion is always a re-read of the effect from verified
    /// finalized state, which the submitter does. A relay peer can drop or
    /// delay a transaction, never forge its effect.
    async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError>;

    /// Check 0 (design §3.2): the readiness gate -- runtime version
    /// exact-match against the configured expected versions, then the lag
    /// gate. Any failure is an explicit refusal carrying the reason class.
    async fn readiness(&self) -> Result<(), ChainError> {
        let version = self.runtime_version().await?;
        let lag = self.lag_status().await?;
        let expected = self.expected_runtime_version();
        let max_finality_lag = self.max_finality_lag();
        let max_finality_stale = self.max_finality_stale();
        check_readiness(
            &version,
            &expected,
            &lag,
            max_finality_lag,
            max_finality_stale,
        )
        .map_err(ChainError::Readiness)?;
        match crate::eclipse::eclipse_refusal(self.eclipse_guard().as_ref()) {
            Some(refusal) => Err(ChainError::Readiness(refusal)),
            None => Ok(()),
        }
    }

    /// The runtime versions this verifier accepts. Build-time constants
    /// (`EXPECTED_SPEC_VERSION` / `EXPECTED_TRANSACTION_VERSION`, issue #276)
    /// -- NOT configurable: the fixed decode layouts (Lease 105 B,
    /// SchedulingRecord 88 B, DeployConfirmations 4 B) are valid for exactly
    /// one runtime, so the gate must not be retunable by config (design §3.5,
    /// amended by #276). The lag/staleness bounds remain configurable.
    fn expected_runtime_version(&self) -> ExpectedRuntimeVersion;

    /// `MaxFinalityLag` in blocks (ADR-044 §5; config-driven, default 20).
    fn max_finality_lag(&self) -> u64;

    /// The wall-clock half of the lag gate (ADR-044 §5's "or older than a
    /// wall-clock bound"): the finalized head must have advanced within this
    /// window.
    fn max_finality_stale(&self) -> Duration;

    /// ADR-044 Amendment 5: the eclipse rule's state for this source. `None`
    /// for a source with no boot peers (the operator node).
    fn eclipse_guard(&self) -> Option<crate::eclipse::EclipseGuard> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lag_status(finalized: u64, announced: Option<u64>, stale: Option<Duration>) -> LagStatus {
        LagStatus {
            finalized: FinalizedHead {
                hash: [1u8; 32],
                number: finalized,
            },
            announced: announced.map(|number| FinalizedHead {
                hash: [2u8; 32],
                number,
            }),
            finalized_head_stale: stale,
        }
    }

    fn expected() -> ExpectedRuntimeVersion {
        // The shipped build constants (issue #276 item 1): the gate's
        // expected side is compiled in, never configured. The fixtures below
        // stand in for "what this build expects" by construction.
        ExpectedRuntimeVersion {
            spec_version: EXPECTED_SPEC_VERSION,
            transaction_version: EXPECTED_TRANSACTION_VERSION,
        }
    }

    fn version(spec: u32, tx: u32) -> RuntimeVersionInfo {
        RuntimeVersionInfo {
            spec_version: spec,
            transaction_version: tx,
        }
    }

    // --- spec-version exact-match gate (design §3.2, ADR-044 required test 8)

    #[test]
    fn matching_runtime_version_passes() {
        let result = check_readiness(
            &version(EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION),
            &expected(),
            &lag_status(100, Some(105), Some(Duration::from_secs(5))),
            20,
            Duration::from_secs(60),
        );
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn spec_version_mismatch_is_refused() {
        // The pure gate refuses any chain version that is not the expected
        // one -- whatever the expected side carries (the production expected
        // side is the build constant; a fixture with different values proves
        // the comparison, not a config path: no config path exists anymore,
        // issue #276 item 1).
        let error = check_readiness(
            &version(6, 3),
            &expected(),
            &lag_status(100, Some(100), None),
            20,
            Duration::from_secs(60),
        )
        .expect_err("spec 6 against the build constant must refuse");
        assert!(matches!(
            error,
            ReadinessRefusal::SpecVersionMismatch {
                expected: EXPECTED_SPEC_VERSION,
                actual: 6
            }
        ));
        // And the mirror: an expected 6/3 (a build compiled for the
        // pre-#264 runtime) accepts a 6/3 chain -- the gate compares, it
        // does not hard-code.
        assert!(check_readiness(
            &version(6, 3),
            &ExpectedRuntimeVersion {
                spec_version: 6,
                transaction_version: 3,
            },
            &lag_status(1, None, None),
            20,
            Duration::from_secs(60),
        )
        .is_ok());
    }

    #[test]
    fn transaction_version_mismatch_is_refused() {
        let error = check_readiness(
            // The expected SPEC (so the gate reaches the TRANSACTION
            // comparison) with a wrong tx version.
            &version(EXPECTED_SPEC_VERSION, 3),
            &expected(),
            &lag_status(100, Some(100), None),
            20,
            Duration::from_secs(60),
        )
        .expect_err("tx 3 against the build constant must refuse");
        assert!(matches!(
            error,
            ReadinessRefusal::TransactionVersionMismatch {
                expected: EXPECTED_TRANSACTION_VERSION,
                actual: 3
            }
        ));
    }

    // --- the build-constant drift guard (issue #276 item 1) -----------------
    //
    // EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION are hand-maintained
    // copies of blockchain/runtime/src/lib.rs's real spec_version /
    // transaction_version -- the same bug class issue #123 found on the Go
    // side (a runtime bump forgot the constant; nothing caught it until a
    // live chain write failed). This test is the Rust mirror of control-plane
    // blockchainbridge's TestSupportedSpecVersionMatchesRuntime /
    // TestSupportedTransactionVersionMatchesRuntime: it reads the runtime
    // source directly and fails on mismatch, so a bump that forgets the
    // Agent side fails here instead of at a deploy refusal in the field.
    //
    // Like the Go test, this is a deliberate line-scan, not a Rust parser:
    // it anchors on the `pub const VERSION: RuntimeVersion = RuntimeVersion
    // {` literal, scans to the literal's closing `};`, and reads the two
    // fields inside that block only -- never a whole-file search (which would
    // silently validate against the first spec_version-shaped occurrence
    // anywhere in the file). If the literal is ever restructured, these
    // patterns fail loudly and need updating, exactly as the Go test's do.

    /// Reads blockchain/runtime/src/lib.rs (sibling workspace, via
    /// CARGO_MANIFEST_DIR -- the same cross-directory read the Go drift test
    /// does with runtime.Caller). agent-chain sits at
    /// `<repo>/provider-agent/crates/agent-chain`, so the repo root is three
    /// levels up.
    fn runtime_declared_version(field: &str) -> u32 {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../blockchain/runtime/src/lib.rs");
        let contents = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!(
                "could not read blockchain/runtime/src/lib.rs at {}: {error}\n\
                 this test assumes provider-agent/ and blockchain/ are sibling directories \
                 checked out from the same repo; if that is not the case here, the drift \
                 guard needs a different way to obtain the runtime's version fields rather \
                 than being skipped silently",
                path.display()
            )
        });

        // Anchor: the line opening the VERSION literal (the first one, as
        // the Go test's regex does; the literal contains no nested braces,
        // so its `};` terminator is unambiguous).
        let mut block = Vec::new();
        let mut inside = false;
        for line in contents.lines() {
            let trimmed = line.trim();
            if !inside {
                if trimmed == "pub const VERSION: RuntimeVersion = RuntimeVersion {" {
                    inside = true;
                }
                continue;
            }
            block.push(trimmed.to_string());
            if trimmed == "};" {
                break;
            }
        }
        assert!(
            inside && !block.is_empty(),
            "could not find the `pub const VERSION: RuntimeVersion = RuntimeVersion {{ ... }};` \
             literal in blockchain/runtime/src/lib.rs; it may have been restructured -- \
             update runtime_declared_version to match its new shape"
        );

        // The field, inside the anchored block only: exactly one
        // `{field}: <digits>` line, or a loud failure (never a guess).
        let prefix = format!("{field}:");
        let mut found: Option<u32> = None;
        for line in &block {
            if let Some(value) = line.strip_prefix(&prefix) {
                let value = value.trim().trim_end_matches(',').trim();
                let parsed: u32 = value.parse().unwrap_or_else(|_| {
                    panic!(
                        "blockchain/runtime/src/lib.rs's `{field}: {value}` is not an integer \
                         -- the VERSION literal was restructured; update runtime_declared_version"
                    )
                });
                assert!(
                    found.is_none(),
                    "blockchain/runtime/src/lib.rs's VERSION literal declares `{field}` more \
                     than once -- the drift guard needs an unambiguous value"
                );
                found = Some(parsed);
            }
        }
        found.unwrap_or_else(|| {
            panic!(
                "could not find a `{field}: N` field inside the VERSION literal in \
                 blockchain/runtime/src/lib.rs; it may have been restructured -- update \
                 runtime_declared_version"
            )
        })
    }

    #[test]
    fn expected_spec_version_matches_the_runtime_source() {
        let declared = runtime_declared_version("spec_version");
        assert_eq!(
            declared, EXPECTED_SPEC_VERSION,
            "blockchain/runtime/src/lib.rs declares spec_version: {declared}, but agent-chain's \
             EXPECTED_SPEC_VERSION is still {EXPECTED_SPEC_VERSION} -- the Agent's fixed \
             decode layouts and call encodings are only valid for the runtime these constants \
             name. Update EXPECTED_SPEC_VERSION (verifier.rs), regenerate the golden-byte \
             fixtures (blockchain: OPENINFRA_REGENERATE_RUNTIME_FIXTURES=1 cargo test -p \
             openinfra-runtime), and rebuild the Agent -- never loosen the gate"
        );
    }

    #[test]
    fn expected_transaction_version_matches_the_runtime_source() {
        let declared = runtime_declared_version("transaction_version");
        assert_eq!(
            declared, EXPECTED_TRANSACTION_VERSION,
            "blockchain/runtime/src/lib.rs declares transaction_version: {declared}, but \
             agent-chain's EXPECTED_TRANSACTION_VERSION is still \
             {EXPECTED_TRANSACTION_VERSION} -- the extrinsic signing payloads are bound to \
             this version pair. Update EXPECTED_TRANSACTION_VERSION (verifier.rs), regenerate \
             the golden-byte fixtures, and rebuild the Agent -- never loosen the gate"
        );
    }

    // --- lag gate (ADR-044 §5, required test 6: refuses when finality
    // stalls, lifts when it resumes) ----------------------------------------

    #[test]
    fn lag_gate_refuses_above_max_and_lifts_when_it_recovers() {
        let max = 20;
        // Lag exactly at the bound: still ready (refuse only when > max).
        assert!(check_readiness(
            &version(EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION),
            &expected(),
            &lag_status(100, Some(120), None),
            max,
            Duration::from_secs(60),
        )
        .is_ok());
        // One block over: refused.
        let error = check_readiness(
            &version(EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION),
            &expected(),
            &lag_status(100, Some(121), None),
            max,
            Duration::from_secs(60),
        )
        .expect_err("lag 21 > 20 must refuse");
        assert!(matches!(
            error,
            ReadinessRefusal::FinalityLag { lag: 21, max: 20 }
        ));
        // Finality resumes: the same gate call passes again (the gate is
        // re-evaluated per call, never latched).
        assert!(check_readiness(
            &version(EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION),
            &expected(),
            &lag_status(121, Some(125), Some(Duration::from_secs(2))),
            max,
            Duration::from_secs(60),
        )
        .is_ok());
    }

    #[test]
    fn wall_clock_stall_gate_refuses_and_lifts() {
        // A total stall freezes announced and finalized equally -- the
        // block-count lag stays 0, and only the wall-clock bound catches it
        // (ADR-044 §5's "or older than a wall-clock bound").
        let error = check_readiness(
            &version(EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION),
            &expected(),
            &lag_status(100, Some(100), Some(Duration::from_secs(61))),
            20,
            Duration::from_secs(60),
        )
        .expect_err("a 61s-old finalized head must refuse");
        assert!(matches!(
            error,
            ReadinessRefusal::FinalityStalled {
                stale_secs: 61,
                bound_secs: 60
            }
        ));
        // It lifts when the head advances (staleness resets).
        assert!(check_readiness(
            &version(EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION),
            &expected(),
            &lag_status(101, Some(101), Some(Duration::from_secs(1))),
            20,
            Duration::from_secs(60),
        )
        .is_ok());
    }

    #[test]
    fn no_announced_head_yet_is_not_a_lag_refusal() {
        // Before the first peer announcement there is no lag measurement;
        // the gate must not fabricate one (the caller's sync check covers
        // "not synced yet" -- design §3.2 item 1).
        assert!(check_readiness(
            &version(EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION),
            &expected(),
            &lag_status(0, None, None),
            20,
            Duration::from_secs(60),
        )
        .is_ok());
    }

    // --- FinalityTracker (shared by both sources; D1 of PR #273's review
    // made the operator source measure the wall-clock half too) -------------

    #[test]
    fn finality_tracker_resets_on_advance_and_holds_on_stall() {
        let mut tracker = FinalityTracker::new();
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

    #[test]
    fn finality_tracker_staleness_is_none_before_the_first_observation() {
        let tracker = FinalityTracker::new();
        assert_eq!(tracker.staleness(Instant::now()), None);
    }

    #[test]
    fn an_answer_for_several_keys_follows_their_order_and_leaves_none_out() {
        let head = FinalizedHead {
            hash: [7; 32],
            number: 9,
        };
        let keys = vec![vec![1u8], vec![2], vec![3]];
        assert_eq!(
            query_storage_params(&keys, &head),
            serde_json::json!([["0x01", "0x02", "0x03"], format!("0x{}", "07".repeat(32))])
        );
        let block = format!("0x{}", "07".repeat(32));
        let answer = serde_json::json!([{
            "block": block,
            "changes": [["0x03", "0xaabb"], ["0x01", null], ["0x02", "0x"]]
        }]);
        assert_eq!(
            parse_query_storage_response(&keys, &head, &answer).expect("complete"),
            [None, Some(vec![]), Some(vec![0xaa, 0xbb])]
        );
        for wrong in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!([{ "block": block, "changes": [["0x01", null], ["0x02", null]] }]),
            serde_json::json!([{ "block": block, "changes": [["0x01", 5], ["0x02", null], ["0x03", null]] }]),
            serde_json::json!([{ "block": format!("0x{}", "08".repeat(32)), "changes": [["0x01", null], ["0x02", null], ["0x03", null]] }]),
        ] {
            assert!(
                parse_query_storage_response(&keys, &head, &wrong).is_err(),
                "{wrong}"
            );
        }
    }

    /// A source like the light one: `genesis_hash` answers None, and the post-sync
    /// binding is only available through `signing_genesis_hash`.
    struct AfterSyncGenesis {
        bound: Option<[u8; 32]>,
    }

    #[async_trait]
    impl ChainVerifier for AfterSyncGenesis {
        fn source_name(&self) -> &'static str {
            "after_sync_genesis"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            unimplemented!()
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            unimplemented!()
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            unimplemented!()
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            unimplemented!()
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!()
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            self.bound
                .ok_or_else(|| ChainError::NotSynced("not synced".into()))
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!()
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!()
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            expected()
        }
        fn max_finality_lag(&self) -> u64 {
            5
        }
        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(7)
        }
    }

    #[tokio::test]
    async fn the_sync_genesis_is_the_post_sync_binding_not_the_sync_view() {
        // A source whose synchronous view is None must still give the sync pass its
        // genesis once the chain has bound it (the light source's real case).
        let synced = AfterSyncGenesis {
            bound: Some([7u8; 32]),
        };
        assert_eq!(bound_genesis_for_sync(&synced).await, Some([7u8; 32]));
        // Before the chain answers, the pass has no genesis and must skip, not guess.
        let unsynced = AfterSyncGenesis { bound: None };
        assert_eq!(bound_genesis_for_sync(&unsynced).await, None);
    }
}
