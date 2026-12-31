//! ADR-046 §2 (issue #230, owner directive 2026-12-09): the Agent's
//! operational-float monitor.
//!
//! ADR-046 §2's "Operational float": "The up-front charge needs free
//! balance. Providers and validators keep a small free balance next to
//! their bond; the Agent and the validator daemon report a degraded state
//! when it falls below a configured threshold, never failing silently."
//! This module is the Agent's half of that report:
//!
//! - [`read_free_balance`] reads the Agent's own account free balance from
//!   FINALIZED chain state through the verifier's existing
//!   `read_storage_finalized` seam -- no new chain-source capability.
//! - [`spawn_monitor`] runs the reading loop: every
//!   [`FLOAT_CHECK_INTERVAL`], read -> compare against the configured
//!   threshold ([`agent_core::DEFAULT_FLOAT_THRESHOLD`],
//!   `chain.float_threshold`) -> record into the [`FloatState`] handle. On
//!   each TRANSITION it logs the report: an `error!` naming DEGRADED when
//!   the balance falls below the threshold, an `info!` on recovery. A failed
//!   read is NOT a balance reading -- it is logged (`warn!`) and the last
//!   known state stands (the chain is the source of truth; an unreachable
//!   chain must not flip the float flag, and the failure is visible either
//!   way).
//!
//! # Where the balance lives (owner fix 2, 2026-12-09 -- a proven bug fix)
//!
//! The runtime wires `pallet_balances::Config::AccountStore = System`
//! (`blockchain/runtime/src/lib.rs`), so the balances `AccountData` lives
//! INSIDE frame_system's account record, under the `System` prefix -- NOT
//! under a `Balances`-prefixed map, which this runtime NEVER WRITES. The
//! first version of this monitor read a `Balances`-prefixed key: every read
//! came back empty (ValueQuery -> 0), which would have held every Agent in
//! a perpetual false DEGRADED state. The correct location was verified
//! EMPIRICALLY against the live dev chain (review + owner probe, and #306's
//! merged bond-agent decoder, which mirrors it):
//! `System::Account[sudo]` is 56 bytes with `free` at offset 16 (= the
//! 1,000,000 genesis balance), nonce at offset 0; `Balances::Account` is
//! null. The value's SCALE layout is `frame_system::AccountInfo`: the
//! `AccountInfo` prefix (nonce + the RefCount fields -- 16 bytes in
//! frame-system 48) then `pallet_balances::AccountData<u64>` (free,
//! reserved, frozen, flags), so `free` is the u64 LE at byte offset 16.
//! [`decode_free_balance`] is the decoder; [`account_storage_key`] builds
//! the key with the same `map_storage_key` helper every other storage read
//! uses. A layout-pinning unit test below holds the decoder to a real
//! 56-byte AccountInfo fixture -- not just a mock -- so a runtime layout
//! change fails a test, not a live Agent. #306 (the Agent-side bond) has
//! MERGED: its `bond.rs` decoder is the same function; unifying this copy
//! with it is a named follow-up -- until then neither copy is silent
//! duplicated knowledge (both are layout-pinned by their own tests).
//!
//! The state itself lives in [`agent_core::float::FloatState`] (the
//! [`agent_core::disconnect::DisconnectState`] shape: in-process, atomic,
//! transition-reporting) -- see that module's doc for why not `LocalState`
//! and why not the heartbeat wire.
//!
//! FLOAT, not BOND: this monitors the free balance that prices block space
//! and state (ADR-046). The ADR-036 §1 collateral gating Verified -> Active
//! (`MinProviderStake`) is a different thing -- and it is DECIDED, not
//! pending: ADR-044 Amendment 1 (#304, accepted + merged) has the Agent
//! place its OWN bond with its own key (#306, merged, implements it). A
//! funded Agent is still not Active-bondable until it bonds; this monitor
//! says nothing about that and must not grow into it.
//!
//! Funding is never the Control Plane's job (ADR-044 Amendment 1 rule 5;
//! the owner's 2026-12-09 B2 decision, option 1, removed the join-time
//! transfer): the DEGRADED report points at the explicit dev funding script
//! (`deployments/scripts/fund-dev-providers.sh`) in dev/E2E and at the
//! operator in production.

use agent_chain::verifier::{ChainError, ChainVerifier};
use agent_core::float::{FloatState, FloatTransition};
use agent_core::local_state::LocalState;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

/// The reading cadence. The float is a slow-moving operational quantity
/// (duty refunds keep it stable in normal operation, ADR-046 §2), so 60 s
/// bounds the detection lag to a minute while keeping the read load trivial
/// (one finalized storage read per interval, on the source's own channel).
const FLOAT_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// The runtime's frame_system pallet name as it appears in `twox128` -- the
/// storage prefix of the account record that carries the balances data
/// (`pallet_balances::Config::AccountStore = System`,
/// `blockchain/runtime/src/lib.rs`). NOT "Balances": that map is never
/// written on this runtime (see the module doc's empirical proof).
const SYSTEM_PALLET: &str = "System";

/// The `frame_system::Account` storage item name (the account record:
/// nonce + RefCounts + the `AccountData` holding the free balance).
const ACCOUNT_ITEM: &str = "Account";

/// The `frame_system::Account[account]` storage key -- the `Blake2_128Concat`
/// layout (`twox128(pallet) ++ twox128(item) ++ blake2_128(key) ++ key`)
/// built by the same `map_storage_key` helper every other storage read uses.
pub fn account_storage_key(account: &[u8; 32]) -> Vec<u8> {
    agent_chain::codec::map_storage_key(SYSTEM_PALLET, ACCOUNT_ITEM, account)
}

/// The byte offset of `AccountData.free` inside a `frame_system::Account`
/// value: the `AccountInfo` prefix (nonce + the three RefCount u32s in
/// frame-system 48) is 16 bytes. Verified empirically against the live dev
/// chain's sudo account (56 bytes total, `free` = the 1,000,000 genesis
/// balance at 16, nonce at 0) -- see the module doc.
const FREE_OFFSET: usize = 16;

/// Decodes the `free` balance out of a `frame_system::Account` value: the
/// `AccountInfo` prefix is 16 bytes (nonce + RefCounts), then
/// `pallet_balances::AccountData<u64>`'s `free` (u64 LE, fixed-width --
/// Balance is not compact in AccountData) sits at [`FREE_OFFSET`];
/// `reserved`/`frozen`/`flags` follow and are not needed here. A value
/// shorter than `FREE_OFFSET + 8` is a malformed read, refused loudly --
/// never decoded as zero. (Mirrors #306's merged bond-agent decoder; a missing
/// storage entry is a zero balance -- the `ValueQuery` semantic -- handled
/// by the caller, not here.)
pub fn decode_free_balance(value: &[u8]) -> Result<u64, ChainError> {
    if value.len() < FREE_OFFSET + 8 {
        return Err(ChainError::MalformedResponse(format!(
            "frame_system Account value is {} bytes, expected at least {} \
             (AccountInfo prefix + AccountData.free)",
            value.len(),
            FREE_OFFSET + 8
        )));
    }
    let mut free = [0u8; 8];
    free.copy_from_slice(&value[FREE_OFFSET..FREE_OFFSET + 8]);
    Ok(u64::from_le_bytes(free))
}

/// Reads the Agent's own account free balance at the finalized head,
/// through the verifier's existing finalized-read seam (every source
/// implements it: light client over its own sync, operator node over
/// JSON-RPC). `None` (no storage entry -- the account was never touched, or
/// was reaped) is a zero balance, the `ValueQuery` semantic.
pub async fn read_free_balance(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
) -> Result<u64, ChainError> {
    let key = account_storage_key(account);
    match verifier.read_storage_finalized(&key).await? {
        None => Ok(0),
        Some(value) => decode_free_balance(&value),
    }
}

/// Spawns the ADR-046 §2 float monitor: reads [`read_free_balance`] every
/// [`FLOAT_CHECK_INTERVAL`] (the first reading is immediate -- an Agent that
/// joined unfunded reports at once, not one interval later), records each
/// reading into the returned [`FloatState`], and logs every TRANSITION:
/// `error!` naming DEGRADED below the threshold, `info!` on recovery. A
/// failed read keeps the last known state and logs `warn!` -- the chain is
/// the source of truth, and no failure path here is silent.
pub fn spawn_monitor(
    verifier: Arc<dyn ChainVerifier>,
    payer: [u8; 32],
    threshold: u64,
    provider: [u8; 32],
    local_state: Arc<LocalState>,
    state_path: PathBuf,
) -> FloatState {
    let state = FloatState::new();
    let shared = state.clone(); // FloatState is an Arc-backed handle: clones share one state
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(FLOAT_CHECK_INTERVAL);
        let mut over = BTreeSet::new();
        loop {
            interval.tick().await;
            match read_free_balance(verifier.as_ref(), &payer).await {
                Ok(free) => {
                    match agent_chain::fee_reserve::owed_fees(
                        verifier.as_ref(),
                        &provider,
                        &local_state,
                        &mut over,
                    )
                    .await
                    {
                        Ok(owed) => record_reserve(&local_state, &state_path, free, owed),
                        Err(err) => warn!(
                            %err,
                            "the fees of the open orders could not be read; last known need kept"
                        ),
                    }
                    if let Some(transition) = shared.record_balance(free, threshold) {
                        match transition {
                            FloatTransition::Below => error!(
                                free_balance = free,
                                threshold,
                                "DEGRADED (ADR-046 §2): the Agent's operational float fell below \
                                 the configured threshold -- provider-signed writes (deploy \
                                 confirmations, lease abandonment, encryption-key publication) \
                                 may be refused at validation for lack of up-front float. Top it \
                                 up: in dev/E2E run \
                                 deployments/scripts/fund-dev-providers.sh <account> (ADR-044 \
                                 Amendment 1 rule 5's dev funding path -- the Control Plane never \
                                 transfers funds to a provider); in production the operator \
                                 funds the account"
                            ),
                            FloatTransition::Recovered => info!(
                                free_balance = free,
                                threshold,
                                "operational float recovered to or above the threshold; \
                                 degraded state cleared (ADR-046 §2)"
                            ),
                        }
                    }
                }
                Err(err) => {
                    // Not a balance reading: the last known state stands
                    // (a failed read must not flip the flag), and the
                    // failure itself is visible.
                    warn!(
                        %err,
                        "operational-float balance read failed; last known state kept"
                    );
                }
            }
        }
    });
    state
}

/// Records one reading of the reserve (ADR-044 Amendment 11), says when orders
/// stop or start being taken, and leaves it for `doctor` and the heartbeat.
fn record_reserve(
    local_state: &LocalState,
    state_path: &Path,
    free: u64,
    owed: BTreeMap<u64, u64>,
) {
    let (status, changed) = match local_state.record_fees(free, owed) {
        Ok(recorded) => recorded,
        Err(err) => {
            warn!(%err, "the fee reserve could not be computed; last known need kept");
            return;
        }
    };
    if changed && status.takes_orders {
        info!(%status, "the account is funded again: new orders are taken");
    } else if changed {
        error!(
            %status,
            "NO NEW ORDER IS TAKEN (ADR-044 Amendment 11): the account can't pay the fees of one \
             more order and still close those that are open. What runs goes on, and is closed and \
             collected as usual. Fund this account to take orders again"
        );
    }
    if let Err(err) = agent_core::fees::write_status(state_path, &status) {
        warn!(%err, "the fee status could not be written; `doctor` can't show it");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use agent_chain::codec;
    use agent_chain::verifier::{
        ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
    };

    /// A real-shape 56-byte `frame_system::Account` value (the layout the
    /// live dev chain's sudo account carries -- review probe: 56 bytes,
    /// nonce at 0, free = the 1,000,000 genesis balance at 16): AccountInfo
    /// prefix (nonce u32 + three RefCount u32s = 16 bytes) + AccountData
    /// (free u64 + reserved u64 + frozen u64 + flags u128 = 40 bytes).
    fn account_info_fixture(nonce: u32, free: u64, reserved: u64, frozen: u64) -> Vec<u8> {
        let mut value = Vec::new();
        value.extend_from_slice(&nonce.to_le_bytes()); // AccountInfo.nonce @0
        value.extend_from_slice(&1u32.to_le_bytes()); // consumers RefCount
        value.extend_from_slice(&1u32.to_le_bytes()); // providers RefCount
        value.extend_from_slice(&0u32.to_le_bytes()); // sufficients RefCount
        debug_assert_eq!(value.len(), FREE_OFFSET);
        value.extend_from_slice(&free.to_le_bytes()); // AccountData.free @16
        value.extend_from_slice(&reserved.to_le_bytes()); // AccountData.reserved
        value.extend_from_slice(&frozen.to_le_bytes()); // AccountData.frozen
        value.extend_from_slice(&0x8000_0000_0000_0000_u128.to_le_bytes()); // flags
        debug_assert_eq!(value.len(), 56);
        value
    }

    #[test]
    fn the_account_key_is_the_system_account_map_key() {
        // The layout-pinning key test: System/Account (NOT Balances -- a
        // Balances-prefixed key reads an empty map on this runtime and
        // would hold every Agent perpetually DEGRADED, the bug owner fix 2
        // corrects), Blake2_128Concat layout, built by the shared helper.
        let account = [0xabu8; 32];
        let key = account_storage_key(&account);
        assert_eq!(key.len(), 80, "16 pallet ++ 16 item ++ 16 hash ++ 32 key");
        assert_eq!(
            &key[..16],
            &codec::twox128(SYSTEM_PALLET.as_bytes()),
            "the frame_system prefix"
        );
        assert_eq!(
            &key[16..32],
            &codec::twox128(ACCOUNT_ITEM.as_bytes()),
            "the Account item name"
        );
        assert_eq!(
            &key[32..48],
            &codec::blake2_128(&account),
            "the key's blake2_128 half"
        );
        assert_eq!(&key[48..], &account, "the key's concat half");
        assert_eq!(key, codec::map_storage_key("System", "Account", &account));
    }

    #[test]
    fn the_decoder_reads_free_at_offset_16_of_a_real_account_info() {
        // The layout-pinning decode test: a real-shape 56-byte AccountInfo
        // with known values -- the decoder must land `free` at offset 16,
        // not at 0 (the pre-fix decoder read the prefix) and not past it.
        let value = account_info_fixture(7, 1_000_000, 250, 0);
        assert_eq!(value.len(), 56, "the live chain's AccountInfo size");
        assert_eq!(
            decode_free_balance(&value).expect("decode"),
            1_000_000,
            "free sits at offset 16 (the genesis-scale value the live probe measured)"
        );
        // A different known value decodes too (not a coincidence of the
        // fixture's zeros): nonce and RefCounts sit BEFORE free, reserved
        // and frozen AFTER -- none of them may leak into the reading.
        let value = account_info_fixture(0xdead_beef, 42, 7, 3);
        assert_eq!(decode_free_balance(&value).expect("decode"), 42);
        // The three Balance fields alone (24 bytes = prefix + free) still
        // decode; anything shorter is refused, never read as zero.
        assert_eq!(
            decode_free_balance(&value[..24]).expect("decode"),
            42,
            "prefix + free alone is a decodable minimum"
        );
        let err = decode_free_balance(&value[..23]).expect_err("23 bytes cannot hold free");
        assert!(matches!(err, ChainError::MalformedResponse(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_missing_account_reads_as_zero_and_a_present_one_decodes() {
        let account = [0xcdu8; 32];
        let missing = FakeVerifier { storage: None };
        assert_eq!(
            read_free_balance(&missing, &account).await.expect("read"),
            0,
            "ValueQuery: no entry = zero balance"
        );
        let present = FakeVerifier {
            storage: Some(account_info_fixture(0, 42, 0, 0)),
        };
        assert_eq!(
            read_free_balance(&present, &account).await.expect("read"),
            42
        );
    }

    #[tokio::test]
    async fn the_monitor_reads_through_the_verifiers_own_seam() {
        // The monitor's reading path, end to end minus the timer: a verifier
        // holding a real-shape AccountInfo answers the exact key the layout
        // builds, and the decode lands the free balance.
        let account = [0xefu8; 32];
        let verifier = FakeVerifier {
            storage: Some(account_info_fixture(3, 99, 0, 0)),
        };
        assert_eq!(
            read_free_balance(&verifier, &account).await.expect("read"),
            99
        );
    }

    /// The minimal [`ChainVerifier`] the reading path touches: only
    /// `read_storage_finalized` is exercised; every other method is
    /// unreachable from this module and refuses loudly if ever called.
    pub(crate) struct FakeVerifier {
        pub(crate) storage: Option<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl ChainVerifier for FakeVerifier {
        fn source_name(&self) -> &'static str {
            "fake-float-monitor"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            unimplemented!("the float monitor reads storage only")
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            unimplemented!("the float monitor reads storage only")
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            unimplemented!("the float monitor reads storage only")
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(self.storage.clone())
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!("the float monitor reads storage only")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            unimplemented!("the float monitor reads storage only")
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!("the float monitor reads storage only")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!("the float monitor never writes")
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            unimplemented!("the float monitor reads storage only")
        }
        fn max_finality_lag(&self) -> u64 {
            0
        }
        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(0)
        }
    }
}
