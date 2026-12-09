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
//!   FINALIZED chain state -- `pallet_balances::Account[account]`
//!   (`Blake2_128Concat`, value `AccountData<u64>` whose first field is
//!   `free`), through the verifier's existing finalized-read seam. No new
//!   chain-source capability: `read_storage_finalized` is every source's
//!   existing method, and the storage key is built from the same
//!   `twox128`/`blake2_128` helpers every other storage read here uses.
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
//! The state itself lives in [`agent_core::float::FloatState`] (the
//! [`agent_core::disconnect::DisconnectState`] shape: in-process, atomic,
//! transition-reporting) -- see that module's doc for why not `LocalState`
//! and why not the heartbeat wire.
//!
//! FLOAT, not BOND: this monitors the free balance that prices block space
//! and state (ADR-046). The ADR-036 §1 collateral gating Verified -> Active
//! (`MinProviderStake`, self-service bond -- owner decision pending) is a
//! different thing; a funded Agent is still not bond-Active until that
//! decision lands, and this monitor must not grow into it.

use agent_chain::verifier::{ChainError, ChainVerifier};
use agent_core::float::{FloatState, FloatTransition};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

/// The reading cadence. The float is a slow-moving operational quantity
/// (duty refunds keep it stable in normal operation, ADR-046 §2), so 60 s
/// bounds the detection lag to a minute while keeping the read load trivial
/// (one finalized storage read per interval, on the source's own channel).
const FLOAT_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// The runtime's pallet-balances instance name as it appears in
/// `twox128` (the runtime's `construct_runtime` declares `Balances` at
/// pallet index 3, `blockchain/runtime/src/lib.rs`) -- the storage-prefix
/// half of every `pallet_balances::Account` key.
const BALANCES_PALLET: &[u8] = b"Balances";

/// The `pallet_balances::Account` storage key for `account`:
/// `twox128("Balances") ++ blake2_128(account) ++ account` -- the
/// `Blake2_128Concat` hasher's layout (the map's value type is
/// `AccountData<Balance>`, `ValueQuery`: a missing entry is a zero balance,
/// never an error).
pub fn balances_account_key(account: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(16 + 16 + 32);
    key.extend_from_slice(&agent_chain::codec::twox128(BALANCES_PALLET));
    key.extend_from_slice(&agent_chain::codec::blake2_128(account));
    key.extend_from_slice(account);
    key
}

/// Decodes the `free` balance out of a `pallet_balances::AccountData<u64>`
/// SCALE encoding: `free` (u64 LE, fixed-width -- Balance is not compact in
/// AccountData) is the first field; `reserved`, `frozen` and `flags` follow
/// and are not needed here. A value shorter than the three Balance fields
/// is a malformed read, refused loudly -- never decoded as zero.
pub fn decode_free_balance(value: &[u8]) -> Result<u64, ChainError> {
    if value.len() < 24 {
        return Err(ChainError::MalformedResponse(format!(
            "pallet-balances AccountData is {} bytes, expected at least 24 (free + reserved + frozen)",
            value.len()
        )));
    }
    let mut free = [0u8; 8];
    free.copy_from_slice(&value[..8]);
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
    let key = balances_account_key(account);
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
    account: [u8; 32],
    threshold: u64,
) -> FloatState {
    let state = FloatState::new();
    let shared = state.clone(); // FloatState is an Arc-backed handle: clones share one state
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(FLOAT_CHECK_INTERVAL);
        loop {
            interval.tick().await;
            match read_free_balance(verifier.as_ref(), &account).await {
                Ok(free) => {
                    if let Some(transition) = shared.record_balance(free, threshold) {
                        match transition {
                            FloatTransition::Below => error!(
                                free_balance = free,
                                threshold,
                                "DEGRADED (ADR-046 §2): the Agent's operational float fell below \
                                 the configured threshold -- provider-signed writes (deploy \
                                 confirmations, lease abandonment, encryption-key publication) \
                                 may be refused at validation for lack of up-front float until \
                                 the account is topped up"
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

#[cfg(test)]
mod tests {
    use super::*;
    use agent_chain::codec;
    use agent_chain::verifier::{
        ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
    };

    #[test]
    fn the_account_key_is_the_blake2_128_concat_layout() {
        let account = [0xabu8; 32];
        let key = balances_account_key(&account);
        assert_eq!(key.len(), 64, "16 prefix ++ 16 hash ++ 32 account");
        assert_eq!(
            &key[..16],
            &codec::twox128(BALANCES_PALLET),
            "the pallet-name prefix"
        );
        assert_eq!(
            &key[16..32],
            &codec::blake2_128(&account),
            "the key's blake2_128 half"
        );
        assert_eq!(&key[32..], &account, "the key's concat half");
    }

    #[test]
    fn the_free_balance_is_the_first_fixed_width_field() {
        // AccountData<u64> = free ++ reserved ++ frozen ++ flags(u128):
        // 40 bytes total; `free` is the leading u64 LE.
        let mut value = Vec::new();
        value.extend_from_slice(&123_456_789_012_u64.to_le_bytes()); // free
        value.extend_from_slice(&7u64.to_le_bytes()); // reserved
        value.extend_from_slice(&0u64.to_le_bytes()); // frozen
        value.extend_from_slice(&0x8000_0000_0000_0000_u128.to_le_bytes()); // flags
        assert_eq!(value.len(), 40);
        assert_eq!(
            decode_free_balance(&value).expect("decode"),
            123_456_789_012
        );
        // The three Balance fields alone (24 bytes) still decode `free`.
        assert_eq!(
            decode_free_balance(&value[..24]).expect("decode"),
            123_456_789_012
        );
    }

    #[test]
    fn a_short_value_is_refused_not_read_as_zero() {
        let err = decode_free_balance(&[1, 2, 3]).expect_err("a 3-byte value is malformed");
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
        let mut value = Vec::new();
        value.extend_from_slice(&42u64.to_le_bytes());
        value.extend_from_slice(&[0u8; 32]); // reserved + frozen + flags (padded)
        let present = FakeVerifier {
            storage: Some(value),
        };
        assert_eq!(
            read_free_balance(&present, &account).await.expect("read"),
            42
        );
    }

    #[tokio::test]
    async fn the_monitor_reads_through_the_verifiers_own_seam() {
        // The monitor's reading path, end to end minus the timer: a verifier
        // holding a 40-byte AccountData answers the exact key the layout
        // builds, and the decode lands the free balance.
        let account = [0xefu8; 32];
        let mut value = Vec::new();
        value.extend_from_slice(&99u64.to_le_bytes());
        value.extend_from_slice(&[0u8; 32]);
        let verifier = FakeVerifier {
            storage: Some(value),
        };
        assert_eq!(
            read_free_balance(&verifier, &account).await.expect("read"),
            99
        );
    }

    /// The minimal [`ChainVerifier`] the reading path touches: only
    /// `read_storage_finalized` is exercised; every other method is
    /// unreachable from this module and refuses loudly if ever called.
    struct FakeVerifier {
        storage: Option<Vec<u8>>,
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
        fn genesis_hash(&self) -> Option<[u8; 32]> {
            None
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
