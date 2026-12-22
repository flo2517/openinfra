//! Read-only access to the gateway registry (ADR-044 Amendment 4, GP3b).
//!
//! The Agent reads one entry, `pallet-gateway::Gateways[account]`, at a
//! finalized block, to check a challenge's signature. An entry is usable only
//! when it exists and its bond is held. A removed, unbonded or unreadable entry
//! gives no answer: the caller treats every error and every `None` as refusal.
//! Nothing here writes to the chain.

use agent_core::challenge_gate::GatewayEntry;
use async_trait::async_trait;

use crate::codec::{compact_decode, map_storage_key};
use crate::verifier::{ChainError, ChainVerifier};

/// The pallet's name in the runtime (`construct_runtime!` entry `Gateway: pallet_gateway`).
pub const GATEWAY_PALLET_NAME: &str = "Gateway";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GatewayReadError {
    #[error("the registry read failed: {0}")]
    Read(String),
    #[error("the registry record does not decode: {0}")]
    Decode(&'static str),
}

/// `pallet-gateway::Gateways[account]`, the registration map.
pub fn gateways_storage_key(account: &[u8; 32]) -> Vec<u8> {
    map_storage_key(GATEWAY_PALLET_NAME, "Gateways", account)
}

/// Decodes `GatewayRecord { endpoint: BoundedVec<u8>, transport_key: [u8; 32],
/// bond: Balance }`. The runtime's `Balance` is u64, fixed width little endian.
/// Every byte must be consumed.
pub fn decode_gateway_record(bytes: &[u8]) -> Result<GatewayEntry, GatewayReadError> {
    let (endpoint_len, used) =
        compact_decode(bytes).map_err(|_| GatewayReadError::Decode("endpoint length"))?;
    let rest = &bytes[used..];
    let endpoint_len =
        usize::try_from(endpoint_len).map_err(|_| GatewayReadError::Decode("endpoint length"))?;
    if rest.len() != endpoint_len + 32 + 8 {
        return Err(GatewayReadError::Decode("record length"));
    }
    let key_start = endpoint_len;
    let transport_key: [u8; 32] = rest[key_start..key_start + 32]
        .try_into()
        .map_err(|_| GatewayReadError::Decode("transport key"))?;
    let bond = u64::from_le_bytes(
        rest[key_start + 32..]
            .try_into()
            .map_err(|_| GatewayReadError::Decode("bond"))?,
    );
    Ok(GatewayEntry {
        transport_key,
        bond,
    })
}

/// The one finalized read the gateway registry needs. Every `ChainVerifier`
/// provides it, and tests provide a small fake.
#[async_trait]
pub trait FinalizedStorage: Send + Sync {
    async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String>;
}

#[async_trait]
impl<T: ChainVerifier + ?Sized> FinalizedStorage for T {
    async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        ChainVerifier::read_storage_finalized(self, key)
            .await
            .map_err(|e: ChainError| e.to_string())
    }
}

/// Reads a gateway's entry at the finalized head. `Ok(None)` means the account
/// is not registered (or was removed). Any read or decode error is returned,
/// and the caller refuses the challenge on either.
pub async fn read_gateway_entry<S: FinalizedStorage + ?Sized>(
    storage: &S,
    gateway_account: &[u8; 32],
) -> Result<Option<GatewayEntry>, GatewayReadError> {
    let raw = storage
        .read_storage_finalized(&gateways_storage_key(gateway_account))
        .await
        .map_err(GatewayReadError::Read)?;
    match raw {
        None => Ok(None),
        Some(bytes) => decode_gateway_record(&bytes).map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::compact_encode;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct Mem {
        map: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        fail: bool,
    }

    #[async_trait]
    impl FinalizedStorage for Mem {
        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
            if self.fail {
                return Err("node unreachable".into());
            }
            Ok(self.map.lock().unwrap().get(key).cloned())
        }
    }

    fn record(endpoint: &[u8], key: [u8; 32], bond: u64) -> Vec<u8> {
        let mut b = compact_encode(endpoint.len() as u64);
        b.extend_from_slice(endpoint);
        b.extend_from_slice(&key);
        b.extend_from_slice(&bond.to_le_bytes());
        b
    }

    #[test]
    fn a_record_decodes_to_its_key_and_bond() {
        let r = record(b"8.8.8.8:443", [4; 32], 100);
        assert_eq!(
            decode_gateway_record(&r),
            Ok(GatewayEntry {
                transport_key: [4; 32],
                bond: 100
            })
        );
    }

    #[test]
    fn a_truncated_or_padded_record_is_refused() {
        let mut r = record(b"8.8.8.8:443", [4; 32], 100);
        let short = r[..r.len() - 1].to_vec();
        assert!(decode_gateway_record(&short).is_err());
        r.push(0);
        assert!(decode_gateway_record(&r).is_err());
    }

    #[test]
    fn the_key_is_the_map_key_of_the_pallet() {
        let account = [9u8; 32];
        assert_eq!(
            gateways_storage_key(&account),
            map_storage_key("Gateway", "Gateways", &account)
        );
    }

    #[tokio::test]
    async fn a_registered_bonded_gateway_is_read() {
        let account = [9u8; 32];
        let mut map = HashMap::new();
        map.insert(
            gateways_storage_key(&account),
            record(b"8.8.8.8:443", [4; 32], 100),
        );
        let mem = Mem {
            map: Mutex::new(map),
            fail: false,
        };
        assert_eq!(
            read_gateway_entry(&mem, &account).await,
            Ok(Some(GatewayEntry {
                transport_key: [4; 32],
                bond: 100
            }))
        );
    }

    #[tokio::test]
    async fn a_gateway_that_left_the_registry_reads_as_absent() {
        let account = [9u8; 32];
        let mem = Mem {
            map: Mutex::new(HashMap::new()),
            fail: false,
        };
        assert_eq!(read_gateway_entry(&mem, &account).await, Ok(None));
    }

    #[tokio::test]
    async fn an_unreadable_registry_is_an_error_not_an_entry() {
        let account = [9u8; 32];
        let mem = Mem {
            map: Mutex::new(HashMap::new()),
            fail: true,
        };
        assert!(matches!(
            read_gateway_entry(&mem, &account).await,
            Err(GatewayReadError::Read(_))
        ));
    }
}
