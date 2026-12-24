//! Read-only access to the on-chain write epoch (ADR-076, ADR-044 Amendment 3).
//!
//! The Agent reads `pallet-epoch::Epochs[account][resource]` at the finalized
//! head, for a replicated volume or database group it is a member of. The read
//! answers "who is the writer of this resource and at which epoch": the write
//! gate (agent-pgdb) uses it to decide whether a database may keep writing. A
//! missing record, a read error or a record that does not decode is never a
//! "yes"; the caller treats each of them as a refusal to write.
//! Nothing here writes to the chain.

use async_trait::async_trait;

use crate::codec::{blake2_128, map_storage_key};
use crate::verifier::{ChainError, ChainVerifier};

/// The pallet's name in the runtime (`construct_runtime!` entry `Epoch: pallet_epoch`).
pub const EPOCH_PALLET_NAME: &str = "Epoch";

/// `pallet-epoch::Epochs[account][resource]`: a double map, both keys blake2_128-concat.
pub fn epochs_storage_key(account: &[u8; 32], resource: &[u8; 32]) -> Vec<u8> {
    let mut key = map_storage_key(EPOCH_PALLET_NAME, "Epochs", account);
    key.extend_from_slice(&blake2_128(resource));
    key.extend_from_slice(resource);
    key
}

/// A decoded `EpochRecord`: the current epoch and its single writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochEntry {
    pub epoch: u32,
    pub writer: [u8; 32],
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EpochReadError {
    #[error("the epoch read failed: {0}")]
    Read(String),
    #[error("the epoch record does not decode: {0}")]
    Decode(&'static str),
}

/// Decodes `EpochRecord { epoch: u32, writer: AccountId32, group_hash: [u8; 32],
/// deposit: u64 }`. Fixed width, little endian; every byte must be consumed.
pub fn decode_epoch_record(bytes: &[u8]) -> Result<EpochEntry, EpochReadError> {
    if bytes.len() != 4 + 32 + 32 + 8 {
        return Err(EpochReadError::Decode("record length"));
    }
    let epoch = u32::from_le_bytes(
        bytes[..4]
            .try_into()
            .map_err(|_| EpochReadError::Decode("epoch"))?,
    );
    let writer: [u8; 32] = bytes[4..36]
        .try_into()
        .map_err(|_| EpochReadError::Decode("writer"))?;
    Ok(EpochEntry { epoch, writer })
}

/// Domain of the database resource id (ADR-075 Amendment 2). Shared with the Go side.
pub const DATABASE_RESOURCE_DOMAIN: &[u8] = b"openinfra/managed-database/resource/v1";

/// The group id of a managed database: 32 bytes the tenant drew at group creation. An empty,
/// short, long or all-zero id is refused (ADR-075 Amendment 2).
pub fn check_group_id(group_id: &[u8]) -> Result<[u8; 32], &'static str> {
    let id: [u8; 32] = group_id
        .try_into()
        .map_err(|_| "the group id is not 32 bytes")?;
    if id == [0u8; 32] {
        return Err("the group id is all zero");
    }
    Ok(id)
}

/// The on-chain `ResourceId` of a managed database group: blake2b-256 over the domain, the chain's
/// genesis hash and the group id. It does not depend on the lease or the provider, so the id stays
/// the same when the database moves to another provider under a new lease.
pub fn database_resource_id(genesis: &[u8; 32], group_id: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(DATABASE_RESOURCE_DOMAIN.len() + 64);
    input.extend_from_slice(DATABASE_RESOURCE_DOMAIN);
    input.extend_from_slice(genesis);
    input.extend_from_slice(group_id);
    crate::codec::blake2_256(&input)
}

/// The one finalized read the epoch record needs. Every `ChainVerifier`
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

/// Reads the epoch record of `(account, resource)` at the finalized head.
/// `Ok(None)` means there is no record; the caller refuses to write on it.
pub async fn read_epoch_entry<S: FinalizedStorage + ?Sized>(
    storage: &S,
    account: &[u8; 32],
    resource: &[u8; 32],
) -> Result<Option<EpochEntry>, EpochReadError> {
    let raw = storage
        .read_storage_finalized(&epochs_storage_key(account, resource))
        .await
        .map_err(EpochReadError::Read)?;
    match raw {
        None => Ok(None),
        Some(bytes) => decode_epoch_record(&bytes).map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                return Err("node down".into());
            }
            Ok(self.map.lock().unwrap().get(key).cloned())
        }
    }

    fn record(epoch: u32, writer: [u8; 32]) -> Vec<u8> {
        let mut out = epoch.to_le_bytes().to_vec();
        out.extend_from_slice(&writer);
        out.extend_from_slice(&[9u8; 32]);
        out.extend_from_slice(&5u64.to_le_bytes());
        out
    }

    #[test]
    fn the_resource_id_matches_the_shared_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../protocol/testdata/managed-database-resource-vectors.json"
        ))
        .expect("vectors");
        for case in doc["cases"].as_array().expect("cases") {
            let genesis: [u8; 32] = hex::decode(case["genesis"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let group: [u8; 32] = hex::decode(case["group_id"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            assert_eq!(
                hex::encode(database_resource_id(&genesis, &group)),
                case["resource_id"].as_str().unwrap(),
                "case {}",
                case["name"]
            );
        }
    }

    #[test]
    fn a_group_id_must_be_32_bytes_and_not_zero() {
        assert!(check_group_id(&[]).is_err());
        assert!(check_group_id(&[1u8; 31]).is_err());
        assert!(check_group_id(&[0u8; 32]).is_err());
        assert_eq!(check_group_id(&[5u8; 32]).unwrap(), [5u8; 32]);
    }

    #[tokio::test]
    async fn a_finalized_record_is_read_for_its_own_account_and_resource() {
        let account = [1u8; 32];
        let resource = [2u8; 32];
        let mem = Mem {
            map: Mutex::new(HashMap::from([(
                epochs_storage_key(&account, &resource),
                record(7, [3u8; 32]),
            )])),
            fail: false,
        };
        let entry = read_epoch_entry(&mem, &account, &resource)
            .await
            .expect("read")
            .expect("present");
        assert_eq!(
            entry,
            EpochEntry {
                epoch: 7,
                writer: [3u8; 32]
            }
        );
        // Another resource of the same account has no record.
        assert_eq!(
            read_epoch_entry(&mem, &account, &[4u8; 32])
                .await
                .expect("read"),
            None
        );
    }

    #[tokio::test]
    async fn a_failed_read_or_a_short_record_is_an_error_never_a_writer() {
        let account = [1u8; 32];
        let resource = [2u8; 32];
        let down = Mem {
            map: Mutex::new(HashMap::new()),
            fail: true,
        };
        assert!(matches!(
            read_epoch_entry(&down, &account, &resource).await,
            Err(EpochReadError::Read(_))
        ));
        let short = Mem {
            map: Mutex::new(HashMap::from([(
                epochs_storage_key(&account, &resource),
                vec![0u8; 10],
            )])),
            fail: false,
        };
        assert_eq!(
            read_epoch_entry(&short, &account, &resource).await,
            Err(EpochReadError::Decode("record length"))
        );
    }
}
