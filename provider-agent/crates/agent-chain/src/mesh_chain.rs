//! The mesh controller's view of the chain (ADR-065 §8), over whichever chain
//! source the Agent already uses: `pallet-mesh` membership and keys, the
//! leases, the peers' present signing and encryption keys, and the one call,
//! `publish_mesh_key`.
//!
//! The layouts are pinned to one runtime, so nothing is read from a chain whose
//! version is not the expected one. Each read is at the source's finalized head
//! of the moment; a block finalized between two reads gives a view that the
//! next pass corrects.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use agent_mesh::controller::{
    AccountId, BlockHash, Head, LeaseState as MeshLease, Membership, MeshChain, NetworkTag,
    BLOCK_TIME,
};
use agent_mesh::secret::Key;
use tokio::sync::Semaphore;
use tracing::warn;

use crate::hybridkem::PublicKey;
use crate::mesh_exchange::{PeerDirectory, Provider};

use crate::codec::{self, blake2_128, compact_decode, twox128, CodecError, LeaseState};
use crate::submit::sign_and_submit;
use crate::verifier::{ChainError, ChainVerifier};

const PALLET: &str = "Mesh";
/// How long a pass waits for a submission of a key.
const PUBLISH_WAIT: Duration = Duration::from_millis(500);
/// Reads in flight at once: a pass asks for every member of every network side
/// by side.
const READS_AT_ONCE: usize = 32;
/// `pallet-mesh`'s index in `construct_runtime!`.
pub const MESH_PALLET_INDEX: u8 = 22;
pub const PUBLISH_MESH_KEY_CALL_INDEX: u8 = 2;

pub fn membership_key(lease_id: u64) -> Vec<u8> {
    codec::map_storage_key(PALLET, "Memberships", &lease_id.to_le_bytes())
}

/// `Networks[consumer][network_tag]`, both keys `Blake2_128Concat`.
pub fn network_key(consumer: &AccountId, network_tag: &NetworkTag) -> Vec<u8> {
    let mut key = [twox128(PALLET.as_bytes()), twox128(b"Networks")].concat();
    for part in [consumer, network_tag] {
        key.extend_from_slice(&blake2_128(part));
        key.extend_from_slice(part);
    }
    key
}

pub fn publish_mesh_key_call(lease_id: u64, public_key: &[u8; 32]) -> Vec<u8> {
    let mut call = vec![MESH_PALLET_INDEX, PUBLISH_MESH_KEY_CALL_INDEX];
    call.extend_from_slice(&lease_id.to_le_bytes());
    call.extend_from_slice(public_key);
    call
}

fn invalid(what: &str) -> CodecError {
    CodecError::InvalidFormat(what.into())
}

/// `consumer ++ network_tag ++ slot u8 ++ Option<[u8; 32]> ++ deposit u64`.
fn decode_membership(bytes: &[u8]) -> Result<Membership, CodecError> {
    const DEPOSIT: usize = 8;
    let wrong = || invalid("a Mesh.Memberships value of an unexpected layout");
    if bytes.len() < 65 {
        return Err(wrong());
    }
    let (fixed, rest) = bytes.split_at(65);
    let wg_public_key = match rest {
        [0, deposit @ ..] if deposit.len() == DEPOSIT => None,
        [1, tail @ ..] if tail.len() == 32 + DEPOSIT => {
            Some(Key(tail[..32].try_into().map_err(|_| wrong())?))
        }
        _ => return Err(wrong()),
    };
    Ok(Membership {
        consumer: fixed[..32].try_into().map_err(|_| wrong())?,
        network_tag: fixed[32..64].try_into().map_err(|_| wrong())?,
        slot: fixed[64],
        wg_public_key,
    })
}

/// A compact length, then `Option<u64>` for each slot.
fn decode_slots(bytes: &[u8]) -> Result<Vec<Option<u64>>, CodecError> {
    let wrong = || invalid("a Mesh.Networks value of an unexpected layout");
    let (count, used) = compact_decode(bytes)?;
    let mut rest = &bytes[used..];
    // No network has more than a slot can number.
    if count > 255 {
        return Err(wrong());
    }
    let mut slots = Vec::with_capacity(count as usize);
    for _ in 0..count {
        match rest {
            [0, tail @ ..] => {
                slots.push(None);
                rest = tail;
            }
            [1, tail @ ..] if tail.len() >= 8 => {
                let (id, tail) = tail.split_at(8);
                slots.push(Some(u64::from_le_bytes(
                    id.try_into().map_err(|_| wrong())?,
                )));
                rest = tail;
            }
            _ => return Err(wrong()),
        }
    }
    if !rest.is_empty() {
        return Err(wrong());
    }
    Ok(slots)
}

#[derive(Clone)]
pub struct ChainMesh {
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    /// The provider account: the identity's public key.
    account: AccountId,
    /// The highest finalized block seen. A source behind it (a lagging node
    /// behind a balancer) still shows members that have left.
    highest: Arc<AtomicU64>,
    /// Places for [`READS_AT_ONCE`], handed out in the order asked.
    reads: Arc<Semaphore>,
}

impl ChainMesh {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        identity: Arc<dyn IdentityManager>,
        account: AccountId,
    ) -> Self {
        Self {
            verifier,
            identity,
            account,
            highest: Arc::default(),
            reads: Arc::new(Semaphore::new(READS_AT_ONCE)),
        }
    }

    async fn check_version(&self) -> Result<(), ChainError> {
        let actual = self.verifier.runtime_version().await?;
        let expected = self.verifier.expected_runtime_version();
        if (actual.spec_version, actual.transaction_version)
            != (expected.spec_version, expected.transaction_version)
        {
            return Err(ChainError::Source(format!(
                "the chain runs spec {} / transaction {}, this Agent reads {} / {}",
                actual.spec_version,
                actual.transaction_version,
                expected.spec_version,
                expected.transaction_version
            )));
        }
        Ok(())
    }

    async fn value(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>, ChainError> {
        let _place = self.reads.acquire().await;
        self.verifier.read_storage_finalized(&key).await
    }

    async fn read_lease(&self, lease_id: u64) -> Result<Option<codec::Lease>, ChainError> {
        let _place = self.reads.acquire().await;
        self.verifier.read_lease(lease_id).await
    }

    /// The key that signs for `account` now (ADR-049 Amendment 6):
    /// `Keys.CurrentKey`, or the account itself.
    async fn present_key(&self, account: &AccountId) -> Result<[u8; 32], ChainError> {
        match self
            .value(codec::map_storage_key("Keys", "CurrentKey", account))
            .await?
        {
            None => Ok(*account),
            Some(value) => value
                .try_into()
                .map_err(|_| ChainError::Source("Keys.CurrentKey is not a key".to_owned())),
        }
    }

    async fn read_head(&self) -> Result<Head, ChainError> {
        self.check_version().await?;
        let status = self.verifier.lag_status().await?;
        let number = status.finalized.number;
        let seen = self.highest.fetch_max(number, Ordering::Relaxed);
        if number < seen {
            return Err(ChainError::Source(format!(
                "the source's finalized head went back, from block {seen} to {number}; \
                 restart the Agent if the chain was started again"
            )));
        }
        let behind = status
            .announced
            .map_or(0, |best| best.number.saturating_sub(number));
        // A head that stopped moving is old even when no peer is ahead.
        let still = status
            .finalized_head_stale
            .map_or(0, |since| since.as_secs() / BLOCK_TIME.as_secs());
        Ok(Head {
            genesis: self.verifier.signing_genesis_hash().await?,
            hash: status.finalized.hash,
            number,
            finality_lag: behind.max(still),
        })
    }
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

impl MeshChain for ChainMesh {
    async fn head(&self) -> Result<Head, String> {
        self.read_head().await.map_err(text)
    }

    async fn membership(&self, _: BlockHash, lease_id: u64) -> Result<Option<Membership>, String> {
        let value = self.value(membership_key(lease_id)).await.map_err(text)?;
        value
            .map(|bytes| decode_membership(&bytes))
            .transpose()
            .map_err(text)
    }

    async fn slots(
        &self,
        _: BlockHash,
        consumer: AccountId,
        network_tag: NetworkTag,
    ) -> Result<Vec<Option<u64>>, String> {
        let value = self
            .value(network_key(&consumer, &network_tag))
            .await
            .map_err(text)?;
        value.map_or(Ok(Vec::new()), |bytes| decode_slots(&bytes).map_err(text))
    }

    async fn lease(&self, _: BlockHash, lease_id: u64) -> Result<Option<MeshLease>, String> {
        let lease = self.read_lease(lease_id).await.map_err(text)?;
        let Some(lease) = lease else {
            return Ok(None);
        };
        Ok(Some(MeshLease {
            open: matches!(lease.state, LeaseState::Created | LeaseState::Active),
            end_block: u64::from(lease.end),
            signer: self.present_key(&lease.provider).await.map_err(text)?,
        }))
    }

    /// A pass does not wait for a slow source: past [`PUBLISH_WAIT`] the
    /// submission goes on by itself and counts as sent. Finalized state shows
    /// whether it was, and the controller submits again when it does not.
    async fn publish_mesh_key(&self, lease_id: u64, public_key: Key) -> Result<(), String> {
        let chain = self.clone();
        let submission = tokio::spawn(async move {
            chain.check_version().await?;
            let call = publish_mesh_key_call(lease_id, &public_key.0);
            let (verifier, identity) = (chain.verifier.as_ref(), chain.identity.as_ref());
            let sent = sign_and_submit(verifier, identity, &chain.account, &call).await;
            if let Err(error) = &sent {
                warn!(lease_id, %error, "cannot publish the mesh key");
            }
            sent
        });
        match tokio::time::timeout(PUBLISH_WAIT, submission).await {
            Ok(done) => done.map_err(text)?.map_err(text),
            Err(_) => Ok(()),
        }
    }
}

impl PeerDirectory for ChainMesh {
    async fn provider(&self, _: BlockHash, lease_id: u64) -> Result<Option<Provider>, String> {
        let Some(lease) = self.read_lease(lease_id).await.map_err(text)? else {
            return Ok(None);
        };
        let key = self
            .value(codec::encryption_keys_storage_key(&lease.provider))
            .await
            .map_err(text)?;
        let encryption_key = key
            .map(|bytes| {
                let raw = codec::decode_encryption_key(&bytes).map_err(text)?;
                PublicKey::from_bytes(&raw).map_err(text)
            })
            .transpose()?;
        Ok(Some(Provider {
            account: lease.provider,
            signer: self.present_key(&lease.provider).await.map_err(text)?,
            encryption_key,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use agent_core::identity::Ed25519IdentityManager;

    fn mesh(chain: &Arc<TestChain>) -> (ChainMesh, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let identity = Ed25519IdentityManager::generate(dir.path().join("identity.key")).unwrap();
        let mesh = ChainMesh::new(chain.clone(), Arc::new(identity), [9; 32]);
        (mesh, dir)
    }

    fn put(chain: &TestChain, key: Vec<u8>, value: Vec<u8>) {
        chain.storage.lock().unwrap().insert(key, value);
    }

    fn membership_value(key: Option<[u8; 32]>) -> Vec<u8> {
        let mut value = [[1u8; 32], [2; 32]].concat();
        value.push(3);
        match key {
            Some(key) => {
                value.push(1);
                value.extend_from_slice(&key);
            }
            None => value.push(0),
        }
        value.extend_from_slice(&10u64.to_le_bytes());
        value
    }

    #[tokio::test]
    async fn membership_slots_and_leases_are_read_as_the_pallets_lay_them() {
        let chain = Arc::new(TestChain::new());
        // The mock's chain is at spec 12; say the Agent expects it.
        let (mesh, _dir) = mesh(&chain);
        let at = [0; 32];

        assert_eq!(mesh.membership(at, 7).await, Ok(None));
        put(&chain, membership_key(7), membership_value(Some([4; 32])));
        let read = mesh.membership(at, 7).await.unwrap().unwrap();
        assert_eq!(
            (read.consumer, read.network_tag, read.slot),
            ([1; 32], [2; 32], 3)
        );
        assert_eq!(read.wg_public_key, Some(Key([4; 32])));
        put(&chain, membership_key(7), membership_value(None));
        assert_eq!(
            mesh.membership(at, 7).await.unwrap().unwrap().wg_public_key,
            None
        );

        assert_eq!(mesh.slots(at, [1; 32], [2; 32]).await, Ok(Vec::new()));
        let mut slots = vec![3 << 2, 1];
        slots.extend_from_slice(&7u64.to_le_bytes());
        slots.extend_from_slice(&[0, 1]);
        slots.extend_from_slice(&8u64.to_le_bytes());
        put(&chain, network_key(&[1; 32], &[2; 32]), slots);
        assert_eq!(
            mesh.slots(at, [1; 32], [2; 32]).await,
            Ok(vec![Some(7), None, Some(8)])
        );

        chain.with_lease(7, &chain.lease([5; 32], LeaseState::Active));
        assert_eq!(
            mesh.lease(at, 7).await,
            Ok(Some(MeshLease {
                open: true,
                end_block: 5000,
                signer: [5; 32],
            }))
        );
        let provider = mesh.provider(at, 7).await.unwrap().unwrap();
        assert_eq!((provider.account, provider.signer), ([5; 32], [5; 32]));
        assert!(provider.encryption_key.is_none());
        // A rotated signing key is the one a peer's records are checked with.
        put(
            &chain,
            codec::map_storage_key("Keys", "CurrentKey", &[5; 32]),
            vec![6; 32],
        );
        assert_eq!(mesh.lease(at, 7).await.unwrap().unwrap().signer, [6; 32]);
        assert_eq!(mesh.provider(at, 7).await.unwrap().unwrap().signer, [6; 32]);
        chain.with_lease(7, &chain.lease([5; 32], LeaseState::Completed));
        assert!(!mesh.lease(at, 7).await.unwrap().unwrap().open);
    }

    #[tokio::test]
    async fn a_source_that_goes_back_is_not_read() {
        let chain = Arc::new(TestChain::new());
        let (mesh, _dir) = mesh(&chain);
        chain.finalized_number.store(100, Ordering::SeqCst);
        assert_eq!(mesh.head().await.map(|h| h.number), Ok(100));
        chain.finalized_number.store(99, Ordering::SeqCst);
        assert!(mesh.clone().head().await.is_err());
        chain.finalized_number.store(100, Ordering::SeqCst);
        assert!(mesh.head().await.is_ok());
    }

    #[tokio::test]
    async fn nothing_is_read_or_signed_on_another_runtime() {
        let mut chain = TestChain::new();
        chain.spec_version += 1;
        let chain = Arc::new(chain);
        let (mesh, _dir) = mesh(&chain);
        assert!(mesh.head().await.is_err());
        assert!(mesh.publish_mesh_key(7, Key([4; 32])).await.is_err());
        assert_eq!(chain.submission_count(), 0);
    }

    #[tokio::test]
    async fn a_key_is_published_by_a_signed_extrinsic() {
        let chain = Arc::new(TestChain::new());
        let (mesh, _dir) = mesh(&chain);
        assert_eq!(mesh.head().await.unwrap().number, 100);
        mesh.publish_mesh_key(7, Key([4; 32])).await.unwrap();
        let sent = chain.submitted_extrinsics();
        assert!(sent[0].ends_with(&publish_mesh_key_call(7, &[4; 32])));
    }

    /// The tenant client derives the same key (storagekeys_test.go).
    #[test]
    fn the_network_key_is_the_go_clients() {
        let want = concat!(
            "a16e0a1f66c55f8fe22f81e05ba3bbeb720645a519371eb29e7e2d4480ebb9ef",
            "c035f853fcd0f0589e30c9e2dc1a0f5701010101010101010101010101010101",
            "01010101010101010101010101010101fdf644cee9f9ba3d82d46809b692ab07",
            "0202020202020202020202020202020202020202020202020202020202020202",
        );
        assert_eq!(hex::encode(network_key(&[1; 32], &[2; 32])), want);
    }

    #[test]
    fn other_layouts_are_refused() {
        let good = membership_value(Some([4; 32]));
        for bad in [
            &good[..64],
            &good[..good.len() - 1],
            &[good.clone(), vec![0]].concat(),
        ] {
            assert!(decode_membership(bad).is_err(), "{}", bad.len());
        }
        for bad in [&[1 << 2][..], &[1 << 2, 2], &[1 << 2, 1, 0], &[0, 0]] {
            assert!(decode_slots(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_call_is_the_pallets_index_the_lease_and_the_key() {
        let call = publish_mesh_key_call(7, &[4; 32]);
        assert_eq!(call[..2], [22, 2]);
        assert_eq!(call[2..10], 7u64.to_le_bytes());
        assert_eq!(call[10..], [4; 32]);
    }
}

// ADR-065 §8: the storage the mesh may read and the one call it may send.
#[cfg(test)]
mod closed_list;
