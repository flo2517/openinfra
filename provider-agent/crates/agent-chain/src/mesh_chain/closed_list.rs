//! ADR-065 §8, with Amendment 2: the storage the mesh reads on the chain, and the one
//! call it sends. A read or a call that is not on this list needs its ADR first.
//!
//! The test runs every adapter read, the peer mailbox's read of the lease's locators,
//! and the publish call against the test chain, and checks what reached it: each read
//! is one of the six allowed items, nothing is read by listing keys, and the only
//! extrinsic is `Mesh.publish_mesh_key`.

use super::*;
use crate::delivery::DeliveryOptions;
use crate::mesh_exchange::PeerMailbox;
use crate::peer_mailbox::HttpPeerMailbox;
use crate::testutil::TestChain;
use agent_core::identity::Ed25519IdentityManager;

/// The first 32 bytes of a storage key: the hash of its pallet and of its item.
fn item_of(key: &[u8]) -> [u8; 32] {
    key[..32]
        .try_into()
        .expect("a storage key has its pallet and item hashes")
}

fn put(chain: &TestChain, key: Vec<u8>, value: Vec<u8>) {
    chain.storage.lock().unwrap().insert(key, value);
}

#[tokio::test]
async fn the_mesh_reads_only_the_allowed_storage_and_sends_only_publish() {
    let chain = Arc::new(TestChain::new());
    let dir = tempfile::tempdir().unwrap();
    let identity = Ed25519IdentityManager::generate(dir.path().join("identity.key")).unwrap();
    let mesh = ChainMesh::new(chain.clone(), Arc::new(identity), [9; 32]);
    let at = [0; 32];

    // Mesh.Memberships[7]: consumer, network tag, slot 3, a WireGuard key, a block.
    let mut membership = [[1u8; 32], [2; 32]].concat();
    membership.push(3);
    membership.push(1);
    membership.extend_from_slice(&[4; 32]);
    membership.extend_from_slice(&10u64.to_le_bytes());
    put(&chain, membership_key(7), membership);
    // Mesh.Networks[consumer][tag]: slots 7, empty, 8, as the other mesh test lays them.
    let mut slots = vec![3 << 2, 1];
    slots.extend_from_slice(&7u64.to_le_bytes());
    slots.extend_from_slice(&[0, 1]);
    slots.extend_from_slice(&8u64.to_le_bytes());
    put(&chain, network_key(&[1; 32], &[2; 32]), slots);
    // Keys.CurrentKey for the provider: a rotated signing key.
    put(
        &chain,
        codec::map_storage_key("Keys", "CurrentKey", &[5; 32]),
        vec![6; 32],
    );
    chain.with_lease(7, &chain.lease([5; 32], LeaseState::Active));

    // Every read the adapter makes, and the one call it sends.
    mesh.membership(at, 7).await.unwrap();
    mesh.slots(at, [1; 32], [2; 32]).await.unwrap();
    mesh.lease(at, 7).await.unwrap();
    mesh.provider(at, 7).await.unwrap();
    mesh.publish_mesh_key(7, Key([4; 32])).await.unwrap();
    // The peer mailbox names the lease's delivery locators the same way (ADR-065 §8).
    // The lease names none, so the mailbox has no candidate and the call fails; the
    // read of `DeliveryLocators` is what the test checks.
    let mailbox_identity =
        Ed25519IdentityManager::generate(dir.path().join("mailbox.key")).unwrap();
    let mailbox = HttpPeerMailbox::new(
        chain.clone(),
        Arc::new(mailbox_identity),
        &[],
        DeliveryOptions::default(),
    )
    .unwrap();
    assert!(
        mailbox.get(7).await.is_err(),
        "a lease that names no mailbox has no candidate"
    );

    // The six items, by their hashed prefix. ADR-065 §8 allows the membership and
    // the keys of the mesh, the providers' encryption keys and the lease's delivery
    // locators; Amendment 2 adds `Keys.CurrentKey`. `Lease.Leases` comes from ADR-044
    // §2, which §8 extends.
    let allowed = [
        item_of(&membership_key(0)),
        item_of(&network_key(&[0; 32], &[0; 32])),
        item_of(&codec::encryption_keys_storage_key(&[0; 32])),
        item_of(&codec::delivery_locators_storage_key(0)),
        item_of(&codec::map_storage_key("Keys", "CurrentKey", &[0; 32])),
        item_of(&codec::leases_storage_key(0)),
    ];
    let reads = chain.reads.lock().unwrap().clone();
    assert!(
        !reads.is_empty(),
        "the adapter read nothing, so the test proves nothing"
    );
    for key in &reads {
        assert!(
            allowed.contains(&item_of(key)),
            "a read outside ADR-065 §8 and Amendment 2: {:02x?}",
            &key[..32.min(key.len())]
        );
    }
    for (item, name) in allowed.iter().zip([
        "Mesh.Memberships",
        "Mesh.Networks",
        "ProviderRegistry.EncryptionKeys",
        "Scheduling.DeliveryLocators",
        "Keys.CurrentKey",
        "Lease.Leases",
    ]) {
        assert!(
            reads.iter().any(|key| item_of(key) == *item),
            "{name} is on the list but the test did not reach it"
        );
    }
    assert_eq!(
        chain.paged_reads.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the mesh never lists keys"
    );

    let sent = chain.submitted_extrinsics();
    assert_eq!(sent.len(), 1, "exactly one extrinsic is sent");
    assert!(
        sent[0].ends_with(&publish_mesh_key_call(7, &[4; 32])),
        "the one extrinsic is Mesh.publish_mesh_key"
    );
}
