use super::*;
use agent_core::identity::Ed25519IdentityManager;

struct Provider {
    identity: Ed25519IdentityManager,
    account: [u8; 32],
    _dir: tempfile::TempDir,
}

fn provider() -> Provider {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let identity = Ed25519IdentityManager::generate(path.clone()).unwrap();
    let seed: [u8; 32] = std::fs::read(path).unwrap().try_into().unwrap();
    let account = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    Provider {
        identity,
        account,
        _dir: dir,
    }
}

fn direction() -> Direction {
    Direction {
        genesis: [1; 32],
        consumer: [2; 32],
        network_tag: [3; 32],
        sender_lease_id: 10,
        recipient_lease_id: 11,
        sender_key: [4; 32],
        recipient_key: [5; 32],
    }
}

const ENDPOINT: &str = "93.184.216.34:51820";

async fn record(
    from: &Provider,
    direction: &Direction,
    deadline: u64,
    to: &PublicKey,
    endpoint: Option<&str>,
) -> Vec<u8> {
    let endpoint = endpoint.map(|e| e.parse().unwrap());
    seal(&from.identity, direction, 7, deadline, to, endpoint, None)
        .await
        .unwrap()
}

#[tokio::test]
async fn only_the_recipient_reads_it_and_only_under_its_own_direction() {
    let sender = provider();
    let (public, private) = hybridkem::generate_keypair().unwrap();
    let ours = direction();
    let bytes = record(&sender, &ours, 700, &public, Some(ENDPOINT)).await;
    let read = |direction: &Direction, account: &[u8; 32], block, key: &PrivateKey| {
        open(&bytes, direction, account, block, key).map(|o| (o.sequence, o.endpoint))
    };
    assert_eq!(
        read(&ours, &sender.account, 100, &private),
        Ok((7, Some(ENDPOINT.parse().unwrap())))
    );
    // The address is nowhere in what a mailbox holds.
    let octets = [93, 184, 216, 34];
    assert!(!bytes.windows(4).any(|window| window == octets));

    let (_, another) = hybridkem::generate_keypair().unwrap();
    assert_eq!(
        read(&ours, &sender.account, 100, &another),
        Err(Refusal::Sealed)
    );
    assert_eq!(
        read(&ours, &provider().account, 100, &private),
        Err(Refusal::Signature)
    );
    assert_eq!(
        read(&ours, &sender.account, 700, &private),
        Err(Refusal::Expired)
    );
    let far = record(&sender, &ours, 5_000, &public, Some(ENDPOINT)).await;
    let early = 5_000 - MAX_VALIDITY_BLOCKS - 1;
    assert_eq!(
        open(&far, &ours, &sender.account, early, &private).map(|o| o.sequence),
        Err(Refusal::TooLong)
    );
    let other_chain = Direction {
        genesis: [9; 32],
        ..ours
    };
    assert_eq!(
        read(&other_chain, &sender.account, 100, &private),
        Err(Refusal::Signature)
    );
    for changed in [
        Direction {
            consumer: [9; 32],
            ..ours
        },
        Direction {
            network_tag: [9; 32],
            ..ours
        },
        Direction {
            sender_lease_id: 12,
            ..ours
        },
        Direction {
            recipient_lease_id: 12,
            ..ours
        },
        Direction {
            sender_key: [9; 32],
            ..ours
        },
        Direction {
            recipient_key: [9; 32],
            ..ours
        },
    ] {
        assert_eq!(
            read(&changed, &sender.account, 100, &private),
            Err(Refusal::NotThisDirection)
        );
    }
}

#[tokio::test]
async fn a_changed_record_is_refused() {
    let sender = provider();
    let (public, private) = hybridkem::generate_keypair().unwrap();
    let ours = direction();
    let bytes = record(&sender, &ours, 700, &public, Some(ENDPOINT)).await;
    let read = |changed: wire::PeerRecord| {
        open(
            &changed.encode_to_vec(),
            &ours,
            &sender.account,
            100,
            &private,
        )
        .map(|_| ())
    };
    let original = wire::PeerRecord::decode(bytes.as_slice()).unwrap();
    assert_eq!(read(original.clone()), Ok(()));
    let later = wire::PeerRecord {
        sequence: 8,
        ..original.clone()
    };
    assert_eq!(read(later), Err(Refusal::Signature));
    let longer = wire::PeerRecord {
        deadline_block: 701,
        ..original.clone()
    };
    assert_eq!(read(longer), Err(Refusal::Signature));
    // Another sealed part, made for the same direction by someone else.
    let stranger = provider();
    let theirs = record(&stranger, &ours, 700, &public, Some("93.184.216.99:1")).await;
    let swapped = wire::PeerRecord {
        sealed: wire::PeerRecord::decode(theirs.as_slice()).unwrap().sealed,
        ..original
    };
    assert_eq!(read(swapped), Err(Refusal::Signature));
    for garbage in [&b"junk"[..], &vec![0; MAX_RECORD_BYTES + 1]] {
        let refused = open(garbage, &ours, &sender.account, 100, &private).map(|_| ());
        assert!(matches!(
            refused,
            Err(Refusal::Malformed | Refusal::NotThisDirection)
        ));
    }
}

#[tokio::test]
async fn every_record_has_the_same_size() {
    let sender = provider();
    let (public, private) = hybridkem::generate_keypair().unwrap();
    let ours = direction();
    let (encapsulation, psk) = ours.encapsulate_psk(&public).unwrap();
    let mut sizes = Vec::new();
    for (endpoint, encapsulation) in [
        (None, None),
        (Some(ENDPOINT), None),
        (
            Some("[2606:4700::1111]:51820"),
            Some(encapsulation.as_slice()),
        ),
    ] {
        let endpoint = endpoint.map(|e: &str| e.parse().unwrap());
        let bytes = seal(
            &sender.identity,
            &ours,
            7,
            700,
            &public,
            endpoint,
            encapsulation,
        )
        .await
        .unwrap();
        let opened = open(&bytes, &ours, &sender.account, 100, &private)
            .ok()
            .unwrap();
        assert_eq!(opened.endpoint, endpoint);
        assert_eq!(opened.encapsulation.as_deref(), encapsulation);
        sizes.push(bytes.len());
    }
    assert!(sizes.windows(2).all(|w| w[0] == w[1]), "{sizes:?}");

    // Both ends derive the same key, bound to the pair.
    assert_eq!(
        ours.decapsulate_psk(&private, &encapsulation),
        Ok(psk.clone())
    );
    let other = Direction {
        recipient_key: [9; 32],
        ..ours
    };
    assert_ne!(other.decapsulate_psk(&private, &encapsulation), Ok(psk));
}

/// The record and the fetch signature the Go mailbox checks too
/// (`control-plane/internal/mailbox`). Both sides read one file; it is
/// rewritten with `OPENINFRA_REGENERATE_PEER_RECORD_VECTOR=1`.
#[tokio::test]
async fn the_shared_vector_still_reads() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/peer-record-v1.json");
    let ours = direction();
    let recipient_seed = [6u8; 32];
    let recipient = PrivateKey::from_seed(&recipient_seed).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("identity.key");
    std::fs::write(&key_path, [7u8; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let identity = Ed25519IdentityManager::new(key_path).unwrap();
    let account = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
        .verifying_key()
        .to_bytes();

    if std::env::var_os("OPENINFRA_REGENERATE_PEER_RECORD_VECTOR").is_some() {
        let record = seal(
            &identity,
            &ours,
            7,
            700,
            &recipient.public_key(),
            Some(ENDPOINT.parse().unwrap()),
            None,
        )
        .await
        .unwrap();
        let signature = identity
            .sign(&fetch_message(&ours.genesis, ours.recipient_lease_id, 100))
            .await
            .unwrap();
        let vector = serde_json::json!({
            "genesis": hex::encode(ours.genesis),
            "provider": hex::encode(account),
            "record": hex::encode(record),
            "fetch_block": 100,
            "fetch_signature": hex::encode(signature),
        });
        std::fs::write(path, format!("{vector:#}\n")).unwrap();
    }

    let vector: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let bytes = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();
    assert_eq!(bytes("provider"), account);
    let opened = open(&bytes("record"), &ours, &account, 100, &recipient).unwrap();
    assert_eq!(opened.endpoint, Some(ENDPOINT.parse().unwrap()));
    let signature = identity
        .sign(&fetch_message(&ours.genesis, ours.recipient_lease_id, 100))
        .await
        .unwrap();
    assert_eq!(bytes("fetch_signature"), signature);
}
