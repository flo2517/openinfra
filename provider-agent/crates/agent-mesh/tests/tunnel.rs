//! A real tunnel between two network namespaces, driven through the helper's
//! socket. Needs root, `ip`, `wg`, `nsenter`, `ping` and `wireguard-go` (so
//! that it also runs on kernels without the WireGuard module):
//!
//! `cargo test -p agent-mesh --test tunnel -- --ignored`

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_mesh::addressing::interface_name;
use agent_mesh::helper::{serve, Container, Containers, Helper, LinkKind};
use agent_mesh::keys::KeyStore;
use agent_mesh::protocol::{CallError, HelperClient, Peer, Request};
use agent_mesh::secret::Key;
use tokio::net::UnixListener;

const ID_A: &str = "aaaaaaaaaaaa";
const ID_B: &str = "bbbbbbbbbbbb";
const LEASE_A: u64 = 9_000_001;
const LEASE_B: u64 = 9_000_002;

/// A process alone in its own network namespace: all a container is here.
struct Netns(Child);

impl Netns {
    fn new() -> Self {
        let child = Command::new("unshare")
            .args(["--net", "sleep", "600"])
            .stdin(Stdio::null())
            .spawn()
            .expect("unshare");
        let own = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
        let theirs = format!("/proc/{}/ns/net", child.id());
        let started = Instant::now();
        while std::fs::metadata(&theirs).map(|m| m.ino()).unwrap_or(own) == own {
            assert!(started.elapsed() < Duration::from_secs(5), "no namespace");
            std::thread::sleep(Duration::from_millis(10));
        }
        Netns(child)
    }

    fn succeeds(&self, argv: &[&str]) -> bool {
        Command::new("nsenter")
            .arg(format!("--net=/proc/{}/ns/net", self.0.id()))
            .args(argv)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("nsenter")
            .success()
    }

    fn reaches(&self, address: &str) -> bool {
        self.succeeds(&["ping", "-c", "2", "-i", "0.3", "-W", "2", address])
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fake(HashMap<String, Container>);

impl Containers for Fake {
    async fn inspect(&self, id: &str) -> Result<Option<Container>, String> {
        Ok(self.0.get(id).cloned())
    }
}

fn container(netns: &Netns, lease_id: u64) -> Container {
    Container {
        pid: Some(netns.0.id()),
        labels: HashMap::from([
            ("openinfra.managed".into(), "true".into()),
            ("openinfra.lease_id".into(), lease_id.to_string()),
        ]),
    }
}

fn peer(public_key: Key, slot: u8, port: u16) -> Peer {
    Peer {
        public_key,
        slot,
        endpoint: Some(format!("127.0.0.1:{port}").parse().unwrap()),
        preshared_key: Some(Key([42; 32])),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, ip, wg, nsenter, ping and wireguard-go"]
async fn two_namespaces_reach_each_other_until_the_peer_is_removed() {
    let (a, b) = (Netns::new(), Netns::new());
    let dir = tempfile::tempdir().unwrap();
    let keys = KeyStore::open(dir.path().join("keys")).unwrap();
    let containers = Fake(HashMap::from([
        (ID_A.to_string(), container(&a, LEASE_A)),
        (ID_B.to_string(), container(&b, LEASE_B)),
    ]));
    let helper = Arc::new(Helper::new(
        containers,
        51820..=51999,
        LinkKind::Userspace("wireguard-go".into()),
    ));
    let socket = dir.path().join("mesh.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let uid = std::fs::metadata(&socket).unwrap().uid();
    tokio::spawn(serve(helper, listener, uid));
    let client = HelperClient::new(&socket);

    let attach = |lease_id, container_id: &str, slot, listen_port| Request::Attach {
        lease_id,
        container_id: container_id.into(),
        slot,
        listen_port,
        private_key: keys.private_key(lease_id).unwrap(),
    };
    let set_peers = |lease_id, container_id: &str, peers| Request::SetPeers {
        lease_id,
        container_id: container_id.into(),
        peers,
    };

    // Another lease's container is not the caller's to touch.
    let refused = client.call(&attach(LEASE_A, ID_B, 0, 51901)).await;
    assert!(matches!(refused, Err(CallError::Refused(_))), "{refused:?}");

    client.call(&attach(LEASE_A, ID_A, 0, 51901)).await.unwrap();
    client.call(&attach(LEASE_B, ID_B, 1, 51902)).await.unwrap();
    // Idempotent, as after an Agent restart.
    client.call(&attach(LEASE_A, ID_A, 0, 51901)).await.unwrap();

    let public_a = keys.public_key(LEASE_A).unwrap();
    let public_b = keys.public_key(LEASE_B).unwrap();
    let to_b = vec![peer(public_b.clone(), 1, 51902)];
    client
        .call(&set_peers(LEASE_A, ID_A, to_b.clone()))
        .await
        .unwrap();
    client
        .call(&set_peers(LEASE_B, ID_B, vec![peer(public_a, 0, 51901)]))
        .await
        .unwrap();

    assert!(a.reaches("10.254.0.2"), "A does not reach B");
    assert!(b.reaches("10.254.0.1"), "B does not reach A");
    let handshakes = client.call(&set_peers(LEASE_A, ID_A, to_b)).await.unwrap();
    assert_eq!(handshakes.len(), 1);
    assert_eq!(handshakes[0].public_key, public_b);
    assert!(handshakes[0].at.is_some());

    // Revocation: A drops the peer, and traffic stops both ways.
    client
        .call(&set_peers(LEASE_A, ID_A, Vec::new()))
        .await
        .unwrap();
    assert!(!a.reaches("10.254.0.2"), "A still reaches B");
    assert!(!b.reaches("10.254.0.1"), "B still reaches A");

    let detach = Request::Detach {
        lease_id: LEASE_A,
        container_id: ID_A.into(),
    };
    client.call(&detach).await.unwrap();
    client.call(&detach).await.unwrap();
    let name = interface_name(LEASE_A);
    assert!(!a.succeeds(&["ip", "link", "show", "dev", &name]));

    client
        .call(&Request::Detach {
            lease_id: LEASE_B,
            container_id: ID_B.into(),
        })
        .await
        .unwrap();
}
