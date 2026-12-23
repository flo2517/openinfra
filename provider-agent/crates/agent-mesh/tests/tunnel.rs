//! A real tunnel between two network namespaces, driven through the helper's
//! socket. Needs root, `ip`, `wg`, `nsenter`, `ping` and `wireguard-go` (so
//! that it also runs on kernels without the WireGuard module):
//!
//! `cargo test -p agent-mesh --test tunnel -- --ignored`
//!
//! `OPENINFRA_MESH_TEST_IMAGE=<image with sleep>` runs it between two Docker
//! containers, and `OPENINFRA_MESH_TEST_LINK=kernel` on the kernel module.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_mesh::addressing::interface_name;
use agent_mesh::docker::DockerContainers;
use agent_mesh::helper::{serve, Container, Containers, Helper, LinkKind};
use agent_mesh::keys::KeyStore;
use agent_mesh::protocol::{CallError, HelperClient, Peer, Request};
use agent_mesh::secret::Key;
use tokio::net::UnixListener;

const LEASE_A: u64 = 9_000_001;
const LEASE_B: u64 = 9_000_002;
/// The helper refuses a loopback endpoint, so the peers meet on an address of
/// the documentation range that the test adds to the machine.
const ENDPOINT: &str = "192.0.2.77";

/// The address, for as long as the test runs.
struct HostAddress;

impl HostAddress {
    fn add() -> Self {
        let added = Command::new("ip")
            .args(["addr", "replace", &format!("{ENDPOINT}/32"), "dev", "lo"])
            .status()
            .expect("ip");
        assert!(added.success(), "cannot add the test address");
        HostAddress
    }
}

impl Drop for HostAddress {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["addr", "del", &format!("{ENDPOINT}/32"), "dev", "lo"])
            .status();
    }
}

fn image() -> Option<String> {
    std::env::var("OPENINFRA_MESH_TEST_IMAGE").ok()
}

fn docker(args: &[&str]) -> String {
    let output = Command::new("docker").args(args).output().expect("docker");
    assert!(output.status.success(), "docker {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

/// A running workload in its own network namespace: a bare process, or a real
/// labelled Docker container.
struct Workload {
    id: String,
    pid: u32,
    process: Option<Child>,
}

impl Workload {
    fn start(fake_id: &str, lease_id: u64) -> Self {
        match image() {
            Some(image) => {
                let id = docker(&[
                    "run",
                    "-d",
                    "--label",
                    "openinfra.managed=true",
                    "--label",
                    &format!("openinfra.lease_id={lease_id}"),
                    &image,
                    "sleep",
                    "600",
                ]);
                let pid = docker(&["inspect", "-f", "{{.State.Pid}}", &id]);
                Workload {
                    id,
                    pid: pid.parse().unwrap(),
                    process: None,
                }
            }
            None => {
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
                Workload {
                    id: fake_id.into(),
                    pid: child.id(),
                    process: Some(child),
                }
            }
        }
    }

    fn succeeds(&self, argv: &[&str]) -> bool {
        Command::new("nsenter")
            .arg(format!("--net=/proc/{}/ns/net", self.pid))
            .args(argv)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("nsenter")
            .success()
    }

    fn output(&self, argv: &[&str]) -> String {
        let output = Command::new("nsenter")
            .arg(format!("--net=/proc/{}/ns/net", self.pid))
            .args(argv)
            .output()
            .expect("nsenter");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn reaches(&self, address: &str) -> bool {
        self.succeeds(&["ping", "-c", "2", "-i", "0.3", "-W", "2", address])
    }
}

impl Drop for Workload {
    fn drop(&mut self) {
        match &mut self.process {
            Some(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            None => {
                docker(&["rm", "-f", &self.id]);
            }
        }
    }
}

/// `kernel` runs what a provider host runs.
fn link_kind() -> LinkKind {
    match std::env::var("OPENINFRA_MESH_TEST_LINK").as_deref() {
        Ok("kernel") => LinkKind::Kernel,
        _ => LinkKind::Userspace("wireguard-go".into()),
    }
}

enum Source {
    Fake(HashMap<String, Container>),
    Docker(DockerContainers),
}

impl Containers for Source {
    async fn inspect(&self, id: &str) -> Result<Option<Container>, String> {
        match self {
            Source::Fake(known) => Ok(known.get(id).cloned()),
            Source::Docker(docker) => docker.inspect(id).await,
        }
    }
}

fn source(workloads: [(&Workload, u64); 2]) -> Source {
    if image().is_some() {
        return Source::Docker(DockerContainers::connect().unwrap());
    }
    let known = workloads.into_iter().map(|(workload, lease_id)| {
        let labels = HashMap::from([
            ("openinfra.managed".into(), "true".into()),
            ("openinfra.lease_id".into(), lease_id.to_string()),
        ]);
        let pid = Some(workload.pid);
        let container = Container {
            pid,
            labels,
            network_mode: "bridge".into(),
            ..Default::default()
        };
        (workload.id.clone(), container)
    });
    Source::Fake(known.collect())
}

fn peer(public_key: Key, slot: u8, port: u16) -> Peer {
    Peer {
        public_key,
        slot,
        endpoint: Some(format!("{ENDPOINT}:{port}").parse().unwrap()),
        preshared_key: Key([42; 32]),
        forget_endpoint: false,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, ip, wg, nsenter, ping and wireguard-go"]
async fn two_namespaces_reach_each_other_until_the_peer_is_removed() {
    let _address = HostAddress::add();
    let a = Workload::start("aaaaaaaaaaaa", LEASE_A);
    let b = Workload::start("bbbbbbbbbbbb", LEASE_B);
    let dir = tempfile::tempdir().unwrap();
    let keys = KeyStore::open(dir.path().join("keys")).unwrap();
    let containers = source([(&a, LEASE_A), (&b, LEASE_B)]);
    let helper = Arc::new(Helper::new(containers, 51820..=51999, link_kind()));
    let socket = dir.path().join("mesh.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let uid = std::fs::metadata(&socket).unwrap().uid();
    tokio::spawn(serve(helper, listener, uid));
    let client = HelperClient::new(&socket);

    let attach = |lease_id, workload: &Workload, slot, listen_port| Request::Attach {
        lease_id,
        container_id: workload.id.clone(),
        slot,
        listen_port,
        private_key: keys.private_key(lease_id).unwrap(),
    };
    let set_peers = |lease_id, workload: &Workload, peers| Request::SetPeers {
        lease_id,
        container_id: workload.id.clone(),
        peers,
    };
    let detach = |lease_id, workload: &Workload| Request::Detach {
        lease_id,
        container_id: workload.id.clone(),
    };

    // Another lease's container is not the caller's to touch.
    let refused = client.call(&attach(LEASE_A, &b, 0, 51901)).await;
    assert!(matches!(refused, Err(CallError::Refused(_))), "{refused:?}");

    client.call(&attach(LEASE_A, &a, 0, 51901)).await.unwrap();
    // A port already taken leaves nothing behind, and can be retried.
    let taken = client.call(&attach(LEASE_B, &b, 1, 51901)).await;
    assert!(matches!(taken, Err(CallError::Refused(_))), "{taken:?}");
    let name_b = interface_name(LEASE_B);
    assert!(!b.succeeds(&["ip", "link", "show", "dev", &name_b]));
    client.call(&attach(LEASE_B, &b, 1, 51902)).await.unwrap();
    // Idempotent, as after an Agent restart.
    client.call(&attach(LEASE_A, &a, 0, 51901)).await.unwrap();

    let public_a = keys.public_key(LEASE_A).unwrap();
    let public_b = keys.public_key(LEASE_B).unwrap();
    let to_b = vec![peer(public_b.clone(), 1, 51902)];
    client
        .call(&set_peers(LEASE_A, &a, to_b.clone()))
        .await
        .unwrap();
    client
        .call(&set_peers(LEASE_B, &b, vec![peer(public_a, 0, 51901)]))
        .await
        .unwrap();

    assert!(a.reaches("10.254.0.2"), "A does not reach B");
    assert!(b.reaches("10.254.0.1"), "B does not reach A");
    let handshakes = client.call(&set_peers(LEASE_A, &a, to_b)).await.unwrap();
    assert_eq!(handshakes.len(), 1);
    assert_eq!(handshakes[0].public_key, public_b);
    assert!(handshakes[0].at.is_some());

    // An address that never answered is taken off; one that did is left.
    let silent = keys.public_key(9_000_009).unwrap();
    let mut forget = vec![peer(public_b.clone(), 1, 51902), peer(silent, 2, 51909)];
    client
        .call(&set_peers(LEASE_A, &a, forget.clone()))
        .await
        .unwrap();
    for peer in &mut forget {
        peer.endpoint = None;
        peer.forget_endpoint = true;
    }
    client.call(&set_peers(LEASE_A, &a, forget)).await.unwrap();
    let endpoints = a.output(&["wg", "show", &interface_name(LEASE_A), "endpoints"]);
    assert!(endpoints.contains("51902"), "{endpoints}");
    assert!(!endpoints.contains("51909"), "{endpoints}");
    assert!(a.reaches("10.254.0.2"), "A lost B");

    // Revocation: A drops the peer, and traffic stops both ways.
    client
        .call(&set_peers(LEASE_A, &a, Vec::new()))
        .await
        .unwrap();
    assert!(!a.reaches("10.254.0.2"), "A still reaches B");
    assert!(!b.reaches("10.254.0.1"), "B still reaches A");

    client.call(&detach(LEASE_A, &a)).await.unwrap();
    client.call(&detach(LEASE_A, &a)).await.unwrap();
    let name_a = interface_name(LEASE_A);
    assert!(!a.succeeds(&["ip", "link", "show", "dev", &name_a]));
    client.call(&detach(LEASE_B, &b)).await.unwrap();
}

/// An interface that only shares the lease's mesh name is left alone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, ip and unshare or Docker"]
async fn an_interface_of_another_kind_is_never_removed() {
    const LEASE: u64 = 9_000_003;
    let workload = Workload::start("cccccccccccc", LEASE);
    let name = interface_name(LEASE);
    let ip = |args: &[&str]| {
        Command::new("ip")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("ip")
            .success()
    };
    assert!(ip(&[
        "link",
        "add",
        &name,
        "type",
        "veth",
        "peer",
        "name",
        "omtestpeer"
    ]));

    let containers = source([(&workload, LEASE), (&workload, LEASE)]);
    let helper = Helper::new(containers, 51820..=51999, link_kind());
    let attach = Request::Attach {
        lease_id: LEASE,
        container_id: workload.id.clone(),
        slot: 0,
        listen_port: 51903,
        private_key: Key([1; 32]),
    };
    let refused = helper.handle(attach).await.error;
    // A container that exists, and one that does not.
    let mut detached = Vec::new();
    for container_id in [workload.id.clone(), "dddddddddddd".to_string()] {
        let request = Request::Detach {
            lease_id: LEASE,
            container_id,
        };
        detached.push(helper.handle(request).await.error);
    }
    let survived = ip(&["link", "show", "dev", &name]);
    ip(&["link", "del", &name]);

    assert!(refused.is_some(), "attached over another interface");
    assert!(survived, "the interface was removed");
    // The unknown container's detach is a no-op, not a failure. With Docker,
    // the known one is found by inspection all the same.
    assert_eq!(detached, vec![None, None]);
}
