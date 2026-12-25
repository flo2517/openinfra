//! What the privileged `openinfra-mesh-helper` does, and what it refuses.
//!
//! This is a security boundary (ADR-065 §5): the caller is the unprivileged
//! Agent, and may be compromised. So the helper takes no interface name, path,
//! address or command from it, and only ever touches the network namespace of
//! a running container labelled as the Agent's own, for the lease named. It
//! configures a mesh only in a namespace that is that container's alone, and
//! only for a container that cannot administer it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore};

use crate::addressing::{interface_name, overlay_address, MAX_MEMBERS, PREFIX_LEN};
use crate::protocol::{read_line, Handshake, Peer, Request, Response};
use crate::reconcile::reachable;
use crate::secret::Key;
use crate::watch::Watch;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const INSPECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the helper looks for interfaces the Agent has stopped caring for.
const SILENT_CHECK: Duration = Duration::from_secs(15);
/// Seconds (ADR-065 §7).
const KEEPALIVE: &str = "25";
/// Where `ip`, `wg` and `nsenter` are looked for, whatever the helper was
/// started with.
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// What the helper needs to know about a container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Container {
    /// `None` when it is not running.
    pub pid: Option<u32>,
    pub labels: HashMap<String, String>,
    /// Docker's `NetworkMode`: a network's name, `host`, `container:<id>`...
    pub network_mode: String,
    pub privileged: bool,
    /// Capabilities added to Docker's default set.
    pub cap_add: Vec<String>,
}

pub trait Containers: Send + Sync {
    /// `Ok(None)` when no such container exists.
    fn inspect(&self, id: &str) -> impl Future<Output = Result<Option<Container>, String>> + Send;
}

/// How a WireGuard interface comes to exist.
#[derive(Debug, Clone)]
pub enum LinkKind {
    /// The in-kernel WireGuard, what a provider host runs.
    Kernel,
    /// A userspace implementation taking the interface name as its argument,
    /// for tests on kernels without the module.
    Userspace(String),
}

pub struct Helper<C> {
    containers: C,
    ports: RangeInclusive<u16>,
    link: LinkKind,
    /// One change at a time: two requests for a lease must not interleave.
    lock: Mutex<()>,
    /// Held only while the lock above is.
    watch: std::sync::Mutex<Watch>,
}

impl LinkKind {
    /// What `ip` calls the interfaces this creates.
    fn reported_kind(&self) -> &'static str {
        match self {
            LinkKind::Kernel => "wireguard",
            LinkKind::Userspace(_) => "tun",
        }
    }
}

/// What holds an interface name. The helper only ever changes its own kind:
/// a name alone does not make an interface part of the mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    Absent,
    Mesh,
    Other,
}

/// Reads `ip -j -d link show`.
fn find_link(listing: &str, name: &str, kind: &str) -> Result<Link, String> {
    let links: Vec<serde_json::Value> = serde_json::from_str(listing)
        .map_err(|error| format!("unreadable interface list: {error}"))?;
    let found = links.iter().find(|link| link["ifname"] == name);
    Ok(match found {
        None => Link::Absent,
        Some(link) if link["linkinfo"]["info_kind"] == kind => Link::Mesh,
        Some(_) => Link::Other,
    })
}

/// Whether this process is in the host's network namespace, taken to be PID 1's.
/// Meaningful only in the host's PID namespace, where the helper has to run.
pub fn in_host_network_namespace() -> std::io::Result<bool> {
    let inode = |path: &str| std::fs::metadata(path).map(|found| found.ino());
    Ok(inode("/proc/self/ns/net")? == inode("/proc/1/ns/net")?)
}

/// An open handle on a container's network namespace. Holding it open pins the
/// namespace, so a recycled PID cannot redirect the commands that follow.
struct Namespace {
    handle: File,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Configure,
    /// Removing what is there is allowed whatever the container may do.
    Remove,
}

impl Namespace {
    fn path(&self) -> String {
        format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.handle.as_raw_fd()
        )
    }
}

async fn run(argv: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
    let program = argv[0];
    let mut child = Command::new(program)
        .args(&argv[1..])
        // Nothing inherited can change what runs or how.
        .env_clear()
        .env("PATH", PATH)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(bytes)
            .await
            .map_err(|error| format!("cannot write to {program}: {error}"))?;
    }
    let output = tokio::time::timeout(COMMAND_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| format!("{program} timed out"))?
        .map_err(|error| format!("{program} failed: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        // `ip` and `wg` report errors without echoing key material, which
        // only ever reaches them on stdin.
        Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Runs `argv` inside the namespace.
async fn run_in(ns: &Namespace, argv: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
    let net = format!("--net={}", ns.path());
    let mut full = vec!["nsenter", net.as_str()];
    full.extend_from_slice(argv);
    run(&full, stdin).await
}

/// Turns IP forwarding off in the namespace it runs in, and prints the value it then has.
const FORWARDING_OFF: &[&str] = &[
    "sh",
    "-c",
    "echo 0 > /proc/sys/net/ipv4/ip_forward && cat /proc/sys/net/ipv4/ip_forward",
];

/// Prints the value of IP forwarding in the namespace it runs in.
const FORWARDING_READ: &[&str] = &["cat", "/proc/sys/net/ipv4/ip_forward"];

/// Whether the output of FORWARDING_READ says forwarding is off.
fn forwarding_is_off(output: &str) -> bool {
    output.trim() == "0"
}

fn check_container_id(id: &str) -> Result<(), String> {
    if (12..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("container id is not 12 to 64 hex digits".into())
    }
}

fn check_owned(container: &Container, lease_id: u64) -> Result<(), String> {
    let label = |name: &str| container.labels.get(name).map(String::as_str);
    if label("openinfra.managed") != Some("true") {
        return Err("container is not managed by the Agent".into());
    }
    if label("openinfra.lease_id") != Some(lease_id.to_string().as_str()) {
        return Err("container does not belong to this lease".into());
    }
    Ok(())
}

/// A mesh goes only into a namespace the container has to itself, and only if
/// the workload cannot reconfigure it: the tunnel's socket stays in the host
/// namespace, so administering the interface reaches beyond the container.
fn check_confined(container: &Container) -> Result<(), String> {
    let mode = container.network_mode.as_str();
    if mode == "host" || mode.starts_with("container:") || mode.starts_with("ns:") {
        return Err("container shares a network namespace".into());
    }
    if container.privileged {
        return Err("container is privileged".into());
    }
    let administers = container.cap_add.iter().any(|capability| {
        let name = capability.to_ascii_uppercase();
        matches!(
            name.strip_prefix("CAP_").unwrap_or(&name),
            "ALL" | "NET_ADMIN" | "SYS_ADMIN"
        )
    });
    if administers {
        return Err("container can administer its network".into());
    }
    Ok(())
}

/// A peer's endpoint is reached from the host namespace, so it must name
/// another host.
fn usable_endpoint(endpoint: SocketAddr) -> bool {
    endpoint.port() != 0 && usable_address(endpoint.ip())
}

/// Whether an address can name another host at all. The floor no setting
/// lowers: the helper refuses a whole call that names one below it.
pub fn usable_address(address: IpAddr) -> bool {
    let address = address.to_canonical();
    let local_or_group = match address {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !local_or_group
}

pub(crate) fn check_peers(peers: &[Peer]) -> Result<(), String> {
    if peers.len() >= usize::from(MAX_MEMBERS) {
        return Err("more peers than a network can have".into());
    }
    let mut slots = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for peer in peers {
        if overlay_address(peer.slot).is_none() || !slots.insert(peer.slot) {
            return Err("peer slot out of range or repeated".into());
        }
        if !keys.insert(peer.public_key.0) {
            return Err("peer key repeated".into());
        }
        if peer.endpoint.is_some_and(|e| !usable_endpoint(e)) {
            return Err("peer endpoint is not another host's address".into());
        }
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// From `wg show <name> latest-handshakes` and `endpoints`.
fn parse_handshakes(handshakes: &str, endpoints: &str) -> Vec<Handshake> {
    let endpoints: BTreeMap<&str, SocketAddr> = endpoints
        .lines()
        .filter_map(|line| {
            let (key, endpoint) = line.split_once('\t')?;
            Some((key, endpoint.trim().parse().ok()?))
        })
        .collect();
    handshakes
        .lines()
        .filter_map(|line| {
            let (key, at) = line.split_once('\t')?;
            Some(Handshake {
                public_key: Key::from_base64(key)?,
                at: at.trim().parse().ok().filter(|&at| at != 0),
                endpoint: endpoints.get(key).copied(),
            })
        })
        .collect()
}

/// The peers WireGuard is sending to without a recent answer.
fn stale_endpoints(peers: &[Handshake], now_unix: u64) -> BTreeSet<[u8; 32]> {
    peers
        .iter()
        .filter(|h| h.endpoint.is_some() && !reachable(Some(h), now_unix))
        .map(|h| h.public_key.0)
        .collect()
}

async fn handshakes(ns: &Namespace, name: &str) -> Result<Vec<Handshake>, String> {
    let at = run_in(ns, &["wg", "show", name, "latest-handshakes"], None).await?;
    let endpoints = run_in(ns, &["wg", "show", name, "endpoints"], None).await?;
    Ok(parse_handshakes(&at, &endpoints))
}

impl<C: Containers> Helper<C> {
    pub fn new(containers: C, ports: RangeInclusive<u16>, link: LinkKind) -> Self {
        Self {
            containers,
            ports,
            link,
            lock: Mutex::new(()),
            watch: std::sync::Mutex::default(),
        }
    }

    /// The namespace of the lease's container, `None` if the container is gone
    /// or stopped, and an error if it is not the lease's to touch. `purpose`
    /// says whether a mesh is being put there or taken away.
    async fn namespace(
        &self,
        lease_id: u64,
        container_id: &str,
        purpose: Purpose,
    ) -> Result<Option<Namespace>, String> {
        check_container_id(container_id)?;
        let Some(container) = self.inspect(container_id).await? else {
            return Ok(None);
        };
        check_owned(&container, lease_id)?;
        if purpose == Purpose::Configure {
            check_confined(&container)?;
        }
        let Some(pid) = container.pid else {
            return Ok(None);
        };
        let handle = File::open(format!("/proc/{pid}/ns/net"))
            .map_err(|error| format!("cannot open the container namespace: {error}"))?;
        // The handle is the container's only if the PID still is.
        let still = self.inspect(container_id).await?;
        if still.and_then(|c| c.pid) != Some(pid) {
            return Err("container restarted while being inspected".into());
        }
        // A container on the host network has no namespace of its own: the
        // tunnel would land on the provider host itself.
        let inode = |found: std::io::Result<std::fs::Metadata>| {
            found
                .map(|metadata| metadata.ino())
                .map_err(|error| format!("cannot identify a network namespace: {error}"))
        };
        if inode(handle.metadata())? == inode(std::fs::metadata("/proc/self/ns/net"))? {
            return Err("container shares the host network namespace".into());
        }
        Ok(Some(Namespace { handle }))
    }

    async fn inspect(&self, id: &str) -> Result<Option<Container>, String> {
        tokio::time::timeout(INSPECT_TIMEOUT, self.containers.inspect(id))
            .await
            .map_err(|_| "inspecting the container timed out".to_string())?
    }

    /// What has the name, in `ns` or else in the helper's own namespace.
    async fn link(&self, ns: Option<&Namespace>, name: &str) -> Result<Link, String> {
        let argv = ["ip", "-j", "-d", "link", "show"];
        let listing = match ns {
            Some(ns) => run_in(ns, &argv, None).await?,
            None => run(&argv, None).await?,
        };
        find_link(&listing, name, self.link.reported_kind())
    }

    /// Keeps the list of interfaces in `file`, so that it outlives this process.
    pub fn remembering(mut self, file: PathBuf) -> std::io::Result<Self> {
        self.watch = std::sync::Mutex::new(Watch::load(file, Instant::now())?);
        Ok(self)
    }

    fn watch(&self) -> std::sync::MutexGuard<'_, Watch> {
        // Poisoned only by a panic while holding it: the list stays usable.
        self.watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Removes each interface whose peers nobody has set for too long, with
    /// its peers. The Agent attaches it again if it comes back.
    pub async fn remove_silent(&self, now: Instant) {
        let _guard = self.lock.lock().await;
        let silent = self.watch().silent(now);
        for (lease_id, container_id) in silent {
            match self.detach(lease_id, &container_id).await {
                Ok(()) => {
                    tracing::warn!(lease_id, "no peer set from the Agent: interface removed");
                    self.watch().detached(lease_id);
                }
                Err(error) => {
                    tracing::warn!(lease_id, %error, "cannot remove a silent interface")
                }
            }
        }
    }

    pub async fn handle(&self, request: Request) -> Response {
        let _guard = self.lock.lock().await;
        let result = match request {
            Request::Attach {
                lease_id,
                container_id,
                slot,
                listen_port,
                private_key,
            } => self
                .attach(lease_id, &container_id, slot, listen_port, &private_key)
                .await
                .map(|()| {
                    self.watch()
                        .attached(lease_id, &container_id, Instant::now());
                    Vec::new()
                }),
            Request::SetPeers {
                lease_id,
                container_id,
                peers,
            } => self
                .set_peers(lease_id, &container_id, &peers)
                .await
                .inspect(|_| self.watch().peers_set(lease_id, Instant::now())),
            Request::Detach {
                lease_id,
                container_id,
            } => self.detach(lease_id, &container_id).await.map(|()| {
                self.watch().detached(lease_id);
                Vec::new()
            }),
        };
        match result {
            Ok(handshakes) => Response {
                error: None,
                handshakes,
            },
            Err(error) => Response {
                error: Some(error),
                handshakes: Vec::new(),
            },
        }
    }

    async fn attach(
        &self,
        lease_id: u64,
        container_id: &str,
        slot: u8,
        listen_port: u16,
        private_key: &Key,
    ) -> Result<(), String> {
        let address = overlay_address(slot).ok_or("slot out of range")?;
        if !self.ports.contains(&listen_port) {
            return Err("listen port outside the configured range".into());
        }
        // The list holds one container for each lease: another's interface
        // goes before it is forgotten, or nothing would ever remove it.
        let earlier = self.watch().earlier(lease_id, container_id);
        if let Some(earlier) = earlier {
            self.detach(lease_id, &earlier).await?;
            self.watch().detached(lease_id);
        }
        let ns = self
            .namespace(lease_id, container_id, Purpose::Configure)
            .await?
            .ok_or("container is not running")?;
        // The attach needs IP forwarding off in the container.
        // The value is read first, and written only when it is not already off: the setting is read-only in
        // some containers, where a write fails even though the value is right.
        let current = run_in(&ns, FORWARDING_READ, None)
            .await
            .map_err(|error| format!("cannot read IP forwarding in the container: {error}"))?;
        if !forwarding_is_off(&current) {
            run_in(&ns, FORWARDING_OFF, None).await.map_err(|error| {
                format!("cannot turn IP forwarding off in the container: {error}")
            })?;
            let after = run_in(&ns, FORWARDING_READ, None)
                .await
                .map_err(|error| format!("cannot read IP forwarding in the container: {error}"))?;
            if !forwarding_is_off(&after) {
                return Err(
                    "IP forwarding is still on in the container: the tunnel is not attached".into(),
                );
            }
        }
        let name = interface_name(lease_id);
        let address = format!("{address}/{PREFIX_LEN}");
        let port = listen_port.to_string();
        let key = private_key.to_base64();
        let configure = [
            "wg",
            "set",
            &name,
            "listen-port",
            &port,
            "private-key",
            "/dev/stdin",
        ];

        let inside = self.link(Some(&ns), &name).await?;
        if inside == Link::Other {
            return Err("another kind of interface has the lease's mesh name".into());
        }
        let fresh = inside == Link::Absent;
        if fresh {
            match self.link(None, &name).await? {
                // A leftover of an interrupted attach would block the name.
                Link::Mesh => {
                    run(&["ip", "link", "del", "dev", &name], None).await?;
                }
                Link::Other => {
                    return Err("another kind of interface has the lease's mesh name".into());
                }
                Link::Absent => {}
            }
            match &self.link {
                LinkKind::Kernel => {
                    run(&["ip", "link", "add", &name, "type", "wireguard"], None).await?
                }
                LinkKind::Userspace(program) => run(&[program, &name], None).await?,
            };
            // Configured before the move, so that the UDP socket is opened in
            // the host namespace and stays there.
            let moved = async {
                run(&configure, Some(key.as_bytes())).await?;
                run(&["ip", "link", "set", &name, "netns", &ns.path()], None).await
            }
            .await;
            if let Err(error) = moved {
                let _ = run(&["ip", "link", "del", "dev", &name], None).await;
                return Err(error);
            }
        } else {
            // Already attached: only the key or port may have changed.
            run_in(&ns, &configure, Some(key.as_bytes())).await?;
        }
        let up = async {
            run_in(
                &ns,
                &["ip", "addr", "replace", &address, "dev", &name],
                None,
            )
            .await?;
            run_in(&ns, &["ip", "link", "set", &name, "up"], None).await
        }
        .await;
        if let Err(error) = up {
            // A new interface that cannot come up (a port already taken) is
            // removed rather than left half configured.
            if fresh {
                let _ = run_in(&ns, &["ip", "link", "del", "dev", &name], None).await;
            }
            return Err(error);
        }
        Ok(())
    }

    async fn set_peers(
        &self,
        lease_id: u64,
        container_id: &str,
        peers: &[Peer],
    ) -> Result<Vec<Handshake>, String> {
        check_peers(peers)?;
        let ns = self
            .namespace(lease_id, container_id, Purpose::Configure)
            .await?
            .ok_or("container is not running")?;
        let name = interface_name(lease_id);

        // Removals first: a revoked peer goes even if adding another fails.
        let current = run_in(&ns, &["wg", "show", &name, "peers"], None).await?;
        for text in current.split_whitespace() {
            let wanted = peers
                .iter()
                .any(|p| p.public_key.to_base64().as_str() == text);
            if !wanted {
                run_in(&ns, &["wg", "set", &name, "peer", text, "remove"], None).await?;
            }
        }
        let stale = stale_endpoints(&handshakes(&ns, &name).await?, unix_now());
        for peer in peers {
            let key = peer.public_key.to_base64();
            // `wg` cannot clear an endpoint: the peer is removed and added
            // again without one.
            if peer.forget_endpoint && stale.contains(&peer.public_key.0) {
                let remove = ["wg", "set", &name, "peer", &key, "remove"];
                run_in(&ns, &remove, None).await?;
            }
            let address = overlay_address(peer.slot).ok_or("slot out of range")?;
            let allowed = format!("{address}/32");
            let endpoint = peer.endpoint.map(|e| e.to_string());
            let psk = peer.preshared_key.to_base64();
            let mut argv = vec![
                "wg",
                "set",
                &name,
                "peer",
                &key,
                "preshared-key",
                "/dev/stdin",
                "allowed-ips",
                &allowed,
                "persistent-keepalive",
                KEEPALIVE,
            ];
            if let Some(endpoint) = &endpoint {
                argv.extend(["endpoint", endpoint.as_str()]);
            }
            run_in(&ns, &argv, Some(psk.as_bytes())).await?;
        }
        handshakes(&ns, &name).await
    }

    async fn detach(&self, lease_id: u64, container_id: &str) -> Result<(), String> {
        let name = interface_name(lease_id);
        // A container that is gone took its namespace and interface with it.
        let ns = self
            .namespace(lease_id, container_id, Purpose::Remove)
            .await?;
        if let Some(ns) = ns {
            if self.link(Some(&ns), &name).await? == Link::Mesh {
                run_in(&ns, &["ip", "link", "del", "dev", &name], None).await?;
            }
        }
        // What an interrupted attach may have left behind.
        if self.link(None, &name).await? == Link::Mesh {
            run(&["ip", "link", "del", "dev", &name], None).await?;
        }
        Ok(())
    }
}

/// Connections answered at once. The Agent makes one request at a time; more
/// wait in the socket's backlog, so that they cannot use up the helper.
const MAX_CONNECTIONS: usize = 8;

/// Serves `listener` for the one user allowed to call: `agent_uid`.
pub async fn serve<C: Containers + 'static>(
    helper: Arc<Helper<C>>,
    listener: UnixListener,
    agent_uid: u32,
) -> std::io::Result<()> {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let silent = Arc::clone(&helper);
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(SILENT_CHECK);
        loop {
            ticks.tick().await;
            silent.remove_silent(Instant::now()).await;
        }
    });
    loop {
        // Never closed, so this only waits for a place.
        let place = Arc::clone(&connections)
            .acquire_owned()
            .await
            .map_err(std::io::Error::other)?;
        let (stream, _) = listener.accept().await?;
        let helper = Arc::clone(&helper);
        tokio::spawn(async move {
            if let Err(error) = answer(helper, stream, agent_uid).await {
                tracing::warn!(%error, "mesh helper connection failed");
            }
            drop(place);
        });
    }
}

async fn answer<C: Containers>(
    helper: Arc<Helper<C>>,
    mut stream: UnixStream,
    agent_uid: u32,
) -> std::io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    if uid != agent_uid {
        tracing::warn!(uid, "refused a mesh helper caller");
        return Ok(());
    }
    let line = tokio::time::timeout(READ_TIMEOUT, read_line(&mut stream))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    let response = match serde_json::from_slice::<Request>(&line) {
        Ok(request) => helper.handle(request).await,
        // The parse error could quote the request, which may hold a key.
        Err(_) => Response {
            error: Some("unreadable request".into()),
            handshakes: Vec::new(),
        },
    };
    let mut reply = serde_json::to_vec(&response)?;
    reply.push(b'\n');
    stream.write_all(&reply).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers every id with the same container.
    struct One(Container);

    impl Containers for One {
        async fn inspect(&self, _id: &str) -> Result<Option<Container>, String> {
            Ok(Some(self.0.clone()))
        }
    }

    const ID: &str = "0123456789ab";

    fn container(managed: &str, lease: &str) -> Container {
        Container {
            // This test process: in the "host" namespace by definition.
            pid: Some(std::process::id()),
            labels: HashMap::from([
                ("openinfra.managed".into(), managed.into()),
                ("openinfra.lease_id".into(), lease.into()),
            ]),
            network_mode: "openinfra-workloads".into(),
            ..Default::default()
        }
    }

    /// Every case here is refused before any command runs, so none needs root.
    async fn refusal(container: Container, request: Request) -> String {
        let helper = Helper::new(One(container), 51820..=51999, LinkKind::Kernel);
        helper.handle(request).await.error.expect("refused")
    }

    fn attach(container_id: &str, slot: u8, listen_port: u16) -> Request {
        Request::Attach {
            lease_id: 7,
            container_id: container_id.into(),
            slot,
            listen_port,
            private_key: Key([1; 32]),
        }
    }

    /// Cannot say anything about `old`; answers for every other id.
    struct OldUnknown(Container);

    impl Containers for OldUnknown {
        async fn inspect(&self, id: &str) -> Result<Option<Container>, String> {
            if id == OLD_ID {
                return Err("the old container cannot be looked at".into());
            }
            Ok(Some(self.0.clone()))
        }
    }

    const OLD_ID: &str = "ba9876543210";

    /// One interface for each lease: the container that had it loses it before
    /// another takes it, or nothing changes.
    #[tokio::test]
    async fn an_earlier_containers_interface_is_removed_first() {
        let new = OldUnknown(container("true", "7"));
        let helper = Helper::new(new, 51820..=51999, LinkKind::Kernel);
        helper.watch().attached(7, OLD_ID, Instant::now());
        let error = helper.handle(attach(ID, 0, 51820)).await.error.unwrap();
        assert!(error.contains("old container"), "{error}");
        let later = Instant::now() + 2 * crate::watch::SILENT_AFTER;
        assert_eq!(helper.watch().silent(later), [(7, OLD_ID.to_string())]);
    }

    /// The attach reads the value back; only a "0" lets it go on.
    #[test]
    fn forwarding_must_read_back_off() {
        assert!(forwarding_is_off("0\n"));
        assert!(!forwarding_is_off("1\n"));
        assert!(!forwarding_is_off(""));
    }

    #[tokio::test]
    async fn only_the_leases_own_managed_container_is_touched() {
        let unmanaged = refusal(container("false", "7"), attach(ID, 0, 51820)).await;
        assert!(unmanaged.contains("not managed"), "{unmanaged}");
        let other = refusal(container("true", "8"), attach(ID, 0, 51820)).await;
        assert!(other.contains("this lease"), "{other}");
        let detach = Request::Detach {
            lease_id: 7,
            container_id: ID.into(),
        };
        let other = refusal(container("true", "8"), detach).await;
        assert!(other.contains("this lease"), "{other}");
    }

    #[tokio::test]
    async fn a_container_on_the_host_network_is_refused() {
        let error = refusal(container("true", "7"), attach(ID, 0, 51820)).await;
        assert!(error.contains("host network namespace"), "{error}");
    }

    #[tokio::test]
    async fn a_shared_namespace_or_a_network_administrator_is_not_configured() {
        let mode = |network_mode: &str| Container {
            network_mode: network_mode.into(),
            ..container("true", "7")
        };
        let cap = |name: &str| Container {
            cap_add: vec![name.into()],
            ..container("true", "7")
        };
        let privileged = Container {
            privileged: true,
            ..container("true", "7")
        };
        let set_peers = Request::SetPeers {
            lease_id: 7,
            container_id: ID.into(),
            peers: Vec::new(),
        };
        for (refused, why) in [
            (mode("host"), "shares a network namespace"),
            (mode("container:abc"), "shares a network namespace"),
            (mode("ns:/var/run/netns/x"), "shares a network namespace"),
            (privileged, "privileged"),
            (cap("NET_ADMIN"), "administer"),
            (cap("CAP_SYS_ADMIN"), "administer"),
            (cap("all"), "administer"),
        ] {
            for request in [attach(ID, 0, 51820), set_peers.clone()] {
                let error = refusal(refused.clone(), request).await;
                assert!(error.contains(why), "{error}");
            }
        }
        assert!(check_confined(&cap("NET_BIND_SERVICE")).is_ok());
        assert!(check_confined(&mode("bridge")).is_ok());
    }

    #[test]
    fn a_peer_endpoint_must_be_another_hosts_address() {
        let usable = |text: &str| usable_endpoint(text.parse().unwrap());
        for text in ["203.0.113.9:51820", "10.0.0.2:51820", "[2001:db8::1]:51820"] {
            assert!(usable(text), "{text}");
        }
        for text in [
            "203.0.113.9:0",
            "127.0.0.1:51820",
            "0.0.0.0:51820",
            "0.1.2.3:51820",
            "224.0.0.1:51820",
            "255.255.255.255:51820",
            "169.254.169.254:51820",
            "[::1]:51820",
            "[::]:51820",
            "[ff02::1]:51820",
            "[fe80::1]:51820",
            "[::ffff:127.0.0.1]:51820",
        ] {
            assert!(!usable(text), "{text}");
        }
    }

    #[tokio::test]
    async fn arguments_out_of_bounds_are_refused() {
        let owned = || container("true", "7");
        for id in ["", "short", "../../etc/passwd", "--help-me-please"] {
            let error = refusal(owned(), attach(id, 0, 51820)).await;
            assert!(error.contains("container id"), "{id}: {error}");
        }
        let error = refusal(owned(), attach(ID, 16, 51820)).await;
        assert!(error.contains("slot"), "{error}");
        let error = refusal(owned(), attach(ID, 0, 53)).await;
        assert!(error.contains("port"), "{error}");

        let peer = |key, slot| Peer {
            public_key: Key([key; 32]),
            slot,
            endpoint: None,
            preshared_key: Key([9; 32]),
            forget_endpoint: false,
        };
        let local = Peer {
            endpoint: Some("127.0.0.1:51820".parse().unwrap()),
            ..peer(1, 2)
        };
        for peers in [
            vec![local],
            vec![peer(1, 16)],
            vec![peer(1, 2), peer(2, 2)],
            vec![peer(1, 2), peer(1, 3)],
            (0..16).map(|n| peer(n, n)).collect(),
        ] {
            let request = Request::SetPeers {
                lease_id: 7,
                container_id: ID.into(),
                peers,
            };
            let error = refusal(owned(), request).await;
            assert!(error.contains("peer"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_peer_without_a_preshared_key_is_refused_before_anything_runs() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mesh.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let uid = std::fs::metadata(&socket).unwrap().uid();
        let helper = Arc::new(Helper::new(
            One(container("true", "7")),
            51820..=51999,
            LinkKind::Kernel,
        ));
        tokio::spawn(serve(helper, listener, uid));
        let whole = serde_json::to_value(Request::SetPeers {
            lease_id: 7,
            container_id: ID.into(),
            peers: vec![Peer {
                public_key: Key([1; 32]),
                slot: 1,
                endpoint: None,
                preshared_key: Key([2; 32]),
                forget_endpoint: false,
            }],
        })
        .unwrap();
        let mut null = whole.clone();
        null["peers"][0]["preshared_key"] = serde_json::Value::Null;
        let mut absent = whole.clone();
        absent["peers"][0]
            .as_object_mut()
            .unwrap()
            .remove("preshared_key");
        assert!(serde_json::from_value::<Request>(whole).is_ok());
        for request in [null, absent] {
            let mut stream = UnixStream::connect(&socket).await.unwrap();
            stream
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            let line = read_line(&mut stream).await.unwrap();
            let reply: Response = serde_json::from_slice(&line).unwrap();
            assert_eq!(reply.error.as_deref(), Some("unreadable request"));
        }
    }

    #[test]
    fn only_an_interface_of_the_meshs_kind_counts_as_its_own() {
        let listing = r#"[
            {"ifname":"lo"},
            {"ifname":"om1","linkinfo":{"info_kind":"wireguard"}},
            {"ifname":"om2","linkinfo":{"info_kind":"bridge"}},
            {"ifname":"om3"}
        ]"#;
        let kind = LinkKind::Kernel.reported_kind();
        let find = |name| find_link(listing, name, kind).unwrap();
        assert_eq!(find("om1"), Link::Mesh);
        assert_eq!(find("om2"), Link::Other);
        assert_eq!(find("om3"), Link::Other);
        assert_eq!(find("om4"), Link::Absent);
        assert!(find_link("not json", "om1", kind).is_err());
    }

    #[test]
    fn only_an_unanswered_endpoint_counts_as_stale() {
        let key = |n: u8| Key([n; 32]);
        let line = |n: u8, value: &str| format!("{}\t{value}\n", *key(n).to_base64());
        let endpoints = [
            line(1, "93.184.216.1:1"),
            line(2, "[2606:2800::1]:1"),
            line(3, "93.184.216.3:1"),
            line(4, "(none)"),
        ]
        .concat();
        let at = [line(1, "990"), line(2, "700"), line(3, "0"), line(4, "0")].concat();
        let peers = parse_handshakes(&at, &endpoints);
        assert_eq!(peers[0].endpoint, "93.184.216.1:1".parse().ok());
        assert_eq!(
            stale_endpoints(&peers, 1_000),
            BTreeSet::from([[2; 32], [3; 32]])
        );
    }

    #[test]
    fn handshakes_are_read_from_wg_output() {
        let key = Key([3; 32]).to_base64();
        let parsed = parse_handshakes(&format!("{0}\t0\n{0}\t17\ngarbage\n", *key), "");
        assert_eq!(parsed.len(), 2);
        assert_eq!((parsed[0].at, parsed[1].at), (None, Some(17)));
    }

    #[tokio::test]
    async fn connections_beyond_the_limit_wait_for_a_place() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mesh.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let uid = std::fs::metadata(&socket).unwrap().uid();
        let helper = Arc::new(Helper::new(
            One(container("true", "7")),
            51820..=51999,
            LinkKind::Kernel,
        ));
        tokio::spawn(serve(helper, listener, uid));
        // Callers that connect and say nothing.
        let mut idle = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            idle.push(UnixStream::connect(&socket).await.unwrap());
        }
        let client = crate::protocol::HelperClient::new(&socket);
        // Refused on its port before any command runs.
        let request = attach(ID, 0, 53);
        let call = client.call(&request);
        tokio::pin!(call);
        let early = tokio::time::timeout(Duration::from_millis(300), &mut call).await;
        assert!(early.is_err(), "answered beyond the limit");
        idle.pop();
        let answered = tokio::time::timeout(Duration::from_secs(5), call)
            .await
            .expect("a place was freed");
        assert!(matches!(
            answered,
            Err(crate::protocol::CallError::Refused(_))
        ));
    }

    #[tokio::test]
    async fn a_caller_with_another_uid_is_not_answered() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mesh.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let uid = std::fs::metadata(&socket).unwrap().uid();
        let helper = Arc::new(Helper::new(
            One(container("true", "7")),
            51820..=51999,
            LinkKind::Kernel,
        ));
        tokio::spawn(serve(helper, listener, uid + 1));
        let client = crate::protocol::HelperClient::new(&socket);
        let error = client.call(&attach(ID, 0, 51820)).await.unwrap_err();
        assert!(
            !matches!(error, crate::protocol::CallError::Refused(_)),
            "the request was processed: {error}"
        );
    }
}
