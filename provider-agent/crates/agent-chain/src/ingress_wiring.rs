//! The Agent's ingress wiring (ADR-069 Amendment 5, section 3a): reads a lease's four slots through
//! the floors, turns each accepted declaration into a relay line, and sends the lines and the
//! withdrawals to the relay socket. The caller decides whether this runs at all (an off switch in
//! agent-cli). Nothing here reads the chain beyond the gateway entry it is given.

use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use agent_core::challenge_gate::GatewayEntry;

use crate::delivery::IngressSlotFetch;
use crate::hybridkem::PrivateKey;
use crate::ingress_slots::{read_slot, DeclaredSlot, ReadOutcome, SlotFloors};
use crate::relay_wire::{remove_frame, set_frame, RelayLine};

/// A container of this Agent that runs a lease. The Agent's Docker client implements this in
/// agent-executor; agent-chain knows nothing of Docker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningContainer {
    pub name: String,
    pub id: String,
    /// The container's one address on its own network, as a literal IP. The port is the declared
    /// container port C, taken from the declaration, never from here.
    pub address: String,
}

pub trait RunningContainers: Send + Sync {
    fn running(&self, lease: u64) -> Option<RunningContainer>;
}

/// The gateway's registry entry, read from the finalized chain. A read can fail; a failure keeps
/// the lines that exist (the caller never removes on it).
#[async_trait::async_trait]
pub trait GatewayEntries: Send + Sync {
    async fn entry(&self, gateway: &[u8; 32]) -> Result<Option<GatewayEntry>, String>;
}

/// One thing to tell the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayAction {
    Set(Box<RelayLine>),
    Remove { lease: u64, gateway: [u8; 32] },
}

/// What the plan decided, and each slot it refused with the reason (for the logs).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SlotPlan {
    pub actions: Vec<RelayAction>,
    pub refused: Vec<String>,
}

/// The line for one accepted declaration (ADR-069 Amendment 5, section 3). The published address
/// is the Agent's own host:P from its configured range (`published`). The container's address is
/// the container's literal IP with the declared container port C, which is the declaration's port.
/// No registry entry for its gateway, or no running container, means no line.
pub fn line_for(
    ds: &DeclaredSlot,
    lease: u64,
    provider: [u8; 32],
    published: &str,
    gateway: Option<&GatewayEntry>,
    container: Option<&RunningContainer>,
) -> Result<RelayLine, String> {
    let entry = gateway.ok_or("the gateway has no registry entry; no line")?;
    let c = container.ok_or("no container of this lease is running here; no line")?;
    // RW4: the container is a literal IP, and its port is the declared container port.
    let ip: std::net::IpAddr = c
        .address
        .parse()
        .map_err(|_| "the container's address is not a literal IP; no line")?;
    let container_port = ds.declaration.port;
    if container_port == 0 {
        return Err("the declaration names no container port; no line".into());
    }
    let published_addr: std::net::SocketAddr = published
        .parse()
        .map_err(|_| "the published address is not a literal host:port; no line")?;
    if published_addr.port() == 0 {
        return Err("the published port is zero; no line".into());
    }
    let d = &ds.declaration;
    Ok(RelayLine {
        lease,
        host_port: published.to_string(),
        container: std::net::SocketAddr::new(ip, container_port).to_string(),
        container_id: c.id.clone(),
        container_port,
        genesis: d.genesis,
        provider,
        gateway: d.gateway,
        gateway_key: entry.transport_key,
        digest: ds.payload_digest,
        expires: ds.not_after as i64,
    })
}

/// Reads the lease's slots in order through the floors and plans the relay's actions.
/// `gateway_entry` reads the registry for one gateway account (None when there is none).
#[allow(clippy::too_many_arguments)]
pub async fn plan(
    fetch: &IngressSlotFetch,
    lease: u64,
    provider: [u8; 32],
    now: u64,
    head_block: u64,
    private_key: &PrivateKey,
    floors: &mut SlotFloors,
    public_ip: &str,
    ports: &mut crate::published_ports::PublishedPorts,
    gateways: &dyn GatewayEntries,
    containers: &dyn RunningContainers,
) -> SlotPlan {
    let mut out = SlotPlan::default();
    for (i, frame) in fetch.frames.iter().enumerate() {
        let Some(frame) = frame else { continue };
        let slot = i as u8;
        match read_slot(
            frame,
            &fetch.consumer,
            &fetch.genesis,
            lease,
            slot,
            now,
            head_block,
            private_key,
            floors,
        ) {
            Err(e) => out.refused.push(format!("slot {slot}: {e}")),
            Ok(ReadOutcome::Withdrawn { gateway }) => {
                out.actions.push(RelayAction::Remove { lease, gateway });
            }
            Ok(ReadOutcome::Declared(ds)) => {
                let entry = match gateways.entry(&ds.declaration.gateway).await {
                    Ok(entry) => entry,
                    Err(why) => {
                        out.refused.push(format!(
                            "slot {slot}: the registry read failed ({why}); existing lines are kept"
                        ));
                        continue;
                    }
                };
                let container = containers.running(lease);
                // AW9: a declaration takes a port only once the gateway and the container are known.
                let (Some(entry), Some(container)) = (entry, container) else {
                    out.refused.push(format!(
                        "slot {slot}: no registry entry or no running container; no line"
                    ));
                    continue;
                };
                // AW4: one lease has one container port; another C is refused.
                if let Some(held) = ports.container_port(lease) {
                    if held != ds.declaration.port {
                        out.refused.push(format!(
                            "slot {slot}: a second declaration with another container port is refused"
                        ));
                        continue;
                    }
                }
                let port = match ports.port_for_at(lease, now) {
                    Ok(port) => port,
                    Err(e) => {
                        out.refused.push(format!("slot {slot}: {e}"));
                        continue;
                    }
                };
                if let Err(e) = ports.set_container_port(lease, ds.declaration.port) {
                    out.refused.push(format!("slot {slot}: {e}"));
                    continue;
                }
                let published = format!("{public_ip}:{port}");
                match line_for(
                    &ds,
                    lease,
                    provider,
                    &published,
                    Some(&entry),
                    Some(&container),
                ) {
                    Ok(line) => out.actions.push(RelayAction::Set(Box::new(line))),
                    Err(why) => out.refused.push(format!("slot {slot}: {why}")),
                }
            }
        }
    }
    out
}

/// What one pass of the wiring needs from the Agent for one lease.
pub struct PassInput<'a> {
    pub lease: u64,
    pub provider: [u8; 32],
    pub now: u64,
    pub head_block: u64,
    pub private_key: &'a PrivateKey,
    pub floors: &'a mut SlotFloors,
    pub ports: &'a mut crate::published_ports::PublishedPorts,
    /// The Agent's public IP literal; the published address is this with the lease's port P.
    pub public_ip: &'a str,
    pub relay_socket: &'a Path,
    pub relay_uid: u32,
}

/// One pass for one lease: choose the lease's P, plan from the fetched slots, and send the actions
/// to the relay. The relay socket is touched only when there is something to send.
pub async fn pass(
    input: PassInput<'_>,
    fetch: &IngressSlotFetch,
    gateways: &dyn GatewayEntries,
    containers: &dyn RunningContainers,
) -> io::Result<SlotPlan> {
    let plan = plan(
        fetch,
        input.lease,
        input.provider,
        input.now,
        input.head_block,
        input.private_key,
        input.floors,
        input.public_ip,
        input.ports,
        gateways,
        containers,
    )
    .await;
    if !plan.actions.is_empty() {
        let mut conn = connect(input.relay_socket, input.relay_uid)?;
        send(&mut conn, &plan.actions)?;
    }
    Ok(plan)
}

/// Connects to the relay socket and refuses it unless the socket belongs to the expected uid
/// (the relay runs as its own user; the Agent checks the owner before it sends anything).
pub fn connect(path: &Path, expected_uid: u32) -> io::Result<UnixStream> {
    let owner = std::fs::metadata(path)?.uid();
    if owner != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the relay socket is not owned by the expected user",
        ));
    }
    UnixStream::connect(path)
}

/// Writes the plan's actions to the relay, one frame each.
pub fn send(w: &mut impl Write, actions: &[RelayAction]) -> io::Result<()> {
    for a in actions {
        let frame = match a {
            RelayAction::Set(line) => set_frame(line),
            RelayAction::Remove { lease, gateway } => remove_frame(*lease, gateway),
        }
        .map_err(io::Error::other)?;
        w.write_all(&frame)?;
    }
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress_slots::parse_declaration;
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::os::unix::net::UnixListener;

    fn vector() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/ingress-payload-go.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn declared() -> DeclaredSlot {
        let payload = hex::decode(vector()["payload"].as_str().unwrap()).unwrap();
        DeclaredSlot {
            declaration: parse_declaration(&payload).unwrap(),
            payload_digest: Sha256::digest(&payload).into(),
            not_after: 4_000_000_000,
        }
    }

    const PUBLISHED: &str = "203.0.113.7:20443";

    fn entry() -> GatewayEntry {
        GatewayEntry {
            transport_key: [0x77; 32],
            bond: 1,
        }
    }

    fn container() -> RunningContainer {
        RunningContainer {
            name: "web".into(),
            id: "abc123".into(),
            address: "10.0.0.5".into(),
        }
    }

    #[test]
    fn a_declaration_with_its_gateway_and_container_gives_the_line() {
        let ds = declared();
        let line = line_for(
            &ds,
            7,
            [2; 32],
            PUBLISHED,
            Some(&entry()),
            Some(&container()),
        )
        .unwrap();
        assert_eq!(line.gateway, ds.declaration.gateway);
        assert_eq!(
            line.host_port, PUBLISHED,
            "the published address is the Agent's own host:P"
        );
        assert_eq!(
            line.container,
            format!("10.0.0.5:{}", ds.declaration.port),
            "the container is its literal IP with the declared port C"
        );
        assert_eq!(line.container_port, ds.declaration.port);
        assert_eq!(line.gateway_key, [0x77; 32]);
        assert_eq!(line.digest, ds.payload_digest);
        assert_eq!(line.expires, 4_000_000_000);
    }

    #[test]
    fn the_line_ends_at_the_frame_not_after_in_unix_seconds_never_a_block() {
        let ds = declared();
        let line = line_for(
            &ds,
            7,
            [2; 32],
            PUBLISHED,
            Some(&entry()),
            Some(&container()),
        )
        .unwrap();
        // The relay's expires is Unix seconds; the declaration's expiry is a block number.
        assert_eq!(line.expires, ds.not_after as i64);
        assert_ne!(
            line.expires, ds.declaration.expiry as i64,
            "a block number was sent as the end"
        );
        assert!(line.expires > 1_000_000_000, "the end is not a Unix time");
    }

    #[test]
    fn no_registry_entry_or_no_container_means_no_line() {
        let ds = declared();
        assert!(line_for(&ds, 7, [2; 32], PUBLISHED, None, Some(&container())).is_err());
        assert!(line_for(&ds, 7, [2; 32], PUBLISHED, Some(&entry()), None).is_err());
        let named = RunningContainer {
            address: "web".into(),
            ..container()
        };
        assert!(
            line_for(&ds, 7, [2; 32], PUBLISHED, Some(&entry()), Some(&named)).is_err(),
            "RW4: a name is no address"
        );
        assert!(line_for(
            &ds,
            7,
            [2; 32],
            "not-an-address",
            Some(&entry()),
            Some(&container())
        )
        .is_err());
    }

    struct Fixed(Option<RunningContainer>);
    impl RunningContainers for Fixed {
        fn running(&self, _lease: u64) -> Option<RunningContainer> {
            self.0.clone()
        }
    }

    struct NoEntries;
    #[async_trait::async_trait]
    impl GatewayEntries for NoEntries {
        async fn entry(&self, _gateway: &[u8; 32]) -> Result<Option<GatewayEntry>, String> {
            Ok(None)
        }
    }

    struct Registry(Result<Option<GatewayEntry>, String>);
    #[async_trait::async_trait]
    impl GatewayEntries for Registry {
        async fn entry(&self, _gateway: &[u8; 32]) -> Result<Option<GatewayEntry>, String> {
            self.0.clone()
        }
    }

    fn fresh_ports() -> crate::published_ports::PublishedPorts {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wiring-ports-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        crate::published_ports::PublishedPorts::open(
            &dir.join("ports.json"),
            crate::published_ports::PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap()
    }

    async fn run_pass(
        floors: &mut SlotFloors,
        fetch: &IngressSlotFetch,
        private: &PrivateKey,
        lease: u64,
        reg: &Registry,
    ) -> SlotPlan {
        let mut ports = fresh_ports();
        plan(
            fetch,
            lease,
            [3; 32],
            1_000,
            100,
            private,
            floors,
            "203.0.113.7",
            &mut ports,
            reg,
            &Fixed(Some(container())),
        )
        .await
    }

    #[tokio::test]
    async fn a_failed_registry_read_keeps_the_frame_and_the_line_comes_on_the_next_pass() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let dir = std::env::temp_dir().join(format!("wiring-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut floors = SlotFloors::open(&dir.join("floors.json")).unwrap();
        let fetch = IngressSlotFetch {
            genesis: d.genesis,
            consumer: d.account,
            frames: [Some(frame), None, None, None],
        };
        // Pass one: the registry is down. Nothing is sent, and the frame's floor has moved.
        let first = run_pass(
            &mut floors,
            &fetch,
            &private,
            d.lease,
            &Registry(Err("rpc down".into())),
        )
        .await;
        assert!(first.actions.is_empty(), "a failed read sends nothing");
        assert_eq!(first.refused.len(), 1);
        // Pass two: the same frame, the registry answers. The line comes now.
        let second = run_pass(
            &mut floors,
            &fetch,
            &private,
            d.lease,
            &Registry(Ok(Some(entry()))),
        )
        .await;
        assert_eq!(
            second.refused,
            Vec::<String>::new(),
            "the same declaration is not stale"
        );
        assert!(
            matches!(second.actions.as_slice(), [RelayAction::Set(_)]),
            "the line comes on the next pass"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_pass_with_nothing_accepted_never_touches_the_relay_socket() {
        let dir = std::env::temp_dir().join(format!("wiring-pass-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut floors = SlotFloors::open(&dir.join("floors.json")).unwrap();
        let mut ports = crate::published_ports::PublishedPorts::open(
            &dir.join("ports.json"),
            crate::published_ports::PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap();
        let (_, key) = crate::hybridkem::generate_keypair().unwrap();
        // A socket path that does not exist: a pass that tried to connect would fail.
        let missing = dir.join("no-relay.sock");
        // One garbage frame in slot 0: refused by the reader, so nothing is sent.
        let fetch = IngressSlotFetch {
            genesis: [1; 32],
            consumer: [2; 32],
            frames: [Some(vec![0u8; 100]), None, None, None],
        };
        let input = PassInput {
            lease: 7,
            provider: [3; 32],
            now: 1_000,
            head_block: 100,
            private_key: &key,
            floors: &mut floors,
            ports: &mut ports,
            public_ip: "203.0.113.7",
            relay_socket: &missing,
            relay_uid: 0,
        };
        let plan = pass(input, &fetch, &NoEntries, &Fixed(None)).await.unwrap();
        assert!(plan.actions.is_empty());
        assert_eq!(plan.refused.len(), 1);
        assert_eq!(
            ports.get(7),
            None,
            "nothing accepted, so no port is taken (AW9)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_second_declaration_with_another_container_port_is_refused() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let dir = std::env::temp_dir().join(format!("wiring-aw4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut floors = SlotFloors::open(&dir.join("floors.json")).unwrap();
        let mut ports = crate::published_ports::PublishedPorts::open(
            &dir.join("ports.json"),
            crate::published_ports::PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap();
        ports
            .set_container_port(d.lease, d.port.wrapping_add(1))
            .unwrap();
        let fetch = IngressSlotFetch {
            genesis: d.genesis,
            consumer: d.account,
            frames: [Some(frame), None, None, None],
        };
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        assert!(got.actions.is_empty(), "a second C sends nothing");
        assert!(
            got.refused
                .iter()
                .any(|r| r.contains("another container port")),
            "AW4: {:?}",
            got.refused
        );
        assert_eq!(ports.get(d.lease), None, "and takes no port");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn empty_slots_plan_nothing() {
        let dir = std::env::temp_dir().join(format!("wiring-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut floors = SlotFloors::open(&dir.join("floors.json")).unwrap();
        let (_, key) = crate::hybridkem::generate_keypair().unwrap();
        let fetch = IngressSlotFetch {
            genesis: [1; 32],
            consumer: [2; 32],
            frames: [None, None, None, None],
        };
        let mut ports = fresh_ports();
        let p = plan(
            &fetch,
            7,
            [3; 32],
            1_000,
            100,
            &key,
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &NoEntries,
            &Fixed(None),
        )
        .await;
        assert_eq!(p, SlotPlan::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_relay_socket_owned_by_another_uid_is_refused() {
        let dir = std::env::temp_dir().join(format!("wiring-uid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relay.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let mine = std::fs::metadata(&path).unwrap().uid();
        assert!(connect(&path, mine).is_ok());
        let err = connect(&path, mine.wrapping_add(1)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_actions_reach_the_relay_socket_in_order() {
        let dir = std::env::temp_dir().join(format!("wiring-send-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let reader = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut all = Vec::new();
            s.read_to_end(&mut all).unwrap();
            all
        });
        let mine = std::fs::metadata(&path).unwrap().uid();
        let mut conn = connect(&path, mine).unwrap();
        let line = line_for(
            &declared(),
            7,
            [2; 32],
            PUBLISHED,
            Some(&entry()),
            Some(&container()),
        )
        .unwrap();
        let actions = vec![
            RelayAction::Set(Box::new(line)),
            RelayAction::Remove {
                lease: 7,
                gateway: [9; 32],
            },
        ];
        send(&mut conn, &actions).unwrap();
        drop(conn);
        let bytes = reader.join().unwrap();
        let first = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        let first_json: serde_json::Value = serde_json::from_slice(&bytes[4..4 + first]).unwrap();
        assert_eq!(first_json["op"], "set");
        let rest = &bytes[4 + first..];
        let second_json: serde_json::Value = serde_json::from_slice(
            &rest[4..4 + u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize],
        )
        .unwrap();
        assert_eq!(second_json["op"], "remove");
        assert_eq!(second_json["lease"], 7);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
