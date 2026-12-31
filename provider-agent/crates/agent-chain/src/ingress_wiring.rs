//! The Agent's ingress wiring (ADR-069 Amendment 5, section 3a): reads a lease's four slots through
//! the floors, turns each accepted declaration into a relay line, and sends the lines and the
//! withdrawals to the relay socket. The caller decides whether this runs at all (an off switch in
//! agent-cli). Nothing here reads the chain beyond the gateway entry it is given.

use std::io;

use agent_core::challenge_gate::GatewayEntry;

use crate::delivery::IngressSlotFetch;
use crate::hybridkem::PrivateKey;
use crate::ingress_slots::{
    read_slot_with_keys, verify_frame, DeclaredSlot, ReadOutcome, Signing, SlotFloors,
};
use crate::published_ports::SlotLines;
use crate::relay_link::RelayLink;
use crate::relay_wire::RelayLine;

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

#[async_trait::async_trait]
pub trait RunningContainers: Send + Sync {
    /// The container that runs `lease` here. `Ok(None)`: none does. `Err`: it could not be told.
    async fn running(&self, lease: u64) -> Result<Option<RunningContainer>, String>;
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
    Remove {
        lease: u64,
        gateway: [u8; 32],
    },
    /// The line the relay holds ends no later than this Unix second.
    EndBy {
        lease: u64,
        gateway: [u8; 32],
        expires: i64,
    },
}

/// What the plan decided, and each slot it refused with the reason (for the logs).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SlotPlan {
    /// The lease's lines, slot by slot, once the actions are applied.
    pub lines: SlotLines,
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

/// Drops every slot that names `gateway`.
fn forget(lines: &mut SlotLines, gateway: &[u8; 32]) {
    lines.retain(|_, held| held != gateway);
}

/// Reads the lease's slots in order through the floors and plans the relay's actions.
///
/// The lines a lease keeps are those its slots name (AW13): a slot that changes, withdraws or is
/// refused gives up what it named, and a slot that could not be read, or whose gateway could not
/// be looked up, keeps it. The removals come first in the plan.
#[allow(clippy::too_many_arguments)]
pub async fn plan(
    fetch: &IngressSlotFetch,
    lease: u64,
    provider: [u8; 32],
    now: u64,
    head_block: u64,
    private_key: &PrivateKey,
    previous: &[PrivateKey],
    floors: &mut SlotFloors,
    public_ip: &str,
    ports: &mut crate::published_ports::PublishedPorts,
    gateways: &dyn GatewayEntries,
    containers: &dyn RunningContainers,
) -> SlotPlan {
    let mut out = SlotPlan::default();
    let before = ports.slot_lines(lease);
    let mut after = before.clone();
    // Gateways whose slot withdrew: their line is removed whether it is on record or not.
    let mut gone = std::collections::BTreeSet::new();
    let mut sets: Vec<Box<RelayLine>> = Vec::new();
    // A line ends with the period of the key that opened it (ADR-044 Amendment 10), whatever the
    // mailboxes serve. A line with no record was opened under the account's own key. Without a
    // readable key-change record, no line ends on it.
    if let Some(open) = &fetch.open_keys {
        for slot in before.keys() {
            let opener = floors.opener(lease, *slot).unwrap_or(fetch.consumer);
            if opener != fetch.signer && !open.contains(&opener) {
                after.remove(slot);
                out.refused.push(format!(
                    "slot {slot}: the key that opened its line has no period now; the line ends"
                ));
            }
        }
    }
    // Who signed each frame: the key in force, or a replaced key whose period is open. Under a replaced key
    // only the declaration this Agent already applied is read again.
    let mut frames = Vec::new();
    for (i, frame) in fetch.frames.iter().enumerate() {
        let Some(frame) = frame else { continue };
        let slot = i as u8;
        let signed_by = |key: &[u8; 32]| verify_frame(frame, key, &fetch.genesis, lease, slot);
        let why = match signed_by(&fetch.signer) {
            Ok(_) => {
                frames.push((slot, fetch.signer, frame));
                continue;
            }
            Err(why) => why,
        };
        let replaced = fetch
            .open_keys
            .iter()
            .flatten()
            .find_map(|key| signed_by(key).ok().map(|read| (*key, read)));
        match replaced {
            None => out.refused.push(format!("slot {slot}: {why}")),
            Some((key, read)) => {
                let who = Signing {
                    account: fetch.consumer,
                    signer: key,
                };
                if floors.already_applied(lease, slot, who, &read) {
                    frames.push((slot, key, frame));
                } else {
                    out.refused.push(format!(
                        "slot {slot}: a replaced key signed it and it was not applied before the change"
                    ));
                }
            }
        }
    }
    // The key in force first: what it declares in this pass is there before a replaced key's frame is read.
    frames.sort_by_key(|(_, key, _)| *key != fetch.signer);
    for (slot, used, frame) in frames {
        let current = used == fetch.signer;
        let read = read_slot_with_keys(
            frame,
            Signing {
                account: fetch.consumer,
                signer: used,
            },
            &fetch.genesis,
            lease,
            slot,
            now,
            head_block,
            private_key,
            previous,
            floors,
        );
        if !current {
            // A replaced key's frame never touches a line of the key in force: not its slot, not its gateway.
            let named = match &read {
                Ok(ReadOutcome::Withdrawn { gateway }) => Some(*gateway),
                Ok(ReadOutcome::Declared(ds)) => Some(ds.declaration.gateway),
                Err(_) => None,
            };
            if after.iter().any(|(held, gw)| {
                (*held == slot || Some(*gw) == named)
                    && floors.opener(lease, *held).unwrap_or(fetch.consumer) == fetch.signer
            }) {
                out.refused.push(format!(
                    "slot {slot}: the key in force holds this line; the replaced key's frame is not used"
                ));
                continue;
            }
        }
        let ds = match read {
            Err(e) => {
                out.refused.push(format!("slot {slot}: {e}"));
                continue;
            }
            Ok(ReadOutcome::Withdrawn { gateway }) => {
                after.remove(&slot);
                forget(&mut after, &gateway);
                sets.retain(|line| line.gateway != gateway);
                gone.insert(gateway);
                continue;
            }
            Ok(ReadOutcome::Declared(ds)) => ds,
        };
        let gw = ds.declaration.gateway;
        let entry = match gateways.entry(&gw).await {
            Ok(entry) => entry,
            Err(why) => {
                out.refused.push(format!(
                    "slot {slot}: the registry read failed ({why}); existing lines are kept"
                ));
                continue;
            }
        };
        let container = match containers.running(lease).await {
            Ok(container) => container,
            Err(why) => {
                out.refused.push(format!(
                    "slot {slot}: cannot tell what runs the lease ({why}); existing lines are kept"
                ));
                continue;
            }
        };
        // AW3: a lost container takes every line of the lease down.
        let Some(container) = container else {
            after.clear();
            sets.clear();
            out.refused.push(format!(
                "slot {slot}: no running container; the lease's lines are removed"
            ));
            continue;
        };
        // What the slot named before is replaced, whatever becomes of the new declaration.
        after.remove(&slot);
        // AW3: a gateway that left the registry loses its line.
        let Some(entry) = entry else {
            forget(&mut after, &gw);
            sets.retain(|line| line.gateway != gw);
            out.refused.push(format!(
                "slot {slot}: the gateway is not in the registry; no line"
            ));
            continue;
        };
        // AW9: a declaration takes a port only once the gateway and the container are known.
        // AW4 (AW11): a new C is compared only with the other gateways' lines. With none of them
        // holding a line, this declaration sets the lease's C. A replaced key's line does not hold C
        // against the key in force: it ends instead.
        if current
            && ports
                .container_port(lease)
                .is_some_and(|held| held != ds.declaration.port)
        {
            after.retain(|held, _| {
                floors.opener(lease, *held).unwrap_or(fetch.consumer) == fetch.signer
            });
        }
        if after.values().any(|held| *held != gw)
            && ports
                .container_port(lease)
                .is_some_and(|held| held != ds.declaration.port)
        {
            forget(&mut after, &gw);
            sets.retain(|line| line.gateway != gw);
            out.refused.push(format!(
                "slot {slot}: a second declaration with another container port is refused"
            ));
            continue;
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
        let published = match public_ip.parse() {
            Ok(ip) => std::net::SocketAddr::new(ip, port).to_string(),
            Err(_) => {
                out.refused.push(format!(
                    "slot {slot}: the public address is not an IP; no line"
                ));
                continue;
            }
        };
        match line_for(
            &ds,
            lease,
            provider,
            &published,
            Some(&entry),
            Some(&container),
        ) {
            Ok(mut line) => {
                // A line under a replaced key expires no later than that key's period ends, so the relay
                // ends it even if the Agent is stopped (ADR-044 Amendment 10).
                if !current {
                    if let Some((_, end)) = fetch.open_period_ends.iter().find(|(k, _)| *k == used)
                    {
                        line.expires = line.expires.min(*end);
                    }
                }
                // The key that opened the line is recorded with it, so the line ends with that key's period.
                if let Err(e) = floors.set_opener(lease, slot, used) {
                    forget(&mut after, &gw);
                    sets.retain(|line| line.gateway != gw);
                    out.refused.push(format!("slot {slot}: {e}"));
                    continue;
                }
                // A gateway in two slots: the later revision is the one the floors let through.
                forget(&mut after, &gw);
                after.insert(slot, gw);
                sets.retain(|line| line.gateway != gw);
                sets.push(Box::new(line));
            }
            Err(why) => {
                forget(&mut after, &gw);
                sets.retain(|line| line.gateway != gw);
                out.refused.push(format!("slot {slot}: {why}"));
            }
        }
    }
    // The lines kept from an earlier pass were set with their own end: those of a replaced key now end by
    // its period, also when no mailbox serves their frame any more.
    let mut ends = Vec::new();
    for (slot, gateway) in &after {
        let opener = floors.opener(lease, *slot).unwrap_or(fetch.consumer);
        if opener == fetch.signer {
            continue;
        }
        if let Some((_, expires)) = fetch.open_period_ends.iter().find(|(k, _)| *k == opener) {
            ends.push(RelayAction::EndBy {
                lease,
                gateway: *gateway,
                expires: *expires,
            });
        }
    }
    // A slot with no line keeps no opener.
    for slot in (0..crate::ingress_slots::SLOTS).filter(|slot| !after.contains_key(slot)) {
        if let Err(e) = floors.clear_opener(lease, slot) {
            out.refused.push(format!("slot {slot}: {e}"));
        }
    }
    gone.extend(before.values().copied());
    for held in after.values() {
        gone.remove(held);
    }
    out.actions.extend(
        gone.into_iter()
            .map(|gateway| RelayAction::Remove { lease, gateway }),
    );
    out.actions.extend(sets.into_iter().map(RelayAction::Set));
    out.actions.extend(ends);
    out.lines = after;
    out
}

/// What one pass of the wiring needs from the Agent for one lease.
pub struct PassInput<'a> {
    pub lease: u64,
    pub provider: [u8; 32],
    pub now: u64,
    pub head_block: u64,
    pub private_key: &'a PrivateKey,
    /// The encryption keys this Agent replaced, newest first.
    pub previous: &'a [PrivateKey],
    pub floors: &'a mut SlotFloors,
    pub ports: &'a mut crate::published_ports::PublishedPorts,
    /// The Agent's public IP literal; the published address is this with the lease's port P.
    pub public_ip: &'a str,
    pub relay: &'a RelayLink,
}

/// One pass for one lease: choose the lease's P, plan from the fetched slots, and put the actions
/// into the relay's table, which the link to the relay sends.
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
        input.previous,
        input.floors,
        input.public_ip,
        input.ports,
        gateways,
        containers,
    )
    .await;
    let mut plan = plan;
    for action in &plan.actions {
        match action {
            RelayAction::Set(line) => {
                if let Err(why) = input.relay.set((**line).clone()) {
                    plan.refused.push(format!("the line is not sent: {why}"));
                    input.relay.remove(line.lease, line.gateway);
                    plan.lines.retain(|_, held| *held != line.gateway);
                }
            }
            RelayAction::Remove { lease, gateway } => input.relay.remove(*lease, *gateway),
            RelayAction::EndBy {
                lease,
                gateway,
                expires,
            } => {
                if let Err(why) = input.relay.end_by(*lease, *gateway, *expires) {
                    plan.refused
                        .push(format!("the line's new end is not sent: {why}"));
                    input.relay.remove(*lease, *gateway);
                    plan.lines.retain(|_, held| held != gateway);
                }
            }
        }
    }
    // AW3: the record moves only after the relay's table has the change.
    input
        .ports
        .record_lines(input.lease, plan.lines.clone())
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress_slots::parse_declaration;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncReadExt;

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
    #[async_trait::async_trait]
    impl RunningContainers for Fixed {
        async fn running(&self, _lease: u64) -> Result<Option<RunningContainer>, String> {
            Ok(self.0.clone())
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
            &[],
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
            signer: d.account,
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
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
    async fn a_pass_sends_an_accepted_declaration_to_the_relay_and_nothing_else() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let dir = tempfile::tempdir().unwrap();
        let mut floors = SlotFloors::open(&dir.path().join("floors.json")).unwrap();
        let mut ports = crate::published_ports::PublishedPorts::open(
            &dir.path().join("ports.json"),
            crate::published_ports::PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap();
        let socket = dir.path().join("relay").join("relay.sock");
        let me = std::fs::metadata("/proc/self").unwrap().uid();
        let relay =
            RelayLink::listen(&socket, me, std::sync::Arc::new(Fixed(Some(container())))).unwrap();
        let mut run = async |frames| {
            let fetch = IngressSlotFetch {
                genesis: d.genesis,
                consumer: d.account,
                signer: d.account,
                open_keys: Some(Vec::new()),
                open_period_ends: Vec::new(),
                frames,
            };
            let input = PassInput {
                lease: d.lease,
                provider: [3; 32],
                now: 1_000,
                head_block: 100,
                private_key: &private,
                previous: &[],
                floors: &mut floors,
                ports: &mut ports,
                public_ip: "203.0.113.7",
                relay: &relay,
            };
            let registry = Registry(Ok(Some(entry())));
            let plan = pass(input, &fetch, &registry, &Fixed(Some(container())))
                .await
                .unwrap();
            (plan, ports.get(d.lease))
        };

        // A garbage frame is refused by the reader: the table stays empty.
        let (plan, port) = run([Some(vec![0u8; 100]), None, None, None]).await;
        assert!(plan.actions.is_empty());
        assert_eq!(plan.refused.len(), 1);
        assert_eq!(port, None, "nothing accepted, so no port is taken (AW9)");
        let (plan, _) = run([Some(frame), None, None, None]).await;
        assert_eq!(plan.refused, Vec::<String>::new());

        let mut to = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let mut length = [0; 4];
        to.read_exact(&mut length).await.unwrap();
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        to.read_exact(&mut body).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["op"], "set");
        assert_eq!(body["line"]["lease"], d.lease);
        assert_eq!(body["line"]["host_port"], "203.0.113.7:20000");
    }

    #[tokio::test]
    async fn a_pass_with_nothing_accepted_puts_nothing_in_the_relay_table() {
        let (d, _frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let dir = tempfile::tempdir().unwrap();
        let mut floors = SlotFloors::open(&dir.path().join("floors.json")).unwrap();
        let mut ports = crate::published_ports::PublishedPorts::open(
            &dir.path().join("ports.json"),
            crate::published_ports::PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap();
        let socket = dir.path().join("relay").join("relay.sock");
        let me = std::fs::metadata("/proc/self").unwrap().uid();
        let relay =
            RelayLink::listen(&socket, me, std::sync::Arc::new(Fixed(Some(container())))).unwrap();
        // One garbage frame in slot 0: refused by the reader, so nothing is accepted.
        let fetch = IngressSlotFetch {
            genesis: d.genesis,
            consumer: d.account,
            signer: d.account,
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
            frames: [Some(vec![0u8; 100]), None, None, None],
        };
        let input = PassInput {
            lease: d.lease,
            provider: [3; 32],
            now: 1_000,
            head_block: 100,
            private_key: &private,
            previous: &[],
            floors: &mut floors,
            ports: &mut ports,
            public_ip: "203.0.113.7",
            relay: &relay,
        };
        let plan = pass(
            input,
            &fetch,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await
        .unwrap();
        assert!(plan.actions.is_empty());
        assert_eq!(plan.refused.len(), 1);
        assert!(
            relay.leases().is_empty(),
            "nothing accepted, so the relay table holds no line"
        );
        assert_eq!(ports.get(d.lease), None, "no port is taken");
    }

    #[tokio::test]
    async fn a_pass_removes_the_old_line_before_it_sends_the_new_one() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let old = [9u8; 32];
        assert_ne!(old, d.gateway);
        let dir = tempfile::tempdir().unwrap();
        let mut floors = SlotFloors::open(&dir.path().join("floors.json")).unwrap();
        let mut ports = crate::published_ports::PublishedPorts::open(
            &dir.path().join("ports.json"),
            crate::published_ports::PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap();
        let socket = dir.path().join("relay").join("relay.sock");
        let me = std::fs::metadata("/proc/self").unwrap().uid();
        let relay =
            RelayLink::listen(&socket, me, std::sync::Arc::new(Fixed(Some(container())))).unwrap();
        // The lease's line through the old gateway is in the relay's table and in the record.
        let mut old_line = line_for(
            &declared(),
            d.lease,
            [3; 32],
            PUBLISHED,
            Some(&entry()),
            Some(&container()),
        )
        .unwrap();
        old_line.gateway = old;
        relay.set(old_line).unwrap();
        ports
            .record_lines(d.lease, SlotLines::from([(0, old)]))
            .unwrap();

        let mut from = tokio::net::UnixStream::connect(&socket).await.unwrap();
        for _ in 0..200 {
            if relay.connected() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let fetch = IngressSlotFetch {
            genesis: d.genesis,
            consumer: d.account,
            signer: d.account,
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
            frames: [Some(frame), None, None, None],
        };
        let input = PassInput {
            lease: d.lease,
            provider: [3; 32],
            now: 1_000,
            head_block: 100,
            private_key: &private,
            previous: &[],
            floors: &mut floors,
            ports: &mut ports,
            public_ip: "203.0.113.7",
            relay: &relay,
        };
        let plan = pass(
            input,
            &fetch,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await
        .unwrap();
        assert_eq!(plan.refused, Vec::<String>::new());

        // The table's replay on connect comes first (the old line), then the pass's frames.
        let mut ops = Vec::new();
        for _ in 0..3 {
            let mut length = [0; 4];
            from.read_exact(&mut length).await.unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            from.read_exact(&mut body).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            ops.push(body["op"].as_str().unwrap().to_owned());
        }
        assert_eq!(
            ops,
            ["set", "remove", "set"],
            "the old line is ended before the new one is sent"
        );
    }

    fn aw3_floors() -> SlotFloors {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wiring-aw3-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        SlotFloors::open(&dir.join("floors.json")).unwrap()
    }

    fn one_frame(frame: Vec<u8>) -> IngressSlotFetch {
        IngressSlotFetch {
            genesis: [0; 32],
            consumer: [0; 32],
            signer: [0; 32],
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
            frames: [Some(frame), None, None, None],
        }
    }

    /// The Agent applied the frame while the account signed for itself.
    fn apply_before(
        floors: &mut SlotFloors,
        frame: &[u8],
        d: &agent_core::gateway_ingress::IngressDeclaration,
        private: &PrivateKey,
    ) {
        let who = Signing {
            account: d.account,
            signer: d.account,
        };
        crate::ingress_slots::read_slot(
            frame, who, &d.genesis, d.lease, 0, 1_000, 100, private, floors,
        )
        .unwrap();
    }

    /// Plans one pass for a lease whose line was opened under the account's own key, with the given
    /// key in force and open periods, and no frame served.
    async fn pass_after_a_change(
        open_keys: Option<Vec<[u8; 32]>>,
        signer: [u8; 32],
        frame: Option<Vec<u8>>,
        d: &agent_core::gateway_ingress::IngressDeclaration,
        private: &PrivateKey,
    ) -> (SlotPlan, SlotFloors) {
        let fetch = IngressSlotFetch {
            genesis: d.genesis,
            consumer: d.account,
            signer,
            open_keys,
            open_period_ends: Vec::new(),
            frames: [frame, None, None, None],
        };
        let mut floors = aw3_floors();
        if let Some(frame) = &fetch.frames[0] {
            apply_before(&mut floors, frame, d, private);
        }
        let mut ports = fresh_ports();
        ports
            .record_lines(d.lease, SlotLines::from([(0, d.gateway)]))
            .unwrap();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        (got, floors)
    }

    #[tokio::test]
    async fn a_line_under_a_key_with_no_period_ends_with_that_period() {
        let (d, _frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let (got, _) = pass_after_a_change(Some(Vec::new()), [0x77; 32], None, &d, &private).await;
        assert_eq!(
            got.actions,
            vec![RelayAction::Remove {
                lease: d.lease,
                gateway: d.gateway
            }],
            "{:?}",
            got.refused
        );
    }

    #[tokio::test]
    async fn a_line_under_an_open_period_is_kept() {
        let (d, _frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let (got, _) =
            pass_after_a_change(Some(vec![d.account]), [0x77; 32], None, &d, &private).await;
        assert!(got.actions.is_empty(), "{:?}", got.actions);
    }

    #[tokio::test]
    async fn an_unreadable_key_change_record_ends_no_line() {
        let (d, _frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let (got, _) = pass_after_a_change(None, [0x77; 32], None, &d, &private).await;
        assert!(got.actions.is_empty(), "{:?}", got.actions);
    }

    #[tokio::test]
    async fn a_frame_under_an_open_replaced_key_declares_and_records_that_key() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let (got, floors) =
            pass_after_a_change(Some(vec![d.account]), [0x77; 32], Some(frame), &d, &private).await;
        assert_eq!(got.lines.get(&0), Some(&d.gateway), "{:?}", got.refused);
        assert_eq!(floors.opener(d.lease, 0), Some(d.account));
    }

    #[tokio::test]
    async fn a_line_under_a_replaced_key_expires_no_later_than_its_period() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = [0x77; 32];
        fetch.open_keys = Some(vec![d.account]);
        fetch.open_period_ends = vec![(d.account, 2_000)];
        let mut floors = aw3_floors();
        apply_before(&mut floors, fetch.frames[0].as_ref().unwrap(), &d, &private);
        let mut ports = fresh_ports();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        let line = got
            .actions
            .iter()
            .find_map(|a| match a {
                RelayAction::Set(line) => Some(line.clone()),
                _ => None,
            })
            .expect("the frame under the open key declares its line");
        assert_eq!(line.expires, 2_000, "{:?}", got.refused);
    }

    #[tokio::test]
    async fn a_restart_mid_period_keeps_the_recorded_key_and_reads_the_frame_again() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floors.json");
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = [0x77; 32];
        fetch.open_keys = Some(vec![d.account]);
        fetch.open_period_ends = vec![(d.account, 2_000)];
        {
            let mut floors = SlotFloors::open(&path).unwrap();
            apply_before(&mut floors, fetch.frames[0].as_ref().unwrap(), &d, &private);
            let mut ports = fresh_ports();
            plan(
                &fetch,
                d.lease,
                [3; 32],
                1_000,
                100,
                &private,
                &[],
                &mut floors,
                "203.0.113.7",
                &mut ports,
                &Registry(Ok(Some(entry()))),
                &Fixed(Some(container())),
            )
            .await;
        }
        // The Agent restarts: the floors come back from disk, and the same frame is read again.
        let mut floors = SlotFloors::open(&path).unwrap();
        assert_eq!(floors.opener(d.lease, 0), Some(d.account));
        let mut ports = fresh_ports();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        assert_eq!(got.lines.get(&0), Some(&d.gateway), "{:?}", got.refused);
    }

    /// A lease of an account that changed its key: the old key's period is open, up to Unix second 2 000.
    struct Changed {
        old: crate::ingress_slots::tests::Tenant,
        new: crate::ingress_slots::tests::Tenant,
        floors: SlotFloors,
        ports: crate::published_ports::PublishedPorts,
    }

    impl Changed {
        fn new() -> Self {
            Self {
                old: crate::ingress_slots::tests::Tenant::new(),
                new: crate::ingress_slots::tests::Tenant::new(),
                floors: aw3_floors(),
                ports: fresh_ports(),
            }
        }

        async fn pass(
            &mut self,
            changed: bool,
            open: bool,
            frames: [Option<Vec<u8>>; 4],
        ) -> SlotPlan {
            let old = self.old.account();
            let open = changed && open;
            let fetch = IngressSlotFetch {
                genesis: self.old.genesis,
                consumer: old,
                signer: if changed { self.new.account() } else { old },
                open_keys: Some(open.then_some(old).into_iter().collect()),
                open_period_ends: open.then_some((old, 2_000)).into_iter().collect(),
                frames,
            };
            let plan = plan(
                &fetch,
                7,
                [3; 32],
                1_000,
                100,
                &self.old.private,
                std::slice::from_ref(&self.new.private),
                &mut self.floors,
                "203.0.113.7",
                &mut self.ports,
                &Registry(Ok(Some(entry()))),
                &Fixed(Some(container())),
            )
            .await;
            self.ports.record_lines(7, plan.lines.clone()).unwrap();
            plan
        }
    }

    fn sets(plan: &SlotPlan) -> Vec<([u8; 32], u16)> {
        plan.actions
            .iter()
            .filter_map(|action| match action {
                RelayAction::Set(line) => Some((line.gateway, line.container_port)),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn a_new_frame_under_a_replaced_key_is_refused_in_its_period() {
        let mut lease = Changed::new();
        let applied = lease.old.frame(0, 5, [1; 32], 80);
        lease
            .pass(false, true, [Some(applied.clone()), None, None, None])
            .await;
        // Another declaration of the old key, never applied: refused, and the old line is kept.
        let later = lease.old.frame(0, 6, [9; 32], 80);
        let plan = lease
            .pass(true, true, [Some(later), None, None, None])
            .await;
        assert_eq!(sets(&plan), Vec::new());
        assert_eq!(plan.refused.len(), 1, "{:?}", plan.refused);
        assert_eq!(plan.lines, SlotLines::from([(0, [1; 32])]));
        // The one it applied is read again.
        let plan = lease
            .pass(true, true, [Some(applied), None, None, None])
            .await;
        assert_eq!(sets(&plan), vec![([1; 32], 80)], "{:?}", plan.refused);
    }

    #[tokio::test]
    async fn a_line_no_mailbox_serves_any_more_gets_the_end_of_its_period() {
        let mut lease = Changed::new();
        let applied = lease.old.frame(0, 5, [1; 32], 80);
        lease
            .pass(false, true, [Some(applied), None, None, None])
            .await;
        let plan = lease.pass(true, true, [None, None, None, None]).await;
        assert_eq!(
            plan.actions,
            vec![RelayAction::EndBy {
                lease: 7,
                gateway: [1; 32],
                expires: 2_000
            }]
        );
        let plan = lease.pass(true, false, [None, None, None, None]).await;
        assert_eq!(
            plan.actions,
            vec![RelayAction::Remove {
                lease: 7,
                gateway: [1; 32]
            }]
        );
        assert_eq!(lease.floors.opener(7, 0), None);
    }

    #[tokio::test]
    async fn nothing_of_a_replaced_key_holds_back_the_key_in_force() {
        let mut lease = Changed::new();
        // The old key fills the four slots, four gateways, with the highest revision.
        let old: [Option<Vec<u8>>; 4] = std::array::from_fn(|i| {
            Some(lease.old.frame(i as u8, u64::MAX, [i as u8 + 1; 32], 80))
        });
        let plan = lease.pass(false, true, old.clone()).await;
        assert_eq!(plan.lines.len(), 4, "{:?}", plan.refused);
        // The new key declares another gateway, another container port, with a low revision.
        let mut frames = old.clone();
        frames[2] = Some(lease.new.frame(2, 1, [8; 32], 8080));
        for _ in 0..2 {
            let plan = lease.pass(true, true, frames.clone()).await;
            assert_eq!(sets(&plan), vec![([8; 32], 8080)], "{:?}", plan.refused);
            assert_eq!(plan.lines, SlotLines::from([(2, [8; 32])]));
        }
        // After the period the new key's line stays.
        let plan = lease.pass(true, false, [None, None, None, None]).await;
        assert_eq!(plan.actions, Vec::new());
        assert_eq!(plan.lines, SlotLines::from([(2, [8; 32])]));
    }

    #[tokio::test]
    async fn a_replaced_keys_frame_never_touches_a_line_of_the_key_in_force() {
        let mut lease = Changed::new();
        let old = lease.old.frame(1, 5, [1; 32], 80);
        lease
            .pass(false, true, [None, Some(old.clone()), None, None])
            .await;
        // The same gateway under the new key, in an earlier slot than the old frame.
        let new = lease.new.frame(0, 1, [1; 32], 80);
        let plan = lease
            .pass(true, true, [Some(new), Some(old.clone()), None, None])
            .await;
        assert_eq!(plan.lines, SlotLines::from([(0, [1; 32])]));
        assert_eq!(lease.floors.opener(7, 0), Some(lease.new.account()));
        // The new frame isn't served in this pass: the old one still changes nothing.
        let plan = lease.pass(true, true, [None, Some(old), None, None]).await;
        assert_eq!(plan.actions, Vec::new());
        assert_eq!(plan.lines, SlotLines::from([(0, [1; 32])]));
    }

    #[tokio::test]
    async fn aw3_a_slot_naming_another_gateway_removes_the_old_line() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let old = [9u8; 32];
        assert_ne!(old, d.gateway);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = d.account;
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        ports
            .record_lines(d.lease, SlotLines::from([(0, old)]))
            .unwrap();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        assert_eq!(got.actions.len(), 2, "{:?}", got.refused);
        assert_eq!(
            got.actions[0],
            RelayAction::Remove {
                lease: d.lease,
                gateway: old
            }
        );
        assert!(matches!(got.actions[1], RelayAction::Set(_)));
    }

    #[tokio::test]
    async fn aw3_a_gateway_that_left_the_registry_loses_its_line() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = d.account;
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        ports
            .record_lines(d.lease, SlotLines::from([(0, d.gateway)]))
            .unwrap();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(None)),
            &Fixed(Some(container())),
        )
        .await;
        assert_eq!(
            got.actions,
            vec![RelayAction::Remove {
                lease: d.lease,
                gateway: d.gateway
            }]
        );
    }

    #[tokio::test]
    async fn aw3_a_lost_container_takes_every_line_of_the_lease_down() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = d.account;
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        ports
            .record_lines(d.lease, SlotLines::from([(0, d.gateway), (1, [9u8; 32])]))
            .unwrap();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(None),
        )
        .await;
        assert_eq!(got.actions.len(), 2, "{:?}", got.actions);
        assert!(got
            .actions
            .iter()
            .all(|a| matches!(a, RelayAction::Remove { .. })));
        assert!(!got.actions.is_empty());
    }

    #[tokio::test]
    async fn aw3_a_failed_registry_read_keeps_the_lines() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = d.account;
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        ports
            .record_lines(d.lease, SlotLines::from([(0, d.gateway)]))
            .unwrap();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Err("unreachable".into())),
            &Fixed(Some(container())),
        )
        .await;
        assert!(
            got.actions.is_empty(),
            "a failed read never removes (AW3): {:?}",
            got.actions
        );
        assert_eq!(ports.held_gateways(d.lease), vec![d.gateway]);
    }

    #[tokio::test]
    async fn aw11_a_withdrawn_declaration_frees_the_container_port_for_the_next_one() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = d.account;
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        // C = 80 from an earlier declaration, then the withdrawal is recorded (last line gone).
        ports
            .set_container_port(d.lease, d.port.wrapping_add(1))
            .unwrap();
        ports
            .record_lines(d.lease, SlotLines::from([(0, d.gateway)]))
            .unwrap();
        ports.record_lines(d.lease, SlotLines::new()).unwrap();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        assert!(
            got.actions.iter().any(|a| matches!(a, RelayAction::Set(_))),
            "a new declaration with another C is accepted: {:?}",
            got.refused
        );
    }

    #[tokio::test]
    async fn aw11_the_same_gateway_may_replace_its_container_port() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = d.account;
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        // The same gateway declared C = 80 earlier; its newer revision now names another port.
        ports
            .record_lines(d.lease, SlotLines::from([(0, d.gateway)]))
            .unwrap();
        ports
            .set_container_port(d.lease, d.port.wrapping_add(1))
            .unwrap();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        assert!(
            got.actions.iter().any(|a| matches!(a, RelayAction::Set(_))),
            "the only gateway on the lease may change C: {:?}",
            got.refused
        );
        assert_eq!(ports.container_port(d.lease), Some(d.port));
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
            .record_lines(d.lease, SlotLines::from([(1, [9u8; 32])]))
            .unwrap();
        ports
            .set_container_port(d.lease, d.port.wrapping_add(1))
            .unwrap();
        let fetch = IngressSlotFetch {
            genesis: d.genesis,
            consumer: d.account,
            signer: d.account,
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
            frames: [Some(frame), None, None, None],
        };
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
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

    /// Two gateways, one a slot: both lines stand from one pass to the next, and only the slot
    /// that changes gives up its line.
    #[tokio::test]
    async fn aw13_two_gateways_keep_their_lines_over_several_passes() {
        let tenant = crate::ingress_slots::tests::Tenant::new();
        let (a, b, c) = ([0xa1; 32], [0xb2; 32], [0xc3; 32]);
        let mut fetch = IngressSlotFetch {
            genesis: tenant.genesis,
            consumer: tenant.account(),
            signer: tenant.account(),
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
            frames: [
                Some(tenant.frame(0, 1, a, 80)),
                Some(tenant.frame(1, 1, b, 80)),
                None,
                None,
            ],
        };
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        let dir = tempfile::tempdir().unwrap();
        let me = std::fs::metadata("/proc/self").unwrap().uid();
        let relay = RelayLink::listen(
            &dir.path().join("relay").join("relay.sock"),
            me,
            std::sync::Arc::new(Fixed(Some(container()))),
        )
        .unwrap();
        let registry = Registry(Ok(Some(entry())));
        let containers = Fixed(Some(container()));
        macro_rules! run {
            () => {
                pass(
                    PassInput {
                        lease: 7,
                        provider: [3; 32],
                        now: 1_000,
                        head_block: 100,
                        private_key: &tenant.private,
                        previous: &[],
                        floors: &mut floors,
                        ports: &mut ports,
                        public_ip: "203.0.113.7",
                        relay: &relay,
                    },
                    &fetch,
                    &registry,
                    &containers,
                )
                .await
                .unwrap()
            };
        }
        let removes = |plan: &SlotPlan| {
            plan.actions
                .iter()
                .filter_map(|action| match action {
                    RelayAction::Remove { gateway, .. } => Some(*gateway),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        for _ in 0..3 {
            let plan = run!();
            assert_eq!(plan.refused, Vec::<String>::new());
            assert_eq!(removes(&plan), Vec::<[u8; 32]>::new());
            assert_eq!(ports.held_gateways(7), vec![a, b]);
            assert_eq!(ports.container_port(7), Some(80));
        }
        // A slot that could not be read this time keeps its line.
        let second = fetch.frames[1].take();
        assert_eq!(removes(&run!()), Vec::<[u8; 32]>::new());
        assert_eq!(ports.held_gateways(7), vec![a, b]);
        fetch.frames[1] = second;
        // Slot 1 now names another gateway: its old line goes, the other stays.
        fetch.frames[1] = Some(tenant.frame(1, 2, c, 80));
        assert_eq!(removes(&run!()), vec![b]);
        assert_eq!(ports.held_gateways(7), vec![a, c]);
        // Another container port from one of two gateways: refused, and its line goes.
        fetch.frames[1] = Some(tenant.frame(1, 3, c, 8080));
        let plan = run!();
        assert_eq!(removes(&plan), vec![c]);
        assert_eq!(ports.held_gateways(7), vec![a]);
        assert_eq!(ports.container_port(7), Some(80));
    }

    #[tokio::test]
    async fn an_ipv6_public_address_gets_its_brackets() {
        let (d, frame, private) = crate::ingress_slots::tests::sealed_frame(4_000_000_000);
        let mut fetch = one_frame(frame);
        fetch.genesis = d.genesis;
        fetch.consumer = d.account;
        fetch.signer = d.account;
        let mut floors = aw3_floors();
        let mut ports = fresh_ports();
        let got = plan(
            &fetch,
            d.lease,
            [3; 32],
            1_000,
            100,
            &private,
            &[],
            &mut floors,
            "2001:db8::1",
            &mut ports,
            &Registry(Ok(Some(entry()))),
            &Fixed(Some(container())),
        )
        .await;
        let [RelayAction::Set(line)] = got.actions.as_slice() else {
            panic!("no line: {:?}", got.refused);
        };
        assert_eq!(line.host_port, "[2001:db8::1]:20000");
    }

    /// The old pass also refused an unreadable frame without a relay socket (AW9): the socket is
    /// now the relay link's, so this checks the plan alone. A garbage frame plans nothing, is
    /// refused once, and takes no port.
    #[tokio::test]
    async fn a_refused_frame_plans_nothing_and_takes_no_port() {
        let dir = std::env::temp_dir().join(format!("wiring-refused-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut floors = SlotFloors::open(&dir.join("floors.json")).unwrap();
        let (_, key) = crate::hybridkem::generate_keypair().unwrap();
        let fetch = IngressSlotFetch {
            genesis: [1; 32],
            consumer: [2; 32],
            signer: [2; 32],
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
            frames: [Some(vec![0u8; 100]), None, None, None],
        };
        let mut ports = fresh_ports();
        let p = plan(
            &fetch,
            7,
            [3; 32],
            1_000,
            100,
            &key,
            &[],
            &mut floors,
            "203.0.113.7",
            &mut ports,
            &NoEntries,
            &Fixed(None),
        )
        .await;
        assert!(p.actions.is_empty(), "nothing accepted, nothing to send");
        assert_eq!(p.refused.len(), 1);
        assert_eq!(ports.get(7), None, "nothing accepted, so no port is taken");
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
            signer: [2; 32],
            open_keys: Some(Vec::new()),
            open_period_ends: Vec::new(),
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
            &[],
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
}
