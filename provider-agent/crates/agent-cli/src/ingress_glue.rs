//! The Agent's ingress switch (ADR-069 Amendment 5, section 3a). Off unless
//! `OPENINFRA_AGENT_INGRESS_PORT_RANGE` is set (for example "20000-20999"). With it set, the other
//! ingress settings are required: the Agent's public IP literal, the relay's socket and the uid
//! that owns it. Partial settings are refused at start-up, never guessed.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_chain::delivery::SpecDelivery;
use agent_chain::gateway_registry::read_gateway_entry;
use agent_chain::hybridkem::PrivateKey;
use agent_chain::ingress_slots::SlotFloors;
use agent_chain::ingress_wiring::{
    pass, GatewayEntries, PassInput, RunningContainer, RunningContainers,
};
use agent_chain::published_ports::{PortRange, PublishedPorts};
use agent_chain::verifier::ChainVerifier;
use agent_core::challenge_gate::GatewayEntry;
use agent_core::local_state::LocalState;
use tracing::{info, warn};

use crate::lease_records::{clear_container_port, local_lease_ids, set_container_port};

pub const PORT_RANGE_ENV: &str = "OPENINFRA_AGENT_INGRESS_PORT_RANGE";
pub const PUBLIC_IP_ENV: &str = "OPENINFRA_AGENT_INGRESS_PUBLIC_IP";
pub const RELAY_SOCKET_ENV: &str = "OPENINFRA_AGENT_INGRESS_RELAY_SOCKET";
pub const RELAY_UID_ENV: &str = "OPENINFRA_AGENT_INGRESS_RELAY_UID";

/// The ingress settings once the switch is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressConfig {
    pub range: PortRange,
    pub public_ip: String,
    pub relay_socket: PathBuf,
    pub relay_uid: u32,
    /// The slot floors, kept in the state folder.
    pub floors_path: PathBuf,
    /// The published port choices, kept in the state folder.
    pub ports_path: PathBuf,
}

/// Reads the switch from `get` (the environment in production). None when the range is unset.
pub fn from_env(
    get: impl Fn(&str) -> Option<String>,
    state_dir: &Path,
) -> Result<Option<IngressConfig>, String> {
    let Some(range) = get(PORT_RANGE_ENV) else {
        return Ok(None);
    };
    let range = PortRange::parse(range.trim()).map_err(|e| format!("{PORT_RANGE_ENV}: {e}"))?;
    let public_ip = get(PUBLIC_IP_ENV)
        .ok_or_else(|| format!("{PORT_RANGE_ENV} is set, so {PUBLIC_IP_ENV} is required"))?;
    let public_ip = public_ip.trim().to_string();
    if public_ip.parse::<std::net::IpAddr>().is_err() {
        return Err(format!("{PUBLIC_IP_ENV} must be a literal IP address"));
    }
    let relay_socket = get(RELAY_SOCKET_ENV)
        .ok_or_else(|| format!("{PORT_RANGE_ENV} is set, so {RELAY_SOCKET_ENV} is required"))?;
    let relay_uid = get(RELAY_UID_ENV)
        .ok_or_else(|| format!("{PORT_RANGE_ENV} is set, so {RELAY_UID_ENV} is required"))?
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("{RELAY_UID_ENV} must be a number"))?;
    Ok(Some(IngressConfig {
        range,
        public_ip,
        relay_socket: PathBuf::from(relay_socket.trim()),
        relay_uid,
        floors_path: state_dir.join("ingress-floors.json"),
        ports_path: state_dir.join("ingress-ports.json"),
    }))
}

/// The gateway registry, read from the finalized chain through the Agent's verifier.
struct VerifierEntries(Arc<dyn ChainVerifier>);

#[async_trait::async_trait]
impl GatewayEntries for VerifierEntries {
    async fn entry(&self, gateway: &[u8; 32]) -> Result<Option<GatewayEntry>, String> {
        read_gateway_entry(self.0.as_ref(), gateway)
            .await
            .map_err(|e| e.to_string())
    }
}

/// The container lookup until agent-executor's implementation lands: no container is found, so no
/// line is sent. The switch is off by default, and this stub keeps the pass from sending anything.
pub struct NoContainers;

impl RunningContainers for NoContainers {
    fn running(&self, _lease: u64) -> Option<RunningContainer> {
        None
    }
}

/// Applies a pass's actions to the per-lease state: a set records the gateway and C, a remove drops
/// the gateway and, with its last gateway, C.
pub fn apply_actions(
    actions: &[agent_chain::ingress_wiring::RelayAction],
    held: &mut std::collections::HashMap<u64, std::collections::BTreeSet<[u8; 32]>>,
) {
    use agent_chain::ingress_wiring::RelayAction;
    for action in actions {
        match action {
            RelayAction::Set(line) => {
                held.entry(line.lease).or_default().insert(line.gateway);
                set_container_port(line.lease, line.container_port);
            }
            RelayAction::Remove { lease, gateway } => {
                if let Some(gateways) = held.get_mut(lease) {
                    gateways.remove(gateway);
                    if gateways.is_empty() {
                        held.remove(lease);
                        clear_container_port(*lease);
                    }
                }
            }
        }
    }
}

/// A lease that is no longer live at the finalized head: a remove for each of its held lines, then
/// its published port is released. The state is kept if the send fails, so the next pass retries.
pub fn end_lease(
    lease: u64,
    held: &mut std::collections::HashMap<u64, std::collections::BTreeSet<[u8; 32]>>,
    ports: &mut PublishedPorts,
    relay_socket: &Path,
    relay_uid: u32,
) -> std::io::Result<()> {
    let Some(gateways) = held.get(&lease).cloned() else {
        return Ok(());
    };
    let actions: Vec<agent_chain::ingress_wiring::RelayAction> = gateways
        .iter()
        .map(|gateway| agent_chain::ingress_wiring::RelayAction::Remove {
            lease,
            gateway: *gateway,
        })
        .collect();
    let mut conn = agent_chain::ingress_wiring::connect(relay_socket, relay_uid)?;
    agent_chain::ingress_wiring::send(&mut conn, &actions)?;
    held.remove(&lease);
    clear_container_port(lease);
    ports
        .release(lease)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(())
}

/// Starts the ingress pass for this Agent's leases, every 30 seconds. Called only when the switch
/// is on. A failed chain or slot read keeps the existing lines; nothing is removed on a failure.
pub fn spawn(
    config: IngressConfig,
    verifier: Arc<dyn ChainVerifier>,
    delivery: Arc<SpecDelivery>,
    local: Arc<LocalState>,
    key: PrivateKey,
    account: [u8; 32],
) -> anyhow::Result<()> {
    let mut floors = SlotFloors::open(&config.floors_path)
        .map_err(|e| anyhow::anyhow!("ingress: the slot floors could not be opened: {e}"))?;
    let mut ports = PublishedPorts::open(&config.ports_path, config.range)
        .map_err(|e| anyhow::anyhow!("ingress: {e}"))?;
    let entries = VerifierEntries(Arc::clone(&verifier));
    tokio::spawn(async move {
        let mut held: std::collections::HashMap<u64, std::collections::BTreeSet<[u8; 32]>> =
            std::collections::HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let head = match verifier.finalized_head().await {
                Ok(head) => head.number,
                Err(e) => {
                    warn!(error = %e, "ingress: no finalized head; this pass is skipped");
                    continue;
                }
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let leases = match local_lease_ids(&local) {
                Ok(leases) => leases,
                Err(e) => {
                    warn!(error = %e, "ingress: the lease list could not be read; this pass is skipped");
                    continue;
                }
            };
            for lease in leases {
                let fetched = match delivery.fetch_ingress_slots(lease, account).await {
                    Ok(Some(fetched)) => fetched,
                    Ok(None) => {
                        if let Err(e) = end_lease(
                            lease,
                            &mut held,
                            &mut ports,
                            &config.relay_socket,
                            config.relay_uid,
                        ) {
                            warn!(lease, error = %e, "ingress: the lease's lines could not be removed; they are retried next pass");
                        }
                        continue;
                    }
                    Err(e) => {
                        warn!(lease, error = %e, "ingress: the slots could not be fetched; existing lines are kept");
                        continue;
                    }
                };
                let input = PassInput {
                    lease,
                    provider: account,
                    now,
                    head_block: head,
                    private_key: &key,
                    floors: &mut floors,
                    ports: &mut ports,
                    public_ip: &config.public_ip,
                    relay_socket: &config.relay_socket,
                    relay_uid: config.relay_uid,
                };
                match pass(input, &fetched, &entries, &NoContainers).await {
                    Ok(plan) => {
                        apply_actions(&plan.actions, &mut held);
                        for why in plan.refused {
                            info!(lease, "ingress: {why}");
                        }
                    }
                    Err(e) => {
                        warn!(lease, error = %e, "ingress: the relay could not be reached; existing lines are kept")
                    }
                }
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn the_switch_is_off_when_the_range_is_unset() {
        let got = from_env(env(&[(PUBLIC_IP_ENV, "203.0.113.7")]), Path::new("/state")).unwrap();
        assert_eq!(got, None, "no range means nothing is turned on");
    }

    #[test]
    fn a_full_setting_gives_the_paths_under_the_state_folder() {
        let got = from_env(
            env(&[
                (PORT_RANGE_ENV, "20000-20999"),
                (PUBLIC_IP_ENV, "203.0.113.7"),
                (RELAY_SOCKET_ENV, "/run/relay.sock"),
                (RELAY_UID_ENV, "990"),
            ]),
            Path::new("/state"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            got.range,
            PortRange {
                low: 20000,
                high: 20999
            }
        );
        assert_eq!(got.relay_uid, 990);
        assert_eq!(got.floors_path, Path::new("/state/ingress-floors.json"));
        assert_eq!(got.ports_path, Path::new("/state/ingress-ports.json"));
    }

    #[test]
    fn a_partial_setting_is_refused_not_guessed() {
        let state = Path::new("/state");
        assert!(from_env(env(&[(PORT_RANGE_ENV, "20000-20999")]), state).is_err());
        assert!(from_env(
            env(&[
                (PORT_RANGE_ENV, "20000-20999"),
                (PUBLIC_IP_ENV, "not-an-ip"),
                (RELAY_SOCKET_ENV, "/run/relay.sock"),
                (RELAY_UID_ENV, "990"),
            ]),
            state,
        )
        .is_err());
        assert!(from_env(
            env(&[
                (PORT_RANGE_ENV, "20000-20999"),
                (PUBLIC_IP_ENV, "203.0.113.7"),
                (RELAY_SOCKET_ENV, "/run/relay.sock"),
                (RELAY_UID_ENV, "root"),
            ]),
            state,
        )
        .is_err());
    }
}

#[cfg(test)]
mod lease_end_tests {
    use super::*;
    use agent_chain::ingress_wiring::RelayAction;
    use agent_chain::published_ports::PortRange;
    use std::collections::{BTreeSet, HashMap};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;

    fn line(
        lease: u64,
        gateway: [u8; 32],
        container_port: u16,
    ) -> agent_chain::relay_wire::RelayLine {
        agent_chain::relay_wire::RelayLine {
            lease,
            host_port: "203.0.113.7:20443".into(),
            container: format!("10.0.0.5:{container_port}"),
            container_id: "c".into(),
            container_port,
            genesis: [1; 32],
            provider: [2; 32],
            gateway,
            gateway_key: [4; 32],
            digest: [5; 32],
            expires: 4_000_000_000,
        }
    }

    #[test]
    fn a_set_records_c_and_the_last_remove_clears_it() {
        let mut held = HashMap::new();
        apply_actions(
            &[RelayAction::Set(Box::new(line(9, [7; 32], 8080)))],
            &mut held,
        );
        assert_eq!(crate::lease_records::container_port_of(9), 8080);
        apply_actions(
            &[RelayAction::Remove {
                lease: 9,
                gateway: [7; 32],
            }],
            &mut held,
        );
        assert_eq!(
            crate::lease_records::container_port_of(9),
            0,
            "no declaration left: version 1"
        );
        assert!(held.is_empty());
    }

    #[test]
    fn a_lease_that_ends_removes_each_line_and_releases_its_port() {
        let dir = std::env::temp_dir().join(format!("ingress-end-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let reader = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut all = Vec::new();
            s.read_to_end(&mut all).unwrap();
            all
        });
        let mut ports = PublishedPorts::open(
            &dir.join("ports.json"),
            PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap();
        ports.port_for(9).unwrap();
        let mut held: HashMap<u64, BTreeSet<[u8; 32]>> = HashMap::new();
        held.insert(9, BTreeSet::from([[7u8; 32], [8u8; 32]]));
        set_container_port(9, 8080);
        let uid = std::fs::metadata(&path).unwrap().uid();
        end_lease(9, &mut held, &mut ports, &path, uid).unwrap();
        let bytes = reader.join().unwrap();
        let mut frames = 0;
        let mut at = 0;
        while at < bytes.len() {
            let n = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let body: serde_json::Value =
                serde_json::from_slice(&bytes[at + 4..at + 4 + n]).unwrap();
            assert_eq!(body["op"], "remove");
            assert_eq!(body["lease"], 9);
            frames += 1;
            at += 4 + n;
        }
        assert_eq!(frames, 2, "one remove for each held line");
        assert!(held.is_empty());
        assert_eq!(ports.get(9), None, "the port is released");
        assert_eq!(crate::lease_records::container_port_of(9), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_send_keeps_the_state_for_the_next_pass() {
        let dir = std::env::temp_dir().join(format!("ingress-end-fail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ports = PublishedPorts::open(
            &dir.join("ports.json"),
            PortRange::parse("20000-20999").unwrap(),
        )
        .unwrap();
        ports.port_for(9).unwrap();
        let mut held: HashMap<u64, BTreeSet<[u8; 32]>> = HashMap::new();
        held.insert(9, BTreeSet::from([[7u8; 32]]));
        let missing = dir.join("no-relay.sock");
        assert!(end_lease(9, &mut held, &mut ports, &missing, 0).is_err());
        assert_eq!(
            held.get(&9).map(|g| g.len()),
            Some(1),
            "the line is still held"
        );
        assert_eq!(ports.get(9), Some(20000), "the port is still held");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
