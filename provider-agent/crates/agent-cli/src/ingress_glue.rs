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

use crate::lease_records::local_lease_ids;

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
                    Ok(None) => continue,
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
