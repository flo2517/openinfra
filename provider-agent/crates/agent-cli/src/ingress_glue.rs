//! The Agent's ingress switch (ADR-069 Amendment 5, section 3a). Off unless
//! `OPENINFRA_AGENT_INGRESS_PORT_RANGE` is set (for example "20000-20999"). With it set, the other
//! ingress settings are required: the Agent's public IP literal, the socket the Agent listens on
//! for the relay, and the relay's uid. Partial settings are refused at start-up, never guessed.
//!
//! The relay runs as a user of its own. The operator gives the socket's folder to the Agent, with
//! the relay's group and mode 0710, and the Agent's user belongs to that group: the socket takes
//! the folder's group. The relay shares the Agent's network namespace, where the Agent reads
//! whether P listens.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_chain::callerauth_leases::read_finalized_lease_window;
use agent_chain::challenge_answer::GatewayChallenges;
use agent_chain::delivery::SpecDelivery;
use agent_chain::gateway_registry::read_gateway_entry;
use agent_chain::hybridkem::PrivateKey;
use agent_chain::ingress_slots::SlotFloors;
use agent_chain::ingress_wiring::{pass, GatewayEntries, PassInput, RunningContainers};
use agent_chain::published_ports::PortError;
use agent_chain::published_ports::{PortRange, PublishedPorts};
use agent_chain::relay_link::RelayLink;
use agent_chain::verifier::{ChainError, ChainVerifier, LagStatus};
use agent_core::challenge_gate::GatewayEntry;
use agent_core::local_state::LocalState;
use agent_executor::LeaseContainers;
use tracing::{info, warn};

use crate::lease_records::{
    clear_no_free_port, keep_no_free_port, local_lease_ids, note_no_free_port,
    publish_relay_endpoints,
};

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
    // Kept as the address prints: a record refuses any other spelling.
    let public_ip = match public_ip.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(ip)) if ip.to_ipv4_mapped().is_some() => {
            return Err(format!(
                "{PUBLIC_IP_ENV} must not be an IPv4-mapped address"
            ));
        }
        Ok(ip) => ip.to_string(),
        Err(_) => return Err(format!("{PUBLIC_IP_ENV} must be a literal IP address")),
    };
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

/// Whether something on this host listens on TCP `port`, read from the kernel's tables: the
/// relay may listen on an address that is not the public one.
fn listens(port: u16) -> bool {
    const LISTEN: &str = "0A";
    let suffix = format!(":{port:04X}");
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .any(|table| {
            table.lines().skip(1).any(|line| {
                let mut fields = line.split_whitespace().skip(1);
                fields.next().is_some_and(|local| local.ends_with(&suffix))
                    && fields.nth(1) == Some(LISTEN)
            })
        })
}

/// What a lease's record names while the relay serves it: the published `public_ip:P` and the
/// container port C. `None` until a relay holds a line of the lease and P listens.
fn relay_endpoint(relay: &RelayLink, lease: u64) -> Option<(String, u16)> {
    let (host_port, container_port) = relay.endpoint(lease)?;
    let port = crate::lease_records::port_of(&host_port).ok()?;
    if !listens(port) {
        // The relay holds the line: its --listen port is not the lease's P, or it is not up yet.
        info!(
            lease,
            port,
            "ingress: nothing listens on the lease's published port; its record is not changed"
        );
        return None;
    }
    Some((host_port, container_port))
}

/// The relay is another user than the Agent and than root (ADR-069 Amendment 5, section 9): it
/// holds no key, no Docker access and no capability, and a firewall rule can name it.
fn relay_user(relay_uid: u32, agent_uid: u32) -> Result<(), String> {
    if relay_uid == 0 || relay_uid == agent_uid {
        return Err(format!(
            "{RELAY_UID_ENV} must be a user of the relay's own, not root and not the Agent's"
        ));
    }
    Ok(())
}

/// How often the chain view and the leases behind the lines are looked at.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// The longest wait for one chain read in that look.
const LOOK_WITHIN: Duration = Duration::from_secs(5);
/// ADR-069 Amendment 5, section 6: a view this far behind, or without progress for this long,
/// closes every line.
const MAX_BLOCKS_BEHIND: u64 = 20;
const MAX_STALE: Duration = Duration::from_secs(60);

/// The finalized head's progress, as this look has seen it.
struct ChainView {
    head: u64,
    advanced: Instant,
}

impl ChainView {
    fn too_old(&mut self, lag: Option<&LagStatus>, now: Instant) -> bool {
        let mut behind = false;
        if let Some(lag) = lag {
            if lag.finalized.number > self.head {
                self.head = lag.finalized.number;
                self.advanced = now;
            }
            behind = lag.announced.is_some_and(|announced| {
                announced.number.saturating_sub(lag.finalized.number) > MAX_BLOCKS_BEHIND
            }) || lag
                .finalized_head_stale
                .is_some_and(|stale| stale > MAX_STALE);
        }
        behind || now.duration_since(self.advanced) > MAX_STALE
    }
}

/// Whether the lease may be served: Active at the finalized head and before its end. `None` when
/// the chain did not answer, which changes nothing by itself.
async fn serves(verifier: &dyn ChainVerifier, lease: u64) -> Option<bool> {
    let read = tokio::time::timeout(LOOK_WITHIN, read_finalized_lease_window(verifier, lease))
        .await
        .ok()?
        .ok()?;
    Some(
        read.lease
            .is_some_and(|(view, end)| view.active && read.head < u64::from(end)),
    )
}

/// Closes, between two passes, what may no longer be served. The age of the chain view and the
/// leases are looked at side by side: a lease read that hangs never delays the first.
async fn watch_chain(verifier: Arc<dyn ChainVerifier>, relay: RelayLink) {
    tokio::join!(
        watch_view(verifier.as_ref(), &relay),
        watch_leases(verifier.as_ref(), &relay),
    );
}

fn look_tick() -> tokio::time::Interval {
    let mut tick = tokio::time::interval(LOOK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

async fn watch_view(verifier: &dyn ChainVerifier, relay: &RelayLink) {
    let mut view = ChainView {
        head: 0,
        advanced: Instant::now(),
    };
    let mut was_too_old = false;
    let mut tick = look_tick();
    loop {
        tick.tick().await;
        let lag = tokio::time::timeout(LOOK_WITHIN, verifier.lag_status())
            .await
            .ok()
            .and_then(Result::ok);
        let too_old = view.too_old(lag.as_ref(), Instant::now());
        relay.set_closed(too_old);
        if too_old != was_too_old {
            warn!(
                too_old,
                "ingress: the chain view changed; lines are closed while it is too old"
            );
            was_too_old = too_old;
        }
    }
}

async fn watch_leases(verifier: &dyn ChainVerifier, relay: &RelayLink) {
    let mut tick = look_tick();
    loop {
        tick.tick().await;
        for lease in relay.leases() {
            if serves(verifier, lease).await == Some(false) {
                relay.remove_lease(lease);
            }
        }
    }
}

/// A lease that is no longer this Agent's at the finalized head: its lines end, its published
/// port is released and its slot floors are forgotten.
fn end_lease(
    lease: u64,
    relay: &RelayLink,
    ports: &mut PublishedPorts,
    floors: &mut SlotFloors,
) -> Result<(), String> {
    relay.remove_lease(lease);
    ports.release(lease).map_err(|e| e.to_string())?;
    floors.forget_lease(lease).map_err(|e| e.to_string())
}

/// The reasons of this pass that the lease was not refused for on its last one. Only the last pass
/// is kept, so what a lease can make the Agent remember is one plan's reasons.
fn newly_refused(
    said: &mut BTreeMap<u64, Vec<String>>,
    lease: u64,
    refused: Vec<String>,
) -> Vec<String> {
    let before = said.remove(&lease).unwrap_or_default();
    let new = refused
        .iter()
        .filter(|why| !before.contains(why))
        .cloned()
        .collect();
    if !refused.is_empty() {
        said.insert(lease, refused);
    }
    new
}

/// The leases a pass visits: the local ones, and those that still hold a port or a line, so that
/// one which ended while the Agent was down is freed too.
fn leases_to_visit(local: Vec<u64>, ports: &PublishedPorts, relay: &RelayLink) -> Vec<u64> {
    let mut leases: BTreeSet<u64> = local.into_iter().collect();
    leases.extend(ports.leased());
    leases.extend(relay.leases());
    leases.into_iter().collect()
}

/// What the Agent answers endpoint-ownership challenges with (ADR-069 Amendment 6): its composite
/// key and its account. The chain's genesis and the head the gate starts from are read from the
/// chain by `install_challenges`, which keeps trying until the chain answers.
pub struct ChallengeSetup {
    pub composite: agent_core::composite::CompositeKeyPair,
    pub account: [u8; 32],
}

/// The gate's budgets: the relay allows 60 challenges a minute per gateway and 600 in total, and the
/// Agent allows the same, so one gateway cannot use up the whole relay's share.
const CHALLENGES_PER_GATEWAY: u32 = 60;
const CHALLENGES_TOTAL: u32 = 600;
const CHALLENGE_WINDOW: Duration = Duration::from_secs(60);

/// How long the answerer waits between tries of the chain reads it needs (CG1).
const CHALLENGE_SETUP_RETRY: Duration = Duration::from_secs(5);

/// Reads what the gate starts from: the chain's signing genesis and its finalized head.
async fn read_challenge_start(chain: &dyn ChainVerifier) -> Result<([u8; 32], u64), ChainError> {
    let genesis = chain.signing_genesis_hash().await?;
    let head = chain.finalized_head().await?.number;
    Ok((genesis, head))
}

/// Gives the relay its answerer once the chain has answered (CG1). Until then the relay gets no
/// answerer, so every challenge is refused (ok: false), and the Agent's other work carries on. A
/// failed read is logged and tried again every `retry`; nothing ends the Agent.
pub async fn install_challenges(
    relay: RelayLink,
    setup: ChallengeSetup,
    chain: Arc<dyn ChainVerifier>,
    retry: Duration,
) {
    loop {
        match read_challenge_start(chain.as_ref()).await {
            Ok((genesis, startup_head)) => {
                let gate = agent_core::challenge_gate::ChallengeGate::new(
                    agent_core::challenge_gate::AgentIdentity {
                        genesis,
                        account: setup.account,
                        address: String::new(),
                        leases: std::collections::HashSet::new(),
                    },
                    startup_head,
                    CHALLENGES_PER_GATEWAY,
                    CHALLENGES_TOTAL,
                    agent_core::challenge_gate::DEFAULT_MAX_AGE_BLOCKS,
                    CHALLENGE_WINDOW,
                );
                relay.set_answerer(Arc::new(GatewayChallenges::new(
                    gate,
                    setup.composite,
                    genesis,
                    setup.account,
                    Some(chain),
                )));
                return;
            }
            Err(e) => {
                warn!("ingress: the challenge answer waits for the chain ({e}); challenges are refused until it answers");
                tokio::time::sleep(retry).await;
            }
        }
    }
}

/// Starts the ingress pass for this Agent's leases, every 30 seconds. Called only when the switch
/// is on. A failed chain or slot read keeps the existing lines; nothing is removed on a failure.
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    config: IngressConfig,
    verifier: Arc<dyn ChainVerifier>,
    delivery: Arc<SpecDelivery>,
    local: Arc<LocalState>,
    key: PrivateKey,
    previous: agent_chain::previous_keys::PreviousKeys,
    account: [u8; 32],
    challenge: ChallengeSetup,
) -> anyhow::Result<()> {
    let own = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self")?);
    relay_user(config.relay_uid, own).map_err(|e| anyhow::anyhow!("ingress: {e}"))?;
    let mut floors = SlotFloors::open(&config.floors_path)
        .map_err(|e| anyhow::anyhow!("ingress: the slot floors could not be opened: {e}"))?;
    let mut ports = PublishedPorts::open(&config.ports_path, config.range)
        .map_err(|e| anyhow::anyhow!("ingress: {e}"))?;
    let entries = VerifierEntries(Arc::clone(&verifier));
    let containers: Arc<dyn RunningContainers> = Arc::new(
        LeaseContainers::connect(Arc::clone(&local))
            .map_err(|e| anyhow::anyhow!("ingress: {e}"))?,
    );
    let relay = RelayLink::listen(
        &config.relay_socket,
        config.relay_uid,
        Arc::clone(&containers),
    )
    .map_err(|e| anyhow::anyhow!("ingress: the relay socket cannot be opened: {e}"))?;
    tokio::spawn(install_challenges(
        relay.clone(),
        challenge,
        Arc::clone(&verifier),
        CHALLENGE_SETUP_RETRY,
    ));
    let published = relay.clone();
    // The live link is the only source: after a restart nothing is served until the relay is back
    // and holds a line, and the records name the Agent's own endpoint until then.
    publish_relay_endpoints(move |lease| relay_endpoint(&published, lease));
    tokio::spawn(watch_chain(Arc::clone(&verifier), relay.clone()));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // What each lease was refused on its last pass: a reason is logged when it is new.
        let mut said: BTreeMap<u64, Vec<String>> = BTreeMap::new();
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
            let local_ids = local_lease_ids(&local).unwrap_or_else(|e| {
                warn!(error = %e, "ingress: the local lease list could not be read");
                Vec::new()
            });
            let (sender, mut fetches) = tokio::sync::mpsc::unbounded_channel();
            let visited = leases_to_visit(local_ids, &ports, &relay);
            // A lease that is no longer visited has ended: nothing is kept for it.
            said.retain(|lease, _| visited.binary_search(lease).is_ok());
            keep_no_free_port(&visited);
            delivery.fetch_ingress_slots_each(&visited, account, sender);
            // Each lease is applied as soon as it is read: a slow one holds no other back.
            while let Some((lease, outcome)) = fetches.recv().await {
                let fetched = match outcome {
                    Ok(Some(fetched)) => fetched,
                    Ok(None) => {
                        said.remove(&lease);
                        clear_no_free_port(lease);
                        if let Err(e) = end_lease(lease, &relay, &mut ports, &mut floors) {
                            warn!(lease, error = %e, "ingress: the ended lease could not be cleared");
                        }
                        continue;
                    }
                    Err(e) => {
                        warn!(lease, error = %e, "ingress: the slots could not be fetched; existing lines are kept");
                        continue;
                    }
                };
                match serves(verifier.as_ref(), lease).await {
                    Some(true) => {}
                    Some(false) => {
                        said.remove(&lease);
                        clear_no_free_port(lease);
                        relay.remove_lease(lease);
                        continue;
                    }
                    None => {
                        warn!(
                            lease,
                            "ingress: the lease could not be read; existing lines are kept"
                        );
                        continue;
                    }
                }
                // (#793): a declaration sealed before a rotation still opens with a replaced key.
                let replaced = previous.current();
                let input = PassInput {
                    lease,
                    provider: account,
                    now,
                    head_block: head,
                    private_key: &key,
                    previous: replaced.as_slice(),
                    floors: &mut floors,
                    ports: &mut ports,
                    public_ip: &config.public_ip,
                    relay: &relay,
                };
                match pass(input, &fetched, &entries, containers.as_ref()).await {
                    Ok(plan) => {
                        // Each refusal is said once per lease, not on every pass.
                        let range = format!("{}-{}", config.range.low, config.range.high);
                        if plan
                            .refused
                            .iter()
                            .any(|why| why.ends_with(&PortError::Exhausted.to_string()))
                        {
                            note_no_free_port(lease, &range);
                        } else {
                            clear_no_free_port(lease);
                        }
                        for why in newly_refused(&mut said, lease, plan.refused) {
                            if why.ends_with(&PortError::Exhausted.to_string()) {
                                warn!(
                                    lease,
                                    range = %range,
                                    "ingress: the lease has no published port: {why}; no endpoint is given to it"
                                );
                            } else {
                                info!(lease, "ingress: {why}");
                            }
                        }
                    }
                    Err(e) => {
                        warn!(lease, error = %e, "ingress: no published port; existing lines are kept")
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
    fn a_refusal_is_new_once_and_only_the_last_pass_is_remembered() {
        let mut said = BTreeMap::new();
        let full = || vec!["slot 0: full".to_string()];
        assert_eq!(newly_refused(&mut said, 7, full()), full());
        assert!(newly_refused(&mut said, 7, full()).is_empty());
        assert_eq!(newly_refused(&mut said, 8, full()), full());
        // A tenant that changes its declaration at will makes the Agent remember one pass, not all.
        for n in 0..100 {
            newly_refused(&mut said, 7, vec![format!("slot 0: reason {n}")]);
        }
        assert_eq!(said[&7], vec!["slot 0: reason 99".to_string()]);
        // A pass with no refusal forgets the lease, so the next refusal is said again.
        assert!(newly_refused(&mut said, 7, Vec::new()).is_empty());
        assert!(!said.contains_key(&7));
        assert_eq!(newly_refused(&mut said, 7, full()), full());
    }

    #[test]
    fn the_switch_is_off_when_the_range_is_unset() {
        let got = from_env(env(&[(PUBLIC_IP_ENV, "203.0.113.7")]), Path::new("/state")).unwrap();
        assert_eq!(got, None, "no range means nothing is turned on");
    }

    #[test]
    fn the_public_address_is_kept_as_it_prints() {
        let with = |ip: &str| {
            from_env(
                env(&[
                    (PORT_RANGE_ENV, "20000-20999"),
                    (PUBLIC_IP_ENV, ip),
                    (RELAY_SOCKET_ENV, "/run/relay.sock"),
                    (RELAY_UID_ENV, "990"),
                ]),
                Path::new("/state"),
            )
            .map(|config| config.unwrap().public_ip)
        };
        assert_eq!(with("2001:DB8:0:0::1").unwrap(), "2001:db8::1");
        assert!(with("::ffff:203.0.113.7").is_err());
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
mod relay_tests {
    use super::*;
    use agent_chain::ingress_wiring::RunningContainer;
    use agent_chain::relay_wire::RelayLine;
    use agent_chain::verifier::{ExpectedRuntimeVersion, FinalizedHead, RuntimeVersionInfo};
    use agent_chain::ChainError;

    struct NoContainer;

    #[async_trait::async_trait]
    impl RunningContainers for NoContainer {
        async fn running(&self, _lease: u64) -> Result<Option<RunningContainer>, String> {
            Ok(None)
        }
    }

    fn head(number: u64) -> FinalizedHead {
        FinalizedHead {
            hash: [0; 32],
            number,
        }
    }

    fn lag(finalized: u64, announced: u64) -> LagStatus {
        LagStatus {
            finalized: head(finalized),
            announced: Some(head(announced)),
            finalized_head_stale: None,
        }
    }

    /// Docker does not answer either, so only the chain can end a line here.
    struct UnreadContainer;

    #[async_trait::async_trait]
    impl RunningContainers for UnreadContainer {
        async fn running(&self, _lease: u64) -> Result<Option<RunningContainer>, String> {
            Err("no answer".into())
        }
    }

    /// A node whose storage reads never answer, and whose head then stops moving.
    struct Hung(std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl ChainVerifier for Hung {
        fn source_name(&self) -> &'static str {
            "fake-hung"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            unimplemented!("the watch reads the lag and the leases")
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            unimplemented!("the watch reads the lag and the leases")
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            let stopped = self.0.load(std::sync::atomic::Ordering::SeqCst);
            Ok(LagStatus {
                finalized: head(1),
                announced: None,
                finalized_head_stale: stopped.then_some(Duration::from_secs(120)),
            })
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            std::future::pending().await
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!("the watch reads the lag and the leases")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            unimplemented!("the watch signs nothing")
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!("the watch signs nothing")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!("the watch signs nothing")
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            unimplemented!("the watch reads the lag and the leases")
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(60)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lease_reads_that_hang_do_not_delay_closing_on_an_old_view() {
        let folder = tempfile::tempdir().unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        let relay = RelayLink::listen(
            &folder.path().join("ingress").join("relay.sock"),
            uid,
            Arc::new(UnreadContainer),
        )
        .unwrap();
        for lease in 1..=20 {
            relay
                .set(RelayLine {
                    lease,
                    host_port: "203.0.113.7:20000".into(),
                    container: "10.88.0.5:8080".into(),
                    container_id: "c".into(),
                    container_port: 8080,
                    genesis: [1; 32],
                    provider: [2; 32],
                    gateway: [3; 32],
                    gateway_key: [4; 32],
                    digest: [5; 32],
                    expires: i64::MAX,
                })
                .unwrap();
        }
        let chain = Arc::new(Hung(false.into()));
        tokio::spawn(watch_chain(chain.clone(), relay.clone()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        chain.0.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(LOOK_EVERY + Duration::from_millis(100)).await;
        assert!(relay.leases().is_empty());
    }

    /// A chain as the Agent reads it for a challenge: the gateway's registry record and the genesis.
    struct ChallengeChain {
        record: Vec<u8>,
        genesis: [u8; 32],
        /// The finalized head: the block the Go vector's challenge names, so it is fresh.
        head: u64,
        /// How many genesis reads fail before one answers (CG1).
        fail_genesis: std::sync::atomic::AtomicUsize,
        /// Every chain read the answer makes (CG4).
        reads: std::sync::atomic::AtomicUsize,
        /// Set by the first head read, which is the startup head: it is behind the challenge.
        started: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl ChainVerifier for ChallengeChain {
        fn source_name(&self) -> &'static str {
            "fake-challenge"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // The Agent starts 50 blocks behind the challenge; by the time a challenge is answered the
            // head has caught up to 10 blocks behind it, inside the skew the gate allows.
            let first = !self.started.swap(true, std::sync::atomic::Ordering::SeqCst);
            Ok(head(if first {
                self.head - 50
            } else {
                self.head - 10
            }))
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            unimplemented!("the challenge reads the registry and the head")
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            unimplemented!("the challenge reads the registry and the head")
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Some(self.record.clone()))
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!("the challenge reads the registry and the head")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            let left = self.fail_genesis.load(std::sync::atomic::Ordering::SeqCst);
            if left > 0 {
                self.fail_genesis
                    .store(left - 1, std::sync::atomic::Ordering::SeqCst);
                return Err(ChainError::Rpc("the node is not answering yet".into()));
            }
            Ok(self.genesis)
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!("the challenge signs nothing")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!("the challenge signs nothing")
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            unimplemented!("the challenge reads the registry and the head")
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(60)
        }
    }

    async fn write_frame(s: &mut tokio::net::UnixStream, body: &[u8]) {
        use tokio::io::AsyncWriteExt;
        let mut bytes = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(body);
        s.write_all(&bytes).await.unwrap();
    }

    async fn read_frame(s: &mut tokio::net::UnixStream) -> serde_json::Value {
        use tokio::io::AsyncReadExt;
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn answer_request(
        s: &mut tokio::net::UnixStream,
        lease: u64,
        gateway: [u8; 32],
        expires: u64,
        msg: &[u8],
        sig: [u8; 64],
    ) -> serde_json::Value {
        let request = serde_json::json!({
            "op": "answer", "id": 1, "lease": lease,
            "gateway": hex::encode(gateway), "expires": expires,
            "msg": hex::encode(msg), "sig": hex::encode(sig),
        })
        .to_string();
        write_frame(s, request.as_bytes()).await;
        read_frame(s).await
    }

    /// A signed challenge that the relay forwards arrives on the socket through the glue's wiring, and
    /// the proof that comes back verifies against the Go vector's message and public key.
    #[tokio::test]
    async fn a_signed_challenge_on_the_socket_gets_a_proof_from_the_glue() {
        use agent_core::challenge_gate::auth_message;
        use agent_core::composite::{CompositeKeyPair, ParamSet};
        use agent_core::endpoint_proof::{verify, Challenge};
        use ed25519_dalek::{Signer, SigningKey};

        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../agent-core/testdata/endpoint-proof-go.json"
        ))
        .unwrap();
        let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let h32 = |k: &str| -> [u8; 32] { bytes(k).try_into().unwrap() };
        let msg = bytes("message_hex");
        let address = v["address"].as_str().unwrap().to_string();
        let lease = v["lease"].as_u64().unwrap();
        let challenge = Challenge::from_message(&msg).expect("the Go message parses");
        assert_eq!(challenge.message().unwrap(), msg);

        // The Agent's composite key is the one the Go vector was made with.
        let composite = CompositeKeyPair::from_seed(ParamSet::Composite65, &[7u8; 64]).unwrap();
        assert_eq!(
            composite.public_key(),
            bytes("public_key_hex"),
            "the Agent's key is not the Go vector's"
        );

        // The gateway: its transport key is in the registry record, and it signs the auth message.
        let gateway_sk = SigningKey::from_bytes(&[7u8; 32]);
        let transport = gateway_sk.verifying_key().to_bytes();
        let gateway = [9u8; 32];
        let mut record = vec![0u8];
        record.extend_from_slice(&transport);
        record.extend_from_slice(&100u64.to_le_bytes());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expires = now + 30;
        let auth = auth_message(&gateway, &transport, expires, &challenge).unwrap();
        let sig = gateway_sk.sign(&auth).to_bytes();

        let folder = tempfile::tempdir().unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        let path = folder.path().join("ingress").join("relay.sock");
        let relay = RelayLink::listen(&path, uid, Arc::new(UnreadContainer)).unwrap();
        relay
            .set(RelayLine {
                lease,
                host_port: address.clone(),
                container: "10.88.0.5:8080".into(),
                container_id: "c".into(),
                container_port: 8080,
                genesis: h32("genesis_hex"),
                provider: h32("account_hex"),
                gateway,
                gateway_key: transport,
                digest: [5; 32],
                expires: i64::MAX,
            })
            .unwrap();
        let chain = Arc::new(ChallengeChain {
            record,
            genesis: h32("genesis_hex"),
            head: challenge.finalized_block,
            fail_genesis: std::sync::atomic::AtomicUsize::new(2),
            reads: std::sync::atomic::AtomicUsize::new(0),
            started: std::sync::atomic::AtomicBool::new(false),
        });
        // Before the chain answers, the relay has no answerer and refuses (CG1).
        let mut relay_side = tokio::net::UnixStream::connect(&path).await.unwrap();
        let _table = read_frame(&mut relay_side).await;
        let refused = answer_request(&mut relay_side, lease, gateway, expires, &msg, sig).await;
        assert_eq!(
            refused["ok"].as_bool(),
            Some(false),
            "a challenge before the chain answers"
        );

        // The glue's own wiring: the answerer the ingress start installs once the chain answers.
        // The chain fails twice before it answers: the answerer keeps trying, and then it is installed (CG1).
        install_challenges(
            relay.clone(),
            ChallengeSetup {
                composite,
                account: h32("account_hex"),
            },
            chain.clone(),
            Duration::from_millis(10),
        )
        .await;
        assert_eq!(
            chain.fail_genesis.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        let reads_before_refusals = chain.reads.load(std::sync::atomic::Ordering::SeqCst);
        // CG4: a frame whose address is another lease's costs no chain read.
        let bad = Challenge {
            address: "198.51.100.1:4443".into(),
            ..Challenge::from_message(&msg).unwrap()
        }
        .message()
        .unwrap();
        let bad_answer = answer_request(&mut relay_side, lease, gateway, expires, &bad, sig).await;
        assert_eq!(bad_answer["ok"].as_bool(), Some(false));
        assert_eq!(
            chain.reads.load(std::sync::atomic::Ordering::SeqCst),
            reads_before_refusals,
            "a frame that cannot pass read the chain"
        );

        let answered = answer_request(&mut relay_side, lease, gateway, expires, &msg, sig).await;
        assert_eq!(
            (
                answered["op"].as_str(),
                answered["id"].as_u64(),
                answered["ok"].as_bool()
            ),
            (Some("answered"), Some(1), Some(true)),
            "the glue refused a valid challenge: {answered}"
        );
        let proof = hex::decode(answered["answer"].as_str().unwrap()).unwrap();
        verify(&bytes("public_key_hex"), &challenge, &proof)
            .expect("the proof verifies against the Go vector's public key and message");
    }

    #[test]
    fn a_silent_or_late_chain_is_too_old() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let mut view = ChainView {
            head: 0,
            advanced: start,
        };
        assert!(!view.too_old(Some(&lag(100, 100)), start));
        assert!(!view.too_old(Some(&lag(101, 121)), after(50)), "20 behind");
        assert!(view.too_old(Some(&lag(102, 123)), after(51)), "21 behind");
        assert!(!view.too_old(Some(&lag(102, 102)), after(111)), "60 s");
        assert!(view.too_old(Some(&lag(102, 102)), after(112)), "stalled");
        assert!(view.too_old(None, after(112)), "no answer is no progress");
        assert!(!view.too_old(Some(&lag(103, 103)), after(113)));
    }

    #[test]
    fn the_relay_is_neither_root_nor_the_agent() {
        assert!(relay_user(990, 991).is_ok());
        assert!(relay_user(0, 991).is_err());
        assert!(relay_user(991, 991).is_err());
    }

    /// A lease that ended while the Agent was down: it has no workload here and no line, only
    /// what is on disk.
    #[tokio::test]
    async fn a_port_left_by_an_earlier_run_is_visited_and_freed() {
        let folder = tempfile::tempdir().unwrap();
        let mut ports = PublishedPorts::open(
            &folder.path().join("ports.json"),
            PortRange::parse("20000-20001").unwrap(),
        )
        .unwrap();
        ports.port_for(5).unwrap();
        // Lease 5 has a slot floor and a gateway floor on disk before it ends.
        let floors_path = folder.path().join("floors.json");
        let zeros = "00".repeat(32);
        std::fs::write(
            &floors_path,
            format!(r#"{{"slots":[{{"lease":5,"slot":0,"revision":3,"digest":"{zeros}"}}],"gateways":[{{"lease":5,"gateway":"{zeros}","revision":3}}]}}"#),
        )
        .unwrap();
        let mut floors = SlotFloors::open(&floors_path).unwrap();
        assert_eq!(
            floors.slot_floor(
                5,
                0,
                agent_chain::ingress_slots::Signing {
                    account: [0u8; 32],
                    signer: [0u8; 32]
                }
            ),
            3
        );
        assert_eq!(
            floors.gateway_floor(
                5,
                &[0u8; 32],
                agent_chain::ingress_slots::Signing {
                    account: [0u8; 32],
                    signer: [0u8; 32]
                }
            ),
            3
        );
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        let relay = RelayLink::listen(
            &folder.path().join("ingress").join("relay.sock"),
            uid,
            Arc::new(NoContainer),
        )
        .unwrap();

        assert_eq!(leases_to_visit(vec![7], &ports, &relay), vec![5, 7]);
        end_lease(5, &relay, &mut ports, &mut floors).unwrap();
        assert_eq!(ports.get(5), None);
        assert_eq!(
            floors.slot_floor(
                5,
                0,
                agent_chain::ingress_slots::Signing {
                    account: [0u8; 32],
                    signer: [0u8; 32]
                }
            ),
            0
        );
        assert_eq!(
            floors.gateway_floor(
                5,
                &[0u8; 32],
                agent_chain::ingress_slots::Signing {
                    account: [0u8; 32],
                    signer: [0u8; 32]
                }
            ),
            0
        );
        assert_eq!(leases_to_visit(vec![7], &ports, &relay), vec![7]);
    }

    /// A lease whose port cannot be released keeps its port and its slot floors, so the next pass
    /// visits it again and frees them once the release succeeds.
    #[tokio::test]
    async fn a_failed_release_keeps_the_port_and_the_floors_for_the_next_pass() {
        let folder = tempfile::tempdir().unwrap();
        let state = folder.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let mut ports = PublishedPorts::open(
            &state.join("ports.json"),
            PortRange::parse("20000-20001").unwrap(),
        )
        .unwrap();
        ports.port_for(5).unwrap();
        let floors_path = state.join("floors.json");
        let zeros = "00".repeat(32);
        std::fs::write(
            &floors_path,
            format!(r#"{{"slots":[{{"lease":5,"slot":0,"revision":3,"digest":"{zeros}"}}],"gateways":[{{"lease":5,"gateway":"{zeros}","revision":3}}]}}"#),
        )
        .unwrap();
        let mut floors = SlotFloors::open(&floors_path).unwrap();
        let signing = agent_chain::ingress_slots::Signing {
            account: [0u8; 32],
            signer: [0u8; 32],
        };
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        let relay = RelayLink::listen(
            &folder.path().join("ingress").join("relay.sock"),
            uid,
            Arc::new(NoContainer),
        )
        .unwrap();
        // The next save cannot be written, so the release fails.
        std::fs::remove_dir_all(&state).unwrap();

        assert!(end_lease(5, &relay, &mut ports, &mut floors).is_err());
        assert_eq!(ports.get(5), Some(20000), "the port is still held");
        assert_eq!(leases_to_visit(vec![], &ports, &relay), vec![5]);
        assert_eq!(floors.slot_floor(5, 0, signing), 3);
        assert_eq!(floors.gateway_floor(5, &[0u8; 32], signing), 3);
    }

    #[test]
    fn a_port_counts_only_while_something_listens_on_it() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(listens(port));
        drop(listener);
        assert!(!listens(port));
    }
}
