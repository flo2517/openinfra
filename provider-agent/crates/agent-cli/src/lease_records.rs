//! ADR-069 Amendment 3: the Agent's signed lease endpoint records.
//!
//! For each lease this Agent serves that is Active on the finalized chain, the Agent signs
//! the address a gateway may dial for that lease, and the record is PUT to the network's
//! published mailboxes. The loop is off unless the operator sets `agent.lease_records` in
//! config.yaml AND starts the Agent with `--lease-records`. It runs on TLS only, like the
//! ADR-013 endpoint publisher. The chain is read for `pallet-lease::Leases` only, at the
//! finalized head (ADR-044 §2). When any read fails, the pass changes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_chain::callerauth_leases::read_finalized_lease;
use agent_chain::verifier::ChainVerifier;
use agent_core::callerauth::{LeaseView, LeaseViewState};
use agent_core::endpoint_publisher::{MailboxUrl, TlsConnect};
use agent_core::lease_record_publisher::{LeaseRecordPublisher, LeaseSpec, Sent, SignedAtStore};
use agent_core::local_state::LocalState;
use anyhow::{Context, Result};
use tracing::{debug, error, info, warn};

use crate::endpoint_publish;
use crate::network_mailboxes;

/// How often the loop looks at the local leases and the chain.
pub const TICK_SECS: u64 = 10;
/// One PUT, per mailbox, bounded.
const PUT_TIMEOUT: Duration = Duration::from_secs(10);
const GENESIS_RETRY: Duration = Duration::from_secs(30);
/// The lifetime of each record: the gateway's bound (MaxLeaseRecordLifetime = 3600 s).
pub const LIFETIME_SECS: u32 = 3600;

/// The mailboxes of the network's published list and their TLS connector.
pub struct Settings {
    pub mailboxes: Vec<MailboxUrl>,
    pub tls: Arc<TlsConnect>,
}

impl Settings {
    /// `Ok(None)` when the chain spec publishes no mailbox: the loop stays off.
    pub fn load(published: Option<&serde_json::Value>) -> Result<Option<Self>> {
        let Some(value) = published else {
            return Ok(None);
        };
        let list = network_mailboxes::parse(value).context("the chain spec's mailbox list")?;
        if list.entries.is_empty() {
            return Ok(None);
        }
        let bundle = list
            .entries
            .iter()
            .map(|entry| entry.ca_pem.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let tls = endpoint_publish::tls_connector(bundle.as_bytes())?;
        Ok(Some(Self {
            mailboxes: list.entries.into_iter().map(|entry| entry.url).collect(),
            tls,
        }))
    }
}

/// What the loop signs with: the identity seed, the served TLS key's pin (the record's
/// key_fingerprint) and the record endpoint (`host:port`).
pub struct Inputs {
    /// The provider's account, the one its leases name (LP13): it does not change on a key
    /// rotation, while `seed`, the present key, does.
    pub account: [u8; 32],
    pub seed: [u8; 32],
    pub key_fingerprint: [u8; 32],
    pub host_port: String,
    pub store_path: PathBuf,
}

/// Where the ingress relay serves a lease: the published `public_ip:P` and the container port C.
type RelayEndpoints = Box<dyn Fn(u64) -> Option<(String, u16)> + Send + Sync>;

/// Set once by the ingress pass when it is on. Without it every record is version 1.
static RELAY_ENDPOINTS: std::sync::OnceLock<RelayEndpoints> = std::sync::OnceLock::new();

pub fn publish_relay_endpoints(
    source: impl Fn(u64) -> Option<(String, u16)> + Send + Sync + 'static,
) {
    let _ = RELAY_ENDPOINTS.set(Box::new(source));
}

/// The leases the ingress pass could not give a published port, with the range it searched. Set by
/// the pass, cleared when the lease gets one; it names the cause in the lease record's skip reason.
static NO_FREE_PORT: std::sync::Mutex<BTreeMap<u64, String>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Records that the range `range` has no free port for `lease`.
pub fn note_no_free_port(lease: u64, range: &str) {
    if let Ok(mut m) = NO_FREE_PORT.lock() {
        m.insert(lease, range.to_string());
    }
}

/// Clears the note for `lease` once it has a port, or its lease has ended.
pub fn clear_no_free_port(lease: u64) {
    if let Ok(mut m) = NO_FREE_PORT.lock() {
        m.remove(&lease);
    }
}

/// Keeps the notes of the leases in `visited` (sorted) only: the others have ended.
pub fn keep_no_free_port(visited: &[u64]) {
    if let Ok(mut m) = NO_FREE_PORT.lock() {
        m.retain(|lease, _| visited.binary_search(lease).is_ok());
    }
}

fn no_free_port_range(lease: u64) -> Option<String> {
    NO_FREE_PORT
        .lock()
        .ok()
        .and_then(|m| m.get(&lease).cloned())
}

/// A lease the relay serves is signed as version 2: the relay's `public_ip:P`, its port, and C
/// (ADR-069 Amendment 5). The others keep the Agent's own endpoint, as version 1.
fn served_by_relay(spec: &mut LeaseSpec, endpoint: Option<(String, u16)>) {
    let Some((host_port, container_port)) = endpoint else {
        return;
    };
    let Ok(port) = port_of(&host_port) else {
        return;
    };
    spec.host_port = host_port;
    spec.port = port;
    spec.container_port = container_port;
}

/// Gives each lease its endpoint for this pass: the relay's when the relay serves it, else the
/// Agent's advertised endpoint. A lease with no relay endpoint whose advertised endpoint is not a
/// literal address:port (a host name, say) cannot be signed: it is left out of this pass and
/// returned with the endpoint it would have named, so the provider can see why. Other leases are
/// unaffected.
pub fn apply_relay_endpoints(
    specs: &mut Vec<LeaseSpec>,
    endpoint_of: impl Fn(u64) -> Option<(String, u16)>,
) -> Vec<(u64, String)> {
    let mut skipped = Vec::new();
    specs.retain_mut(|spec| {
        let endpoint = endpoint_of(spec.lease_id);
        let relayed = endpoint.is_some();
        served_by_relay(spec, endpoint);
        if !relayed && spec.host_port.parse::<std::net::SocketAddr>().is_err() {
            skipped.push((spec.lease_id, spec.host_port.clone()));
            return false;
        }
        true
    });
    skipped
}

/// The port of a record endpoint (`host:port` or `[v6]:port`). The record's port must be the
/// endpoint's port, so it is read from the same string that is signed.
pub fn port_of(host_port: &str) -> Result<u16> {
    let (_, port) = host_port
        .rsplit_once(':')
        .context("the record endpoint has no port")?;
    port.parse::<u16>()
        .with_context(|| format!("the record endpoint's port {port:?} is not a port"))
}

/// The lease specs to publish: one per lease that is Active on the chain and belongs to this
/// provider account. A lease that is not Active, is missing, or is someone else's is left out, so
/// the publisher forgets it (LP10).
pub fn live_specs(
    reads: &[(u64, Option<LeaseView>)],
    account: [u8; 32],
    genesis: [u8; 32],
    key_fingerprint: [u8; 32],
    host_port: &str,
    port: u16,
) -> Vec<LeaseSpec> {
    reads
        .iter()
        .filter_map(|(lease_id, view)| {
            let view = view.as_ref()?;
            if !matches!(view.state, LeaseViewState::Active) {
                return None;
            }
            if view.provider != account {
                // LP13: say so, rather than skip a lease with no word.
                warn!(
                    lease = lease_id,
                    "lease record: skipped, the lease names another provider account"
                );
                return None;
            }
            Some(LeaseSpec {
                container_port: 0,
                lease_id: *lease_id,
                provider: account,
                genesis,
                port,
                key_fingerprint,
                lifetime: LIFETIME_SECS,
                host_port: host_port.to_string(),
            })
        })
        .collect()
}

/// Starts the loop. Errors only when the record endpoint has no port.
pub fn spawn(
    settings: Settings,
    inputs: Inputs,
    chain: Arc<dyn ChainVerifier>,
    lease_ids: LeaseIds,
) -> Result<()> {
    let port = port_of(&inputs.host_port)?;
    tokio::spawn(run(settings, inputs, port, chain, lease_ids));
    Ok(())
}

/// The lease ids this Agent serves: a function, so the loop does not need the state file.
pub type LeaseIds = Box<dyn Fn() -> Result<Vec<u64>> + Send>;

async fn run(
    settings: Settings,
    inputs: Inputs,
    port: u16,
    chain: Arc<dyn ChainVerifier>,
    lease_ids: LeaseIds,
) {
    let provider = inputs.account;
    let genesis = await_genesis(chain.as_ref()).await;
    let mut publisher = LeaseRecordPublisher::new(SignedAtStore::new(inputs.store_path.clone()));
    let mut ticker = tokio::time::interval(Duration::from_secs(TICK_SECS));
    let mut skipped: BTreeMap<u64, String> = BTreeMap::new();
    // The skip warning is written once per lease and reason, not on every pass.
    let mut logged_skip: BTreeMap<u64, String> = BTreeMap::new();
    info!(
        mailboxes = settings.mailboxes.len(),
        "lease record publisher started"
    );
    loop {
        ticker.tick().await;
        let now = unix_now();
        let ids = match lease_ids() {
            Ok(ids) => ids,
            Err(error) => {
                warn!(%error, "lease record publisher: the local leases could not be read");
                continue;
            }
        };
        let mut reads = Vec::with_capacity(ids.len());
        let mut failed = false;
        for id in ids {
            match read_finalized_lease(chain.as_ref(), id).await {
                Ok(view) => reads.push((id, view)),
                Err(error) => {
                    warn!(lease = id, %error, "lease record publisher: the finalized lease read failed; no lease changes this pass");
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            note_skipped(&mut skipped, &reads);
        }
        let leases = (!failed).then(|| {
            live_specs(
                &reads,
                provider,
                genesis,
                inputs.key_fingerprint,
                &inputs.host_port,
                port,
            )
        });
        let mut skipped_now: Vec<(u64, String)> = Vec::new();
        let leases = leases.map(|mut specs| {
            skipped_now = apply_relay_endpoints(&mut specs, |lease| {
                RELAY_ENDPOINTS.get().and_then(|source| source(lease))
            });
            specs
        });
        for (lease, endpoint) in &skipped_now {
            if logged_skip.get(lease) != Some(endpoint) {
                if let Some(range) = no_free_port_range(*lease) {
                    warn!(
                        lease = *lease,
                        range = %range,
                        "lease record: skipped: no free port is left in the published range {range}; the lease has no endpoint, and a port stays reserved one hour after a lease ends, so the range needs one more port per lease kept in that hour"
                    );
                } else {
                    warn!(
                        lease = *lease,
                        endpoint = %endpoint,
                        "lease record: skipped: the lease has no relay endpoint and the advertised endpoint is not a literal address:port, so no record can name it; the record is not renewed (logged once until it changes)"
                    );
                }
                logged_skip.insert(*lease, endpoint.clone());
            }
        }
        logged_skip.retain(|lease, _| skipped_now.iter().any(|(l, _)| l == lease));
        let seed = inputs.seed;
        let mailboxes = settings.mailboxes.clone();
        let tls = Arc::clone(&settings.tls);
        // The step blocks on its PUTs, so it runs off the async runtime.
        let (returned, results) = match tokio::task::spawn_blocking(move || {
            let results = publisher.step(
                now,
                &seed,
                leases.as_deref(),
                &mailboxes,
                PUT_TIMEOUT,
                Some(&*tls),
            );
            (publisher, results)
        })
        .await
        {
            Ok(pair) => pair,
            Err(error) => {
                error!(%error, "lease record publisher stopped: the pass panicked");
                return;
            }
        };
        publisher = returned;
        for (lease, result) in results {
            match result {
                Ok(Sent::Signed(why)) => {
                    info!(lease, ?why, "lease record: signed and sent")
                }
                Ok(Sent::Resent) => debug!(lease, "lease record: sent again"),
                Err(error) => {
                    warn!(lease, ?error, "lease record publisher: a step failed")
                }
            }
        }
    }
}

/// Logs once per lease and reason why a lease has no record this pass: a lease not on chain, or one
/// that is not Active yet (a `Created` lease waits for its Agent's activation, which follows the
/// workload's RUNNING). The line is written again only when the reason changes.
fn note_skipped(seen: &mut BTreeMap<u64, String>, reads: &[(u64, Option<LeaseView>)]) {
    for (lease, view) in reads {
        let why = match view {
            None => "the lease is not on chain".to_string(),
            Some(view) if view.state != LeaseViewState::Active => {
                format!("the lease is {:?} on chain", view.state)
            }
            Some(_) => {
                seen.remove(lease);
                continue;
            }
        };
        if seen.get(lease) != Some(&why) {
            info!(
                lease = *lease,
                "lease record: no record this pass, {}; it follows once the lease is Active", why
            );
            seen.insert(*lease, why);
        }
    }
}

/// The lease ids of the workloads this Agent holds on its chain. A lease with no workload here is not
/// published for.
pub fn local_lease_ids(local: &LocalState) -> Result<Vec<u64>> {
    let mut ids = BTreeSet::new();
    for record in local.chain_workloads()? {
        match record.lease_id.parse::<u64>() {
            Ok(id) => {
                ids.insert(id);
            }
            Err(_) => {
                warn!(lease_id = %record.lease_id, "lease record publisher: a workload's lease id is not a number")
            }
        }
    }
    Ok(ids.into_iter().collect())
}

async fn await_genesis(chain: &dyn ChainVerifier) -> [u8; 32] {
    loop {
        match chain.signing_genesis_hash().await {
            Ok(hash) => return hash,
            Err(error) => {
                warn!(%error, "lease record publisher: the chain genesis is not available yet; retrying");
                tokio::time::sleep(GENESIS_RETRY).await;
            }
        }
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(provider: [u8; 32], state: LeaseViewState) -> Option<LeaseView> {
        Some(LeaseView::new(provider, [9u8; 32], state))
    }

    #[test]
    fn a_note_of_no_free_port_goes_with_its_lease() {
        note_no_free_port(9_000_001, "20000-20001");
        note_no_free_port(9_000_002, "20000-20001");
        keep_no_free_port(&[9_000_002]);
        assert_eq!(no_free_port_range(9_000_001), None);
        assert_eq!(
            no_free_port_range(9_000_002).as_deref(),
            Some("20000-20001")
        );
        clear_no_free_port(9_000_002);
        assert_eq!(no_free_port_range(9_000_002), None);
    }

    #[test]
    fn only_an_active_lease_of_this_provider_is_published() {
        let me = [1u8; 32];
        let other = [2u8; 32];
        let reads = vec![
            (1, view(me, LeaseViewState::Active)),
            (2, view(me, LeaseViewState::Ended)),
            (3, view(me, LeaseViewState::Created)),
            (4, view(other, LeaseViewState::Active)),
            (5, None),
        ];
        let specs = live_specs(&reads, me, [7u8; 32], [8u8; 32], "203.0.113.5:8443", 8443);
        let ids: Vec<u64> = specs.iter().map(|s| s.lease_id).collect();
        assert_eq!(ids, vec![1]);
        assert_eq!(specs[0].port, 8443);
        assert_eq!(specs[0].lifetime, LIFETIME_SECS);
        assert_eq!(specs[0].host_port, "203.0.113.5:8443");
    }

    #[test]
    fn a_lease_the_relay_serves_is_published_at_the_relays_address() {
        let me = [1u8; 32];
        let reads = vec![(1, view(me, LeaseViewState::Active))];
        let mut specs = live_specs(&reads, me, [7u8; 32], [8u8; 32], "203.0.113.5:8443", 8443);
        served_by_relay(&mut specs[0], None);
        assert_eq!(
            (
                specs[0].host_port.as_str(),
                specs[0].port,
                specs[0].container_port
            ),
            ("203.0.113.5:8443", 8443, 0)
        );
        served_by_relay(&mut specs[0], Some(("203.0.113.9:20443".to_string(), 8080)));
        assert_eq!(
            (
                specs[0].host_port.as_str(),
                specs[0].port,
                specs[0].container_port
            ),
            ("203.0.113.9:20443", 20443, 8080)
        );
    }

    /// The record built as the publisher builds it, from the configured endpoint and then the
    /// relay's, and stepped through the publisher: what the shape rules accept of it.
    #[test]
    fn a_named_endpoint_has_no_record_until_the_relay_serves_the_lease() {
        let me = [1u8; 32];
        let endpoint =
            agent_core::endpoint_publisher::record_endpoint("https://host.docker.internal:50131")
                .unwrap();
        let reads = vec![(1, view(me, LeaseViewState::Active))];
        let folder = tempfile::tempdir().unwrap();
        let mut publisher =
            LeaseRecordPublisher::new(SignedAtStore::new(folder.path().join("signed_at")));
        let mailboxes = vec![parse_mailbox_url("http://127.0.0.1:1", true).unwrap()];
        let mut step = |served: Option<(String, u16)>| {
            let mut specs = live_specs(&reads, me, [7; 32], [8; 32], &endpoint, 50131);
            served_by_relay(&mut specs[0], served);
            publisher.step(
                1000,
                &[1; 32],
                Some(&specs),
                &mailboxes,
                Duration::from_secs(1),
                None,
            )
        };
        let refused = step(None);
        let Err(why) = &refused[0].1 else {
            panic!("a record that names a host by name was signed: {refused:?}");
        };
        assert!(
            format!("{why:?}").contains("not a literal address:port"),
            "{why:?}"
        );
        let served = step(Some(("203.0.113.9:20443".to_string(), 8080)));
        assert!(matches!(served[0].1, Ok(Sent::Signed(_))), "{served:?}");
    }

    #[test]
    fn a_lease_without_a_relay_endpoint_is_skipped_when_the_advertised_name_is_a_host_name() {
        let spec = |lease_id: u64, host: &str| LeaseSpec {
            container_port: 0,
            lease_id,
            provider: [1; 32],
            genesis: [2; 32],
            port: 8443,
            key_fingerprint: [3; 32],
            lifetime: LIFETIME_SECS,
            host_port: host.to_string(),
        };
        let mut specs = vec![
            spec(1, "host.docker.internal:8443"),
            spec(2, "host.docker.internal:8443"),
            spec(3, "203.0.113.5:8443"),
        ];
        let skipped = apply_relay_endpoints(&mut specs, |lease| {
            (lease == 1).then(|| ("127.0.0.1:8443".to_string(), 8080))
        });
        let kept: Vec<u64> = specs.iter().map(|s| s.lease_id).collect();
        assert_eq!(
            kept,
            vec![1, 3],
            "lease 2 has no literal endpoint and must not be signed"
        );
        assert_eq!(specs[0].host_port, "127.0.0.1:8443");
        assert_eq!(skipped, vec![(2, "host.docker.internal:8443".to_string())]);
    }

    #[test]
    fn a_skipped_lease_is_noted_once_per_reason() {
        let me = [1u8; 32];
        let mut seen = BTreeMap::new();
        let created = vec![(1, view(me, LeaseViewState::Created)), (2, None)];
        note_skipped(&mut seen, &created);
        assert_eq!(seen.len(), 2);
        note_skipped(&mut seen, &created);
        assert_eq!(seen.len(), 2);
        let active = vec![(1, view(me, LeaseViewState::Active))];
        note_skipped(&mut seen, &active);
        assert_eq!(seen.keys().copied().collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn the_port_is_the_endpoints_port() {
        assert_eq!(port_of("203.0.113.5:8443").unwrap(), 8443);
        assert_eq!(port_of("[2001:db8::1]:443").unwrap(), 443);
        assert!(port_of("203.0.113.5").is_err());
        assert!(port_of("203.0.113.5:notaport").is_err());
    }

    #[test]
    fn no_published_list_means_the_loop_is_off() {
        assert!(Settings::load(None).unwrap().is_none());
    }

    use agent_chain::codec::LEASE_ENCODED_LEN;
    use agent_chain::verifier::{
        ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
    };
    use agent_chain::ChainError;
    use agent_core::endpoint_publisher::{parse_mailbox_url, Connection, DeadlineStream};
    use agent_core::lease_record_publisher::MAX_LEASE_RECORD_BYTES;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A chain that answers one finalized lease, Active and owned by `provider`.
    struct FakeChain {
        lease: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl ChainVerifier for FakeChain {
        fn source_name(&self) -> &'static str {
            "fake-lease-records"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            unimplemented!("the lease publisher reads storage only")
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            unimplemented!("the lease publisher reads storage only")
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            unimplemented!("the lease publisher reads storage only")
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(Some(self.lease.clone()))
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!("the lease publisher reads storage only")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([5u8; 32])
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!("the lease publisher never writes")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!("the lease publisher never writes")
        }
        fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
            unimplemented!("the lease publisher reads storage only")
        }
        fn max_finality_lag(&self) -> u64 {
            0
        }
        fn max_finality_stale(&self) -> Duration {
            Duration::from_secs(0)
        }
    }

    /// The encoded Lease value: provider, consumer, resource hash, start, end, state.
    fn lease_value(provider: [u8; 32], state: u8) -> Vec<u8> {
        let mut v = Vec::with_capacity(LEASE_ENCODED_LEN);
        v.extend_from_slice(&provider);
        v.extend_from_slice(&[9u8; 32]);
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&1_000_000u32.to_le_bytes());
        v.push(state);
        v
    }

    /// Reads one HTTP request (headers and Content-Length body) and answers 204.
    async fn one_put(listener: tokio::net::TcpListener) -> (String, Vec<u8>) {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let n = sock.read(&mut chunk).await.expect("read");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    let body = buf[end + 4..end + 4 + len].to_vec();
                    sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                        .expect("answer");
                    return (head.lines().next().unwrap_or("").to_string(), body);
                }
            }
        }
    }

    /// The loop, started with a fake chain and a loopback mailbox, publishes a record that
    /// verifies with the Agent's key, for the lease the chain says is its own and Active.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_loop_publishes_a_verifying_record_for_an_active_lease() {
        let seed = [3u8; 32];
        let provider = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let mailbox =
            parse_mailbox_url(&format!("http://127.0.0.1:{port}"), true).expect("mailbox");
        let tls: Arc<TlsConnect> = Arc::new(
            |_stream: DeadlineStream, _name: &str| -> std::io::Result<Box<dyn Connection>> {
                Err(std::io::Error::other("no TLS in this test"))
            },
        );
        let settings = Settings {
            mailboxes: vec![mailbox],
            tls,
        };
        let dir = std::env::temp_dir().join(format!(
            "lease-records-test-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let inputs = Inputs {
            account: provider,
            seed,
            key_fingerprint: [4u8; 32],
            host_port: "203.0.113.5:8443".to_string(),
            store_path: dir.join("lease-signed-at"),
        };
        let chain: Arc<dyn ChainVerifier> = Arc::new(FakeChain {
            lease: lease_value(provider, 1),
        });
        spawn(settings, inputs, chain, Box::new(|| Ok(vec![7u64]))).expect("spawn");

        let (request, body) = tokio::time::timeout(Duration::from_secs(20), one_put(listener))
            .await
            .expect("a record is published within the first tick");
        assert!(request.starts_with("PUT "), "not a PUT: {request}");
        assert!(
            request.contains("/lease-endpoint-records/7"),
            "wrong lease in {request}"
        );
        assert!(
            body.len() > 64 && body.len() <= MAX_LEASE_RECORD_BYTES,
            "record size {}",
            body.len()
        );
        // The wire form is the signed bytes then the 64-byte signature, by the Agent's key.
        let (signed, signature) = body.split_at(body.len() - 64);
        let verifying = VerifyingKey::from_bytes(&provider).expect("key");
        verifying
            .verify(signed, &Signature::from_slice(signature).expect("sig"))
            .expect("the published record verifies with the Agent's key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// LP13: after a key rotation the present key differs from the account the leases name.
    /// The loop still publishes, for the account, signed by the present key.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rotated_key_still_publishes_for_its_account() {
        let account = [1u8; 32];
        let seed = [6u8; 32];
        let present = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert_ne!(present, account, "the test needs a rotated key");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let mailbox =
            parse_mailbox_url(&format!("http://127.0.0.1:{port}"), true).expect("mailbox");
        let tls: Arc<TlsConnect> = Arc::new(
            |_stream: DeadlineStream, _name: &str| -> std::io::Result<Box<dyn Connection>> {
                Err(std::io::Error::other("no TLS in this test"))
            },
        );
        let settings = Settings {
            mailboxes: vec![mailbox],
            tls,
        };
        let dir = std::env::temp_dir().join(format!(
            "lease-records-rot-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let inputs = Inputs {
            account,
            seed,
            key_fingerprint: [4u8; 32],
            host_port: "203.0.113.5:8443".to_string(),
            store_path: dir.join("lease-signed-at"),
        };
        let chain: Arc<dyn ChainVerifier> = Arc::new(FakeChain {
            lease: lease_value(account, 1),
        });
        spawn(settings, inputs, chain, Box::new(|| Ok(vec![7u64]))).expect("spawn");
        let (_request, body) = tokio::time::timeout(Duration::from_secs(20), one_put(listener))
            .await
            .expect("a record is published after the rotation");
        let (signed, signature) = body.split_at(body.len() - 64);
        // The record names the account (signed bytes: domain 31, version 1, genesis 32, lease 8).
        assert_eq!(
            &signed[71..103],
            &account,
            "the record names the account, not the present key"
        );
        VerifyingKey::from_bytes(&present)
            .expect("key")
            .verify(signed, &Signature::from_slice(signature).expect("sig"))
            .expect("the record is signed by the present key");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
