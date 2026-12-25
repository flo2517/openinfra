//! ADR-065: runs the mesh controller beside the daemon, when `mesh.enabled`.
//! With the mesh off, it takes down what an earlier run left (§9).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_chain::delivery::DeliveryOptions;
use agent_chain::hybridkem::PrivateKey;
use agent_chain::mesh_chain::ChainMesh;
use agent_chain::mesh_exchange::{address_rule, MeshExchange};
use agent_chain::peer_mailbox::HttpPeerMailbox;
use agent_chain::verifier::ChainVerifier;
use agent_core::errors::IdentityError;
use agent_core::identity::IdentityManager;
use agent_core::local_state::{
    LocalState, MeshRoleRecord, WorkloadPhase, WorkloadRecord, WorkloadRuntime,
};
use agent_core::AgentConfig;
use agent_mesh::addressing::port_range;
use agent_mesh::cadence::Cadence;
use agent_mesh::controller::{
    AccountId, Arrived, BlockHash, Controller, Head, LeaseState, Link, LocalLease, Membership,
    MeshChain, MeshRole, NetworkTag, Now, PeerRecords, Report, Turn,
};
use agent_mesh::protocol::HelperClient;
use agent_mesh::reconcile::PeerState;
use agent_mesh::secret::Key;
use anyhow::Context;
use tracing::{error, info, warn};

/// A pass follows each finalized head; this is the longest without one. It is
/// below ADR-065 §8's bound of 15 seconds, leaving room for a slow pass.
const PERIOD: Duration = Duration::from_secs(10);
// ADR-065 Amendment 1: its dialling figures hold only at this cadence.
const _: () = assert!(PERIOD.as_secs() <= 15);
/// The controller's own state, and what `agent-cli status` prints.
const STATE_FILE: &str = "state.json";
const STATUS_FILE: &str = "status.txt";
/// What was last sent to each peer (sequences and pre-shared keys).
const EXCHANGE_FILE: &str = "exchange.json";

/// Taking the mesh down exchanges nothing.
struct NoRecords;

impl PeerRecords for NoRecords {
    async fn exchange(&self, _turn: Turn<'_>) -> Arrived {
        Arrived::default()
    }

    async fn forget(&self, _lease_id: u64) {}
}

/// Taking the mesh down reads nothing.
struct NoChain;

const NO_CHAIN: &str = "the mesh is off";

impl MeshChain for NoChain {
    async fn head(&self) -> Result<Head, String> {
        Err(NO_CHAIN.into())
    }

    async fn membership(&self, _: BlockHash, _: u64) -> Result<Option<Membership>, String> {
        Err(NO_CHAIN.into())
    }

    async fn slots(
        &self,
        _: BlockHash,
        _: AccountId,
        _: NetworkTag,
    ) -> Result<Vec<Option<u64>>, String> {
        Err(NO_CHAIN.into())
    }

    async fn lease(&self, _: BlockHash, _: u64) -> Result<Option<LeaseState>, String> {
        Err(NO_CHAIN.into())
    }

    async fn publish_mesh_key(&self, _: u64, _: Key) -> Result<(), String> {
        Err(NO_CHAIN.into())
    }
}

/// The process's identity, as the exchange takes it.
struct Signer(Arc<dyn IdentityManager>);

#[async_trait::async_trait]
impl IdentityManager for Signer {
    async fn get_public_key(&self) -> Result<String, IdentityError> {
        self.0.get_public_key().await
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        self.0.sign(message).await
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, IdentityError> {
        self.0.verify(message, signature, public_key).await
    }

    async fn acts_for(&self) -> Result<Option<[u8; 32]>, IdentityError> {
        self.0.acts_for().await
    }
}

fn directory(config: &AgentConfig) -> PathBuf {
    if config.mesh.directory.as_os_str().is_empty() {
        config.security.key_path.with_file_name("mesh")
    } else {
        config.mesh.directory.clone()
    }
}

/// The workloads the controller is told about: containers that hold a lease.
/// One left out loses its key, so only a stopped or failed one is: a container
/// Docker does not answer for yet (`Lost`) stays listed.
fn local_leases(
    records: Vec<WorkloadRecord>,
    stored: impl Fn(&str) -> Result<Option<MeshRoleRecord>, ()>,
    started: impl Fn(&str) -> Result<bool, ()>,
) -> Vec<LocalLease> {
    // DP114: a database has two records that name one container. One entry per lease: the database record's
    // first-start mark decides for its container, and the database record itself is never listed.
    let database_ready: std::collections::HashMap<String, bool> = records
        .iter()
        .filter(|r| agent_core::local_state::is_database_record_id(&r.workload_id))
        .filter_map(|r| {
            let container = r.container_id.clone()?;
            Some((container, started(&r.workload_id).unwrap_or(false)))
        })
        .collect();
    records
        .into_iter()
        .filter(|r| r.runtime == WorkloadRuntime::Container)
        .filter(|r| !matches!(r.phase, WorkloadPhase::Stopped | WorkloadPhase::Failed))
        .filter(|r| !agent_core::local_state::is_database_record_id(&r.workload_id))
        .filter_map(|r| {
            let container_id = r.container_id?;
            let role = match database_ready.get(&container_id) {
                Some(ready) => MeshRole::DatabaseServer { ready: *ready },
                None => mesh_role(
                    stored(&r.workload_id),
                    started(&r.workload_id),
                    &r.workload_id,
                ),
            };
            Some(LocalLease {
                lease_id: r.lease_id.parse().ok()?,
                container_id,
                // Set only by the deploy of a spec verified against the
                // finalized lease's consumer.
                tenant: r.tenant,
                role,
            })
        })
        .collect()
}

/// The mesh role of a container. A stored value that cannot be read is unknown, and an unknown role is never
/// attached. A record without a stored role predates roles: a database's record id is a database, not ready
/// (it is not attached until the executor marks it ready); any other record is an ordinary workload.
/// A database server is never attached before the executor marks it ready.
fn mesh_role(
    stored: Result<Option<MeshRoleRecord>, ()>,
    started: Result<bool, ()>,
    workload_id: &str,
) -> MeshRole {
    // A server is ready only when the disk says its first start completed; an unreadable record is not ready.
    let ready = started.unwrap_or(false);
    match stored {
        Err(()) => MeshRole::Unknown,
        Ok(Some(MeshRoleRecord::Workload)) => MeshRole::Workload,
        Ok(Some(MeshRoleRecord::DatabaseHelper)) => MeshRole::DatabaseHelper,
        Ok(Some(MeshRoleRecord::DatabaseServer)) => MeshRole::DatabaseServer { ready },
        Ok(None) if agent_core::local_state::is_database_record_id(workload_id) => {
            MeshRole::DatabaseServer { ready }
        }
        Ok(None) => MeshRole::Workload,
    }
}

/// What the daemon hands the mesh when it is on.
pub struct Mesh {
    pub chain: ChainMesh,
    pub local_state: Arc<LocalState>,
    pub helper_socket: PathBuf,
    pub directory: PathBuf,
    pub ports: RangeInclusive<u16>,
    pub endpoint: Option<IpAddr>,
    pub allow_non_public_dev: bool,
    pub exchange: ExchangeParts,
}

/// What sending and reading peer records takes (ADR-065 §3).
pub struct ExchangeParts {
    pub verifier: Arc<dyn ChainVerifier>,
    pub identity: Arc<dyn IdentityManager>,
    /// The X-Wing key records to this provider are sealed to.
    pub decryption_key: PrivateKey,
    /// The keys this Agent replaced: records sealed to them are still read (RA10, #793).
    pub previous: agent_chain::previous_keys::PreviousKeys,
    /// The operator's mailboxes and address policy, as for spec delivery.
    pub mailboxes: Vec<String>,
    pub mailbox_ca: Vec<Vec<u8>>,
    pub allow_non_public_locators_dev: bool,
}

/// The mesh of `config`, or `None` when it is off. Fails on a configuration
/// that can never work.
pub fn configured(
    config: &AgentConfig,
    verifier: Option<&Arc<dyn ChainVerifier>>,
    identity: Arc<dyn IdentityManager>,
    account: Option<AccountId>,
    local_state: Arc<LocalState>,
    decryption_key: Option<PrivateKey>,
    previous: agent_chain::previous_keys::PreviousKeys,
) -> anyhow::Result<Option<Mesh>> {
    if !config.mesh.enabled {
        return Ok(None);
    }
    // Only `pull` deploys specs the Agent verified as the tenant's (§1).
    if config.chain.chain_mode != agent_core::ChainMode::Pull {
        anyhow::bail!("mesh.enabled requires chain.chain_mode: pull");
    }
    let (Some(verifier), Some(account), Some(decryption_key)) = (verifier, account, decryption_key)
    else {
        anyhow::bail!("mesh.enabled needs a chain source");
    };
    let ports =
        port_range(&config.mesh.ports).map_err(|error| anyhow::anyhow!("mesh.ports: {error}"))?;
    if let Some(address) = config.mesh.endpoint {
        if let Some(reason) = address_rule(config.mesh.allow_non_public_dev)(address) {
            anyhow::bail!("mesh.endpoint is refused: {reason}");
        }
    }
    Ok(Some(Mesh {
        chain: ChainMesh::new(Arc::clone(verifier), Arc::clone(&identity), account),
        local_state,
        helper_socket: config.mesh.helper_socket.clone(),
        directory: directory(config),
        ports,
        endpoint: config.mesh.endpoint,
        allow_non_public_dev: config.mesh.allow_non_public_dev,
        exchange: ExchangeParts {
            verifier: Arc::clone(verifier),
            identity,
            decryption_key,
            previous,
            mailboxes: config.chain.mailboxes.clone(),
            mailbox_ca: config.chain.mailbox_ca_bundles()?,
            allow_non_public_locators_dev: config.chain.allow_non_public_locators_dev,
        },
    }))
}

impl Mesh {
    pub fn spawn(self) -> anyhow::Result<()> {
        if self.allow_non_public_dev {
            warn!("mesh.allow_non_public_dev is SET: development networks only");
        }
        let status = self.directory.join(STATUS_FILE);
        let parts = self.exchange;
        let mailbox = HttpPeerMailbox::new(
            Arc::clone(&parts.verifier),
            Arc::clone(&parts.identity),
            &parts.mailboxes,
            DeliveryOptions {
                allow_non_public_locators_dev: parts.allow_non_public_locators_dev,
                resolver: None,
                operator_ca: parts.mailbox_ca,
            },
        )
        .map_err(|error| anyhow::anyhow!("mesh mailboxes: {error}"))?;
        let exchange = MeshExchange::open(
            Signer(parts.identity),
            parts.decryption_key,
            self.chain.clone(),
            mailbox,
            self.endpoint,
            address_rule(self.allow_non_public_dev),
            self.directory.join(EXCHANGE_FILE),
        )
        .with_context(|| format!("mesh state in {}", self.directory.display()))?
        .with_previous_keys(parts.previous);
        let chain = self.chain.clone();
        // Refusing to start is the loud answer to a state that cannot be read;
        // the helper then removes the interfaces nobody looks after.
        let mut controller = Controller::open(
            self.chain,
            exchange,
            HelperClient::new(&self.helper_socket),
            &self.directory,
            self.ports,
            address_rule(self.allow_non_public_dev),
        )
        .with_context(|| format!("mesh state in {}", self.directory.display()))?;
        // What an earlier run reported is no longer known to be true.
        let _ = std::fs::remove_file(&status);
        let local_state = self.local_state;
        tokio::spawn(async move {
            info!("the mesh controller is running (ADR-065)");
            // A pass at every new finalized head, and every PERIOD without one.
            let mut cadence = Cadence::start(chain, PERIOD);
            let mut last = BTreeMap::new();
            loop {
                cadence.next().await;
                // The keys of workloads that wait for the operator's word on a
                // change of chain stay as they are.
                if local_state.check_new_work().is_err() {
                    continue;
                }
                // An unreadable state is not an empty one: that would take
                // every lease out of the mesh.
                let leases = match local_state.chain_workloads() {
                    Ok(records) => local_leases(
                        records,
                        |id| local_state.mesh_role(id).map_err(|_| ()),
                        |id| local_state.database_started(id).map_err(|_| ()),
                    ),
                    Err(error) => {
                        warn!(%error, "mesh: cannot read the local state; pass skipped");
                        continue;
                    }
                };
                let reports = controller.reconcile(&leases, now()).await;
                log_changes(&last, &reports);
                // Written at every pass: its age says the daemon is running.
                write_status(&status, &reports);
                last = reports;
            }
        });
        Ok(())
    }
}

/// §9, rollback: with the mesh off, removes the interfaces and keys an earlier
/// run left. It keeps trying while the helper does not answer.
pub fn take_down(config: &AgentConfig) {
    let directory = directory(config);
    if !directory.join(STATE_FILE).exists() {
        return;
    }
    let _ = std::fs::remove_file(directory.join(STATUS_FILE));
    // Pre-shared keys made for peers: of no use once the mesh is off.
    let _ = std::fs::remove_file(directory.join(EXCHANGE_FILE));
    let helper = HelperClient::new(&config.mesh.helper_socket);
    let ports = port_range(&config.mesh.ports).unwrap_or(51820..=51999);
    let opened = Controller::open(
        NoChain,
        NoRecords,
        helper,
        &directory,
        ports,
        address_rule(false),
    );
    let mut controller = match opened {
        Ok(controller) => controller,
        Err(error) => {
            error!(
                %error,
                directory = %directory.display(),
                "mesh is off, but what it left cannot be read: \
                 openinfra-mesh-helper removes its interfaces after 2 minutes"
            );
            return;
        }
    };
    tokio::spawn(async move {
        loop {
            // With no workload listed, every lease it knows leaves. Only a
            // failure is reported.
            let failed = controller.reconcile(&[], now()).await;
            if failed.is_empty() {
                return;
            }
            warn!(?failed, "mesh is off; some interfaces are not removed yet");
            tokio::time::sleep(PERIOD).await;
        }
    });
}

fn now() -> Now {
    Now {
        monotonic: Instant::now(),
        unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    }
}

fn log_changes(last: &BTreeMap<u64, Report>, reports: &BTreeMap<u64, Report>) {
    for (lease_id, report) in reports {
        if last.get(lease_id) == Some(report) {
            continue;
        }
        match report {
            Report::Failed(error) => warn!(lease_id, %error, "mesh"),
            Report::Meshed { peers, .. } if peers.iter().any(|p| p.link == Link::Unreachable) => {
                warn!(lease_id, status = %describe(*lease_id, report), "mesh: unreachable peer");
            }
            _ => info!(lease_id, status = %describe(*lease_id, report), "mesh"),
        }
    }
}

/// One lease, one line, then one line per peer.
fn describe(lease_id: u64, report: &Report) -> String {
    match report {
        Report::NotMeshed => format!("lease {lease_id}: not in a network"),
        Report::Refused => {
            format!("lease {lease_id}: refused, its spec is not signed by the network's tenant")
        }
        Report::Stale => format!("lease {lease_id}: stale chain view, no peers"),
        Report::Failed(error) => format!("lease {lease_id}: failed: {error}"),
        Report::Meshed { published, peers } => {
            let key = if *published {
                "published"
            } else {
                "not yet on chain"
            };
            let mut text = format!("lease {lease_id}: meshed, key {key}");
            for peer in peers {
                let link = match peer.link {
                    Link::Connected => "connected",
                    Link::Waiting => "waiting",
                    Link::Unreachable => "unreachable",
                };
                let state = match peer.state {
                    PeerState::Configured => "configured",
                    PeerState::NoKey => "no key on chain",
                    PeerState::NoRecord => "no peer record",
                    PeerState::KeyRepeated => "key shown by two members",
                    PeerState::KeyMismatch => "record under another key",
                    PeerState::OldRecord => "on an old record",
                    PeerState::LeaseEnded => "lease ended",
                };
                text.push_str(&format!(
                    "\n  peer lease {}: {link} ({state})",
                    peer.lease_id
                ));
            }
            text
        }
    }
}

fn write_status(path: &Path, reports: &BTreeMap<u64, Report>) {
    let text: String = reports
        .iter()
        .map(|(lease_id, report)| describe(*lease_id, report) + "\n")
        .collect();
    if let Err(error) = agent_mesh::private_file::replace(path, text.as_bytes()) {
        warn!(%error, "mesh: cannot write the status file");
    }
}

/// What `agent-cli status` says of the mesh. An old report is not shown: a
/// link it calls connected may be gone (ADR-065 §6).
pub fn status(config: &AgentConfig) -> String {
    if !config.mesh.enabled {
        return "mesh: off\n".into();
    }
    let path = directory(config).join(STATUS_FILE);
    let age = std::fs::metadata(&path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|written| written.elapsed().ok());
    reported(std::fs::read_to_string(&path).ok(), age)
}

fn reported(text: Option<String>, age: Option<Duration>) -> String {
    let (Some(text), Some(age)) = (text, age) else {
        return "mesh: on, nothing reported: is the daemon running?\n".into();
    };
    if age > PERIOD * 6 {
        let seconds = age.as_secs();
        format!("mesh: on, no report for {seconds} s: is the daemon running?\n")
    } else if text.is_empty() {
        "mesh: on, no lease to report\n".into()
    } else {
        format!("mesh: on\n{text}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_mesh::controller::PeerReport;

    fn record(lease_id: &str, phase: WorkloadPhase) -> WorkloadRecord {
        serde_json::from_value(serde_json::json!({
            "workload_id": format!("workload-{lease_id}"),
            "lease_id": lease_id,
            "image": "example@sha256:digest",
            "spec_hash": vec![0u8; 32],
            "container_id": format!("container-{lease_id}"),
            "phase": phase,
        }))
        .expect("a record")
    }

    /// ADR-065 §1: a container that holds a lease is put to the controller,
    /// with the tenant its spec was verified for. A stopped one is not.
    #[test]
    fn the_controller_hears_of_containers_with_a_lease() {
        let mut vm = record("3", WorkloadPhase::Running);
        vm.runtime = WorkloadRuntime::Vm;
        let mut tenants = record("1", WorkloadPhase::Running);
        tenants.tenant = Some([9; 32]);
        let records = vec![
            tenants,
            record("2", WorkloadPhase::Stopped),
            vm,
            record("", WorkloadPhase::Running),
            record("4", WorkloadPhase::Lost),
            record("5", WorkloadPhase::Failed),
        ];
        let leases = local_leases(records, |_| Ok(None), |_| Ok(false));
        assert_eq!(
            leases
                .iter()
                .map(|l| (l.lease_id, l.container_id.as_str(), l.tenant))
                .collect::<Vec<_>>(),
            [(1, "container-1", Some([9; 32])), (4, "container-4", None)]
        );
    }

    #[test]
    fn only_a_development_network_takes_a_private_address() {
        let private: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(address_rule(false)(private).is_some());
        assert!(address_rule(true)(private).is_none());
        for never in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.1",
            "::1",
        ] {
            let never: IpAddr = never.parse().unwrap();
            assert!(address_rule(false)(never).is_some(), "{never}");
            assert!(address_rule(true)(never).is_some(), "{never}");
        }
    }

    #[test]
    fn an_old_report_is_not_shown_as_the_state_of_the_mesh() {
        let text = Some("lease 5: meshed, key published\n".to_string());
        assert!(reported(text.clone(), Some(PERIOD)).contains("lease 5"));
        let old = reported(text, Some(PERIOD * 7));
        assert!(!old.contains("lease 5"), "{old}");
        assert!(reported(None, None).contains("nothing reported"));
    }

    #[test]
    fn an_unreachable_peer_is_said_to_be_so() {
        let report = Report::Meshed {
            published: true,
            peers: vec![PeerReport {
                lease_id: 6,
                state: PeerState::NoRecord,
                link: Link::Unreachable,
            }],
        };
        assert_eq!(
            describe(5, &report),
            "lease 5: meshed, key published\n  peer lease 6: unreachable (no peer record)"
        );
    }
}

#[cfg(test)]
mod mesh_role_tests {
    use super::*;

    #[test]
    fn a_record_without_a_stored_role_keeps_the_old_rule() {
        assert_eq!(
            mesh_role(Ok(None), Ok(false), "0b5e3f2a-0000-4000-8000-000000000001"),
            MeshRole::Workload
        );
        assert_eq!(
            mesh_role(Ok(None), Ok(false), "pgdb-0b5e3f2a"),
            MeshRole::DatabaseServer { ready: false }
        );
    }

    #[test]
    fn a_stored_role_is_what_the_mesh_uses() {
        assert_eq!(
            mesh_role(Ok(Some(MeshRoleRecord::Workload)), Ok(false), "pgdb-x"),
            MeshRole::Workload
        );
        assert_eq!(
            mesh_role(Ok(Some(MeshRoleRecord::DatabaseServer)), Ok(false), "0b5e"),
            MeshRole::DatabaseServer { ready: false }
        );
        assert_eq!(
            mesh_role(Ok(Some(MeshRoleRecord::DatabaseHelper)), Ok(false), "0b5e"),
            MeshRole::DatabaseHelper
        );
    }

    #[test]
    fn an_unreadable_stored_role_is_unknown_and_never_attached() {
        assert_eq!(mesh_role(Err(()), Ok(false), "0b5e"), MeshRole::Unknown);
    }

    #[test]
    fn a_server_is_ready_only_when_its_first_start_is_on_disk() {
        assert_eq!(
            mesh_role(Ok(Some(MeshRoleRecord::DatabaseServer)), Ok(true), "0b5e"),
            MeshRole::DatabaseServer { ready: true }
        );
        assert_eq!(
            mesh_role(Ok(Some(MeshRoleRecord::DatabaseServer)), Ok(false), "0b5e"),
            MeshRole::DatabaseServer { ready: false }
        );
        assert_eq!(
            mesh_role(Ok(None), Ok(true), "pgdb-0b5e"),
            MeshRole::DatabaseServer { ready: true }
        );
        assert_eq!(
            mesh_role(Ok(Some(MeshRoleRecord::DatabaseServer)), Err(()), "0b5e"),
            MeshRole::DatabaseServer { ready: false }
        );
    }
}

#[cfg(test)]
mod one_entry_per_lease_tests {
    use super::*;

    fn record_of(workload_id: &str, lease_id: &str, container: &str) -> WorkloadRecord {
        serde_json::from_value(serde_json::json!({
            "workload_id": workload_id,
            "lease_id": lease_id,
            "image": "example@sha256:digest",
            "spec_hash": vec![0u8; 32],
            "container_id": container,
            "phase": WorkloadPhase::Running,
        }))
        .expect("a record")
    }

    #[test]
    fn a_database_and_its_lease_record_make_one_entry_with_the_databases_mark() {
        let records = vec![
            record_of("pgdb-abc", "7", "container-7"),
            record_of("0b5e", "7", "container-7"),
        ];
        let leases = local_leases(records, |_| Ok(None), |id| Ok(id == "pgdb-abc"));
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].role, MeshRole::DatabaseServer { ready: true });
    }

    #[test]
    fn a_database_not_marked_ready_is_one_entry_not_ready() {
        let records = vec![
            record_of("pgdb-abc", "7", "container-7"),
            record_of("0b5e", "7", "container-7"),
        ];
        let leases = local_leases(records, |_| Ok(None), |_| Ok(false));
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].role, MeshRole::DatabaseServer { ready: false });
    }
}
