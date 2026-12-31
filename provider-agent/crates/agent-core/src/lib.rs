pub mod function_tie;
pub mod function_wiring;
pub mod image_layers_switch;
pub mod layer_blob_store;
pub mod layer_dir_source;
pub mod layer_fetch;
pub mod layer_liveness;
pub mod lease_endpoint_record;
pub mod lease_layers;
pub mod lease_mirror;
pub mod lease_record_publisher;
pub mod object_seal;
pub mod oci_mirror;
pub mod tenant;
pub use tenant::TenantAccount;
pub mod alarm;
pub mod callerauth;
pub mod chain_change;
pub mod challenge_gate;
pub mod composite;
pub mod disconnect;
pub mod endpoint_pool;
pub mod endpoint_proof;
pub mod endpoint_publisher;
pub mod endpoint_record;
pub mod epoch_fence;
pub mod errors;
pub mod eventlog;
pub mod fees;
pub mod float;
pub mod gate;
pub mod gateway_ingress;
pub mod identity;
pub mod image_signature;
pub mod invocation;
pub mod invocation_service;
pub mod keyfile;
pub mod local_state;
pub mod observation;
pub mod pause;
pub mod portal_keys;
pub mod provider_key_statement;
pub mod provider_snapshot;
pub mod queue_entry;
pub mod queue_replica_cert;
pub mod secret_pull;
pub mod secret_rotation;
pub mod secret_update;
pub mod signer_statement;
pub mod storage_record;
pub mod tenant_metrics;
pub mod trusted_file;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub use portal_keys::{PortalGroup, PortalKeyError, PortalKeys, PortalRight};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AgentConfig {
    pub agent: AgentSettings,
    pub security: SecuritySettings,
    pub control_plane: ControlPlaneSettings,
    #[serde(default)]
    pub executor: ExecutorSettings,
    /// Issue #228 Phase A (ADR-044 §8): the chain access settings. `#[serde(default)]`
    /// so every config written before this field existed keeps loading with
    /// today's behaviour -- `chain_mode` defaults to `off`, the only mode that
    /// changes nothing observable (design §7.2's boundary).
    #[serde(default)]
    pub chain: ChainSettings,
    /// ADR-053 Amendment 4 (#343): tenant observation. Off by default; nothing is
    /// captured, sealed or written until `enabled` is set.
    #[serde(default)]
    pub observation: ObservationSettings,
    /// ADR-068: the storage node. Off unless `storage.enabled` is set, so a
    /// config written before this field existed changes nothing.
    #[serde(default)]
    pub storage: StorageSettings,
    /// ADR-067: tenant-signed RPCs. Off by default; with it off, a tenant RPC
    /// is refused like any unlisted RPC. Enabling it needs a chain source.
    #[serde(default)]
    pub tenant_callers: TenantCallersSettings,
    /// ADR-061 Stage 1: reserved-lease functions. Off by default; it needs
    /// `tenant_callers` on, since invocations arrive through the tenant gate.
    #[serde(default)]
    pub functions: FunctionsSettings,
    /// ADR-067 §1 amendment: the tenant listener. Off by default; the operator
    /// must turn it on and give it an address.
    #[serde(default)]
    pub tenant_listener: TenantListenerSettings,
    /// ADR-051 §4 live rotation: the secret-sync pass. Off by default, so a config
    /// written before this field existed changes nothing.
    #[serde(default)]
    pub secret_sync: SecretSyncSettings,
    /// ADR-065: the WireGuard mesh between a tenant's leases. Off by default,
    /// so a config written before this field existed changes nothing.
    #[serde(default)]
    pub mesh: MeshSettings,
}

/// ADR-065 §5 and §9. It needs `chain.chain_mode: pull` and
/// `openinfra-mesh-helper` running on the host.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MeshSettings {
    pub enabled: bool,
    /// The socket of `openinfra-mesh-helper`.
    pub helper_socket: PathBuf,
    /// Keys and state of the meshed leases. Empty: `mesh` beside the identity
    /// key.
    pub directory: PathBuf,
    /// The UDP ports the operator opened, `FIRST-LAST`.
    pub ports: String,
    /// The public address peers are told to reach this host at. Unset: none
    /// is advertised, and this Agent only dials.
    pub endpoint: Option<std::net::IpAddr>,
    /// A declared development network: private addresses are accepted. Never
    /// in production.
    pub allow_non_public_dev: bool,
}

impl Default for MeshSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            helper_socket: PathBuf::from("/run/openinfra/mesh.sock"),
            directory: PathBuf::new(),
            ports: "51820-51999".to_string(),
            endpoint: None,
            allow_non_public_dev: false,
        }
    }
}

/// ADR-051 §4: the pass that pulls signed SecretUpdates from the mailboxes and
/// applies them to the running workloads' secret mounts.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct SecretSyncSettings {
    /// Off by default. Only pull-mode Agents run the pass.
    #[serde(default)]
    pub enabled: bool,
    /// Seconds between passes. Values below `MIN_SECRET_SYNC_INTERVAL_SECS`
    /// are raised to it.
    #[serde(default = "default_secret_sync_interval_secs")]
    pub interval_secs: u64,
}

/// The shortest pass interval. A tighter loop would hammer every mailbox.
/// DP45: the names a managed database's server key and verifier use. They are mounted only into the
/// database's own mount, never into the ordinary container of the same workload, and a workload with
/// no database may not name them (agent-pgdb's constants must match: its tests check that).
pub const DATABASE_ONLY_SECRET_NAMES: [&str; 3] = ["server.crt", "server.key", "scram_verifier"];

pub const MIN_SECRET_SYNC_INTERVAL_SECS: u64 = 10;

fn default_secret_sync_interval_secs() -> u64 {
    60
}

impl Default for SecretSyncSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_secret_sync_interval_secs(),
        }
    }
}

impl SecretSyncSettings {
    /// The effective interval: the configured value, never below the minimum.
    pub fn effective_interval_secs(&self) -> u64 {
        self.interval_secs.max(MIN_SECRET_SYNC_INTERVAL_SECS)
    }
}

/// The storage node of ADR-068 §2: tenants' encrypted blobs on this
/// provider's disk. An unknown key is an error, so that a misspelled limit is
/// never read as absent.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct StorageSettings {
    pub enabled: bool,
    /// Where tenants connect. Loopback by default: serving others is the
    /// operator's explicit choice.
    pub listen_address: String,
    /// The storage directory. Unset: `<executor.state_path>-storage`.
    pub path: Option<PathBuf>,
    /// Bytes the node holds in total. They are taken out of the storage
    /// capacity the Agent advertises.
    pub quota_bytes: u64,
    /// Calls served at once; further calls are refused.
    pub max_concurrent_streams: usize,
    /// The only tenants served.
    pub tenants: Vec<StorageTenant>,
    /// Take the writes of a write grant (ADR-068 Amendment 2): an Agent that
    /// a tenant with a `grant_key_id` allows may then store on this node. Off
    /// by default, and it needs a `chain_mode` other than `off`.
    pub write_grants: bool,
    /// `host:port` at which tenants reach this node, to be published so that
    /// they can find it (ADR-068 Amendment 3). Unset, nothing is published.
    /// A published address is public for good.
    pub advertised_address: Option<String>,
    /// Publish an `advertised_address` that is private or loopback: for a test
    /// network only. Off by default.
    pub allow_private_address: bool,
    /// Answer the storage challenges of the validators (ADR-080): off by
    /// default, and it needs a `chain_mode` other than `off`. Each tenant to
    /// answer for needs its `account`.
    pub challenges: bool,
    /// The runtime's round length in blocks, which the challenge windows
    /// count in.
    pub challenge_round_blocks: u64,
    /// The smallest commitment the node accepts, in bytes of challenge leaves.
    /// It has no default: with `challenges` on it has to be set.
    pub commitment_min_bytes: Option<u64>,
    /// The most bytes the recorded leaves of answered challenges take, outside
    /// `quota_bytes`: 2 GiB by default. Each validator has the same share of
    /// it, at most a fifth, and its oldest leaves make room.
    pub answers_max_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct StorageTenant {
    /// The tenant's storage client key: an Ed25519 public key, 64 hex digits.
    pub public_key: String,
    /// Bytes this tenant may hold.
    pub quota_bytes: u64,
    /// Hex BLAKE2b-256 of the tenant's composite public key, as `tenantctl
    /// object grant-key` prints it. Without it, no read grant of this tenant is
    /// accepted (ADR-068 Amendment 1).
    #[serde(default)]
    pub grant_key_id: Option<String>,
    /// The tenant's chain account, 64 hex digits, whose commitments on this
    /// node are challenged.
    #[serde(default)]
    pub account: Option<String>,
}

impl Default for StorageSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: "127.0.0.1:50060".to_string(),
            path: None,
            quota_bytes: 0,
            max_concurrent_streams: 16,
            tenants: Vec::new(),
            write_grants: false,
            advertised_address: None,
            allow_private_address: false,
            challenges: false,
            challenge_round_blocks: 100,
            commitment_min_bytes: None,
            answers_max_bytes: 2 << 30,
        }
    }
}

/// The tenant listener (ADR-067 Amendment 2). It is the only Agent port open
/// to unauthenticated peers, so every limit here is a defence.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct TenantListenerSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Required when enabled, e.g. "0.0.0.0:9444".
    #[serde(default)]
    pub address: String,
    /// Handshakes in progress at once.
    #[serde(default = "default_max_handshakes")]
    pub max_handshakes: usize,
    /// Seconds a client has to finish its handshake.
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    /// Largest request body accepted, in bytes.
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
    /// Requests per minute from one source (IPv6 /64 or IPv4 address).
    #[serde(default = "default_requests_per_minute")]
    pub requests_per_minute: u32,
    /// Days the self-signed certificate stays valid.
    #[serde(default = "default_certificate_days")]
    pub certificate_days: u32,
    /// Established connections at once, from all sources.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Established connections at once from one source (IPv6 /64 or IPv4).
    #[serde(default = "default_max_connections_per_source")]
    pub max_connections_per_source: usize,
    /// Seconds without traffic before a connection is closed.
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

fn default_max_connections() -> usize {
    256
}
fn default_max_connections_per_source() -> usize {
    8
}
fn default_idle_timeout_secs() -> u64 {
    60
}

fn default_max_handshakes() -> usize {
    32
}
fn default_handshake_timeout_secs() -> u64 {
    10
}
fn default_max_request_bytes() -> usize {
    1024 * 1024
}
fn default_requests_per_minute() -> u32 {
    120
}
fn default_certificate_days() -> u32 {
    30
}

impl Default for TenantListenerSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            address: String::new(),
            max_handshakes: default_max_handshakes(),
            handshake_timeout_secs: default_handshake_timeout_secs(),
            max_request_bytes: default_max_request_bytes(),
            requests_per_minute: default_requests_per_minute(),
            certificate_days: default_certificate_days(),
            max_connections: default_max_connections(),
            max_connections_per_source: default_max_connections_per_source(),
            idle_timeout_secs: default_idle_timeout_secs(),
        }
    }
}

/// Checks the tenant listener settings. Off is always valid.
pub fn validate_tenant_listener(s: &TenantListenerSettings) -> Result<(), String> {
    if !s.enabled {
        return Ok(());
    }
    if s.address.trim().is_empty() {
        return Err("tenant_listener.enabled needs an address".into());
    }
    if s.max_connections == 0 || s.max_connections_per_source == 0 || s.idle_timeout_secs == 0 {
        return Err("tenant_listener connection limits must be above zero".into());
    }
    if s.max_connections_per_source > s.max_connections {
        return Err(
            "tenant_listener: max_connections_per_source cannot exceed max_connections".into(),
        );
    }
    if s.max_request_bytes > callerauth::TENANT_MAX_BODY_BYTES {
        return Err("tenant_listener.max_request_bytes exceeds the gate's body bound".into());
    }
    if s.max_handshakes == 0 || s.handshake_timeout_secs == 0 || s.max_request_bytes == 0 {
        return Err("tenant_listener limits must be above zero".into());
    }
    if s.requests_per_minute == 0 || s.certificate_days == 0 || s.certificate_days > 365 {
        return Err(
            "tenant_listener: requests_per_minute must be above zero and certificate_days 1..=365"
                .into(),
        );
    }
    Ok(())
}

/// Settings for reserved-lease functions (ADR-061 Stage 1). Off by default.
#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct FunctionsSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub reserved: Vec<ReservedFunctionSettings>,
    /// Delivered functions this Agent holds at once. Required above zero when there
    /// is no static lease; a delivery past it is refused before it starts.
    #[serde(default)]
    pub max_delivered: u32,
    /// Total memory of delivered functions held at once, in MiB. Required above zero
    /// when there is no static lease.
    #[serde(default)]
    pub max_delivered_memory_mb: u64,
}

/// One function this Agent runs under a reserved lease.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ReservedFunctionSettings {
    pub lease_id: u64,
    /// Must be digest-pinned (`name@sha256:...`), ADR-066 §3.
    pub image: String,
    pub memory_mb: u32,
}

/// FI1: functions are not served on the tenant listener until the image of each
/// function is tied to its tenant (ADR-077: the lease's image comes from the tenant's own
/// sealed copy). Until that is wired, the Agent refuses to start with both on, so the
/// tenant path cannot serve an image nobody bound to a tenant. Remove this block when the
/// tie lands; the connection point is the lease key that takes its tenant from
/// TenantAccount (ADR-077 listener series, piece 1).
pub fn validate_functions_on_listener(
    settings: &FunctionsSettings,
    tenant_listener_enabled: bool,
    tie_active: bool,
) -> Result<(), String> {
    if settings.enabled && tenant_listener_enabled && !tie_active {
        return Err(
            "functions on the tenant listener need the image-to-tenant tie (FI1, ADR-077): \
             turn on the image layers mirror, or turn off functions.enabled or tenant_listener.enabled"
                .into(),
        );
    }
    Ok(())
}

/// Checks the function table before anything starts. Returns the first problem.
pub fn validate_functions(settings: &FunctionsSettings) -> Result<(), String> {
    if !settings.enabled {
        return Ok(());
    }
    // FC1: a single cap is a start error. Both or neither: with neither, a reserved
    // function may still run, and delivered functions are refused.
    if (settings.max_delivered == 0) != (settings.max_delivered_memory_mb == 0) {
        return Err(
            "functions.max_delivered and functions.max_delivered_memory_mb must both be above \
             zero, or both zero: one cap alone leaves delivered functions partly uncapped"
                .into(),
        );
    }
    if settings.reserved.is_empty()
        && (settings.max_delivered == 0 || settings.max_delivered_memory_mb == 0)
    {
        // Delivered functions are capped (N-caps): with no static lease, the caps are
        // the only bound on what the chain may start here, so an uncapped config
        // does not start.
        return Err(
            "functions.enabled with no reserved function needs max_delivered and \
             max_delivered_memory_mb above zero: delivered functions are capped, and the \
             Agent does not start without the caps"
                .into(),
        );
    }
    let mut seen = std::collections::HashSet::new();
    for f in &settings.reserved {
        if !seen.insert(f.lease_id) {
            return Err(format!("lease {} is listed twice", f.lease_id));
        }
        if !f.image.contains("@sha256:") {
            return Err(format!(
                "lease {}: the image must be digest-pinned",
                f.lease_id
            ));
        }
        if f.memory_mb == 0 || f.memory_mb > invocation::MAX_MEMORY_MB {
            return Err(format!(
                "lease {}: memory must be 1..={} MB",
                f.lease_id,
                invocation::MAX_MEMORY_MB
            ));
        }
    }
    Ok(())
}

/// Settings for tenant-signed RPCs (ADR-067 §7's serving side).
#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct TenantCallersSettings {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AgentSettings {
    pub id: Option<String>,
    pub protocol_version: String,
    pub agent_version: String,
    #[serde(default = "default_listen_address")]
    pub listen_address: String,
    #[serde(default)]
    pub advertised_endpoint: String,
    /// ADR-069 Amendment 3: publish a signed lease endpoint record for each lease this Agent
    /// serves. Off by default. `agent-cli start --lease-records` also needs it.
    #[serde(default)]
    pub lease_records: bool,
    // Operator-declared sustained network capacity, megabits per second
    // (see protocol/proto Bandwidth for the exact unit convention). Unlike
    // CPU/RAM/storage, real link speed generally isn't auto-detectable in
    // virtualized/cloud environments (no reliable NIC-speed API sysinfo
    // or the OS can expose for virtio/cloud interfaces), so this is
    // operator-configured, the same trust boundary as the price/
    // reputation claims a provider already self-declares. Independent
    // measurement/validation of this claim is issue #30's still-open
    // remainder, not this field.
    #[serde(default)]
    pub bandwidth_ingress_mbps: i32,
    #[serde(default)]
    pub bandwidth_egress_mbps: i32,
    // Operator-declared availability zone (ADR-026), an opaque, free-form
    // string matched by exact equality against a workload's
    // WorkloadConstraints.required_zone -- no hierarchy, no allowlist.
    // Like bandwidth, a zone isn't auto-detectable from the machine
    // itself, so this is operator-configured, the same trust boundary as
    // the price/reputation/bandwidth claims a provider already
    // self-declares, and deliberately has no env-var override (unlike
    // ExecutorSettings's four fields). Empty string means "no zone
    // declared".
    #[serde(default)]
    pub zone: String,
    /// Producer snapshot cadence for the signed event log (ADR-039 Amendment 2):
    /// entries between SNAPSHOTs. A policy, not a protocol rule, so it is not
    /// checked against the Control Plane. Must be at least 1.
    #[serde(default = "default_provider_snapshot_interval")]
    pub provider_snapshot_interval: u64,
    /// Whether the Agent emits provider-attested SNAPSHOT entries at that
    /// interval. Off by default: an emitted snapshot is a new entry the Control
    /// Plane checks, so it is switched on deliberately.
    #[serde(default)]
    pub provider_snapshot_emission: bool,
}

fn default_provider_snapshot_interval() -> u64 {
    provider_snapshot::PROVIDER_SNAPSHOT_INTERVAL
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SecuritySettings {
    pub key_path: PathBuf,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ControlPlaneSettings {
    /// The single endpoint of every config written before ADR-064 §4. Still
    /// accepted; when `endpoints` is also set, this must be empty or equal to
    /// its first entry.
    #[serde(default)]
    pub endpoint: String,
    /// ADR-064 §4: an ordered list of Control Plane endpoints, tried in
    /// sequence with bounded failover (see `endpoint_pool`).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// ADR-027 Amendment 1: the Ed25519 public keys (64 hex characters) of the
    /// Portals this Agent takes commands from. Several keys cover several
    /// Portals (ADR-064) and key rotation.
    #[serde(default)]
    pub portal_keys: Vec<String>,
    /// An optional file with one more such key per line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_keys_file: Option<PathBuf>,
    /// ADR-064 Amendment 2: several Portals of different owners, each with its
    /// keys and the chain account that signs its leases. Set this instead of
    /// `portal_keys` and `portal_keys_file`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub portals: Vec<PortalGroup>,
}

impl ControlPlaneSettings {
    /// The pinned Portal keys from `portals`, or else from `portal_keys` and
    /// `portal_keys_file`.
    pub fn load_portal_keys(&self) -> Result<PortalKeys, PortalKeyError> {
        PortalKeys::load_with_groups(
            &self.portal_keys,
            self.portal_keys_file.as_deref(),
            &self.portals,
        )
    }

    /// The ordered endpoint list the Agent tries. `endpoints` wins when set;
    /// otherwise the list is the one-item `endpoint`.
    pub fn endpoint_list(&self) -> Vec<String> {
        if self.endpoints.is_empty() {
            vec![self.endpoint.clone()]
        } else {
            self.endpoints.clone()
        }
    }

    /// What one of the endpoints may be told about.
    pub fn endpoint_scope(&self, url: &str) -> EndpointScope {
        if self.portals.is_empty() {
            return EndpointScope::Everything;
        }
        self.portals
            .iter()
            .find(|group| group.endpoints.iter().any(|named| named == url))
            .and_then(|group| portal_keys::parse_account(&group.account))
            .map_or(EndpointScope::Nothing, EndpointScope::Account)
    }

    /// The Portals the Agent joins and heartbeats: each group with endpoints,
    /// or `None` for the single Portal of a configuration without groups.
    pub fn contacted_portals(&self) -> Vec<Option<[u8; 32]>> {
        if self.portals.is_empty() {
            return vec![None];
        }
        self.portals
            .iter()
            .filter(|group| !group.endpoints.is_empty())
            .filter_map(|group| portal_keys::parse_account(&group.account))
            .map(Some)
            .collect()
    }

    /// These settings as one of [`Self::contacted_portals`] sees them: its
    /// endpoints, its CA and name, and no other Portal's.
    pub fn for_portal(&self, portal: Option<[u8; 32]>) -> Self {
        let Some(account) = portal else {
            return self.clone();
        };
        let group = self
            .portals
            .iter()
            .find(|group| portal_keys::parse_account(&group.account) == Some(account))
            .cloned();
        Self {
            endpoint: String::new(),
            endpoints: group
                .as_ref()
                .map(|group| group.endpoints.clone())
                .unwrap_or_default(),
            portal_keys: self.portal_keys.clone(),
            portal_keys_file: self.portal_keys_file.clone(),
            portals: group.into_iter().collect(),
        }
    }

    /// The account of the only group, as after [`Self::for_portal`]. It names
    /// the certificate this connection presents.
    pub fn sole_portal(&self) -> Option<[u8; 32]> {
        match self.portals.as_slice() {
            [group] => portal_keys::parse_account(&group.account),
            _ => None,
        }
    }

    /// The server name and CA file of the Portal an endpoint belongs to.
    /// `None` without `portals`, or for an endpoint of none.
    pub fn portal_trust(&self, url: &str) -> Option<(&str, Option<&std::path::Path>)> {
        let group = self
            .portals
            .iter()
            .find(|group| group.endpoints.iter().any(|named| named == url))?;
        Some((group.server_name.as_deref()?, group.ca_file.as_deref()))
    }

    /// With `portals`, each endpoint belongs to exactly one of them, and each
    /// Portal's certificate carries a name of its own: one that is valid for
    /// its Portal is then refused on another's address.
    fn validate_ties(&self) -> Result<(), String> {
        if self.portals.is_empty() {
            return Ok(());
        }
        let endpoints = self.endpoint_list();
        let mut names: Vec<String> = Vec::new();
        for group in self
            .portals
            .iter()
            .filter(|group| !group.endpoints.is_empty())
        {
            let name = group.server_name.as_deref().unwrap_or_default().trim();
            if name.is_empty() {
                return Err(
                    "control_plane.portals: a group with endpoints needs server_name".into(),
                );
            }
            let name = name.to_ascii_lowercase();
            if names.contains(&name) {
                return Err(format!(
                    "control_plane.portals: two groups have the server_name {name}"
                ));
            }
            names.push(name);
        }
        let mut tied: Vec<&String> = Vec::new();
        for url in self.portals.iter().flat_map(|group| &group.endpoints) {
            if !endpoints.contains(url) {
                return Err(format!(
                    "control_plane.portals names {url}, which is not one of control_plane.endpoints"
                ));
            }
            if tied.contains(&url) {
                return Err(format!("control_plane.portals names {url} twice"));
            }
            tied.push(url);
        }
        match endpoints.iter().find(|url| !tied.contains(url)) {
            Some(url) => Err(format!(
                "name {url} under the endpoints of the Portal it belongs to in control_plane.portals"
            )),
            None => Ok(()),
        }
    }

    /// Rejects an ambiguous or unbounded endpoint configuration at load time.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_list()?;
        self.validate_ties()
    }

    fn validate_list(&self) -> Result<(), String> {
        if self.endpoints.is_empty() {
            if self.endpoint.trim().is_empty() {
                return Err("control_plane.endpoint or control_plane.endpoints must be set".into());
            }
            return Ok(());
        }
        if !self.endpoint.is_empty() && self.endpoint != self.endpoints[0] {
            return Err(
                "control_plane.endpoint, when set alongside control_plane.endpoints, must equal its first entry"
                    .into(),
            );
        }
        if self.endpoints.len() > endpoint_pool::MAX_CONTROL_PLANE_ENDPOINTS {
            return Err(format!(
                "control_plane.endpoints lists {} entries; the maximum is {}",
                self.endpoints.len(),
                endpoint_pool::MAX_CONTROL_PLANE_ENDPOINTS
            ));
        }
        for (index, url) in self.endpoints.iter().enumerate() {
            if url.trim().is_empty() {
                return Err(format!("control_plane.endpoints[{index}] is empty"));
            }
            if self.endpoints[..index].contains(url) {
                return Err(format!(
                    "control_plane.endpoints[{index}] duplicates an earlier entry"
                ));
            }
        }
        Ok(())
    }
}

/// ADR-064 Amendment 2: what the Agent may tell one Control Plane endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointScope {
    /// One Portal: everything, as before the amendment.
    Everything,
    /// Only the workloads of leases whose consumer is this account.
    Account([u8; 32]),
    /// No workload: the endpoint belongs to no Portal.
    Nothing,
}

/// Issue #228 Phase A (ADR-044 §8, design §3.5): the Agent's chain access
/// mode. `off` is the default: no offer and no new workload (ADR-044 Amendment
/// 8), while storage, the join and the one-shot commands work; `verify` is Phase A's
/// verified-push mode (slice 2 wires it into the deploy path); `pull` is
/// Phase B (ADR-044 §4, issue #228): verify's checks and confirmations PLUS
/// the finalized-chain watch loop and the fail-closed abandon path
/// (`agent-chain`'s `pull` + `abandon` modules, wired by agent-cli), and --
/// per ADR-044 §5 amending ADR-028 §2 -- the deploy handler drops the
/// Control Plane disconnect gate for new work (the chain is the anchor).
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChainMode {
    #[default]
    Off,
    Verify,
    Pull,
}

/// Which ADR-044 §1-allowed chain source reads finalized state: the default
/// embedded light client (source 1 -- verifies GRANDPA finality itself) or the
/// operator's own full node (source 2 -- fenced to loopback/local sockets in
/// `agent-chain::source_operator`).
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChainSource {
    #[default]
    LightClient,
    OperatorNode,
}

// The expected runtime spec_version/transaction_version are NOT config: they
// are build constants in `agent_chain::verifier` (EXPECTED_SPEC_VERSION /
// EXPECTED_TRANSACTION_VERSION), issue #276 item 1. The Agent decodes fixed
// storage layouts and signs fixed call encodings that are valid for exactly
// one runtime, so the expected versions are part of the build's encoding
// contract -- an operator-editable config field was a defence bypass, not a
// setting. A drift test in agent-chain parses blockchain/runtime/src/lib.rs
// and fails when the constants fall behind the runtime. The lag/staleness
// bounds below STAY configurable: they are operation bounds, not encoding
// contracts.

/// ADR-044 §5's `MaxFinalityLag`: refuse new work while the finalized head
/// is more than this many blocks behind what peers announce (design §4.3,
/// J8: 20 blocks ≈ 1 minute at the testnet's 3 s block time).
pub const DEFAULT_MAX_FINALITY_LAG: u64 = 20;

/// The wall-clock half of ADR-044 §5's gate ("or older than a wall-clock
/// bound"): the finalized head must have advanced within this window. 60 s =
/// `DEFAULT_MAX_FINALITY_LAG` × the testnet's 3 s block time (worker.go:197),
/// the same two-minute-class bound the ADR proposes, corrected for the real
/// block time (design §8 J8).
pub const DEFAULT_MAX_FINALITY_STALE_SECS: u64 = 60;

/// Bounded sub-budget for one whole verification (design §3.4: checks 0–4
/// under one timeout, well inside the handler's 60 s deploy budget).
pub const DEFAULT_VERIFICATION_TIMEOUT_SECS: u64 = 10;

/// ADR-046 §2 (issue #230)'s operational-float threshold: the Agent reports
/// a degraded state when its free balance falls STRICTLY below this many
/// Balance units. 20 = two of the runtime's flat deposits (`SchedulingDeposit`
/// / `EncryptionKeyDeposit`, 10 each) -- the point at which the next
/// deposit-paying action (an encryption-key rotation) or a duty's up-front
/// charge would be refused, i.e. the earliest honest warning line. It sits
/// far below the dev funding script's fee float
/// (`deployments/scripts/fund-dev-providers.sh`'s `FEE_FLOAT` = 100 = 10% of
/// MinProviderStake), so a freshly funded Agent never starts degraded, and
/// far above the existential dust (1), so a reading near zero is still a
/// healthy-vs-degraded distinction, not an underflow. Configurable per
/// ADR-046 §2's "a configured threshold"; like the lag bounds below it is an
/// operational bound, not an encoding contract.
pub const DEFAULT_FLOAT_THRESHOLD: u64 = 20;

/// Issue #228 Phase A chain access settings (design §3.5). Every field is
/// `#[serde(default)]` so configs predating the field load unchanged with
/// `chain_mode = off` behaviour.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ChainSettings {
    /// `off` (default, today's behaviour) / `verify` (Phase A) / `pull`
    /// (Phase B -- ADR-044 §4: the watch + fail-closed abandon on top of
    /// verify's checks; ADR-044 §5: the deploy path's Control Plane
    /// disconnect gate is dropped for new work in this mode).
    #[serde(default)]
    pub chain_mode: ChainMode,
    /// ADR-044 §1 source selection: `light_client` (default) or
    /// `operator_node`.
    #[serde(default)]
    pub source: ChainSource,
    /// `source = light_client`: path to the chain spec JSON (exported from
    /// the node's `local_testnet_chain_spec`, id `openinfra-local`; see
    /// deployments/scripts/export-agent-chain-spec.sh). Loaded and validated
    /// (including ADR-048 §3 boot-node filtering) at config load.
    #[serde(default)]
    pub chain_spec_path: PathBuf,
    /// `source = operator_node`: the operator's own node's JSON-RPC endpoint.
    /// Fenced at config load to loopback or a local socket (ADR-044 §1
    /// source 2's wording -- "over loopback or a local socket"; a remote
    /// endpoint is refused, never dialled). Empty = not configured.
    #[serde(default)]
    pub operator_node_endpoint: String,
    /// `source = operator_node` over `https://`/`wss://`: PEM root(s) used to
    /// verify the operator node's certificate (ADR-048 §2's explicit rustls
    /// configuration -- never library defaults). Empty + a TLS endpoint =
    /// refused fail-closed (no insecure fallback exists).
    #[serde(default)]
    pub operator_node_tls_ca_path: PathBuf,
    // The runtime spec_version/transaction_version this build expects are
    // NOT config fields (issue #276 item 1): they are build constants in
    // `agent_chain::verifier` (EXPECTED_SPEC_VERSION /
    // EXPECTED_TRANSACTION_VERSION), because the fixed decode layouts and
    // call encodings they gate are part of the build's encoding contract.
    // Configs written before this removal may still carry
    // `supported_spec_version`/`supported_transaction_version` keys; they
    // are ignored (serde's default unknown-field behaviour) -- the build
    // constants decide, never the config.
    /// ADR-044 §5's `MaxFinalityLag` in blocks (default 20).
    #[serde(default = "default_max_finality_lag")]
    pub max_finality_lag: u64,
    /// The wall-clock half of the lag gate, seconds (default 60).
    #[serde(default = "default_max_finality_stale_secs")]
    pub max_finality_stale_secs: u64,
    /// ADR-044 Amendment 5 (eclipse rule): the minimum number of distinct
    /// boot peers the light source's chain spec must list (default 2).
    #[serde(default = "default_min_boot_peers")]
    pub min_boot_peers: usize,
    /// ADR-044 Amendment 5: `warn` (default in this release) logs when below
    /// the minimum; `refuse` refuses new deployments until the minimum and a
    /// pin are met. Running workloads are never stopped by either.
    #[serde(default)]
    pub eclipse_enforcement: EclipseEnforcement,
    /// ADR-044 Amendment 5: the sha256 (hex, optionally `0x`-prefixed) of the
    /// chain spec file. A mismatch refuses the source at start; absent means
    /// unpinned, which counts as below the rule.
    #[serde(default)]
    pub chain_spec_sha256: Option<String>,
    /// Bounded sub-budget for one verification, seconds (design §3.4).
    #[serde(default = "default_verification_timeout_secs")]
    pub verification_timeout_secs: u64,
    /// ADR-046 §2 (issue #230): the operational-float threshold -- the
    /// Agent's float monitor (agent-cli) reports a degraded state when its
    /// free balance falls strictly below this many Balance units, instead of
    /// its provider-signed writes failing at validation silently. Default
    /// [`DEFAULT_FLOAT_THRESHOLD`] (20).
    #[serde(default = "default_float_threshold")]
    pub float_threshold: u64,
    /// ADR-045 §4's operator-configured mailboxes (issue #229 slice 2):
    /// base URLs (`http://host[:port]` or `https://host[:port]`) the pull
    /// watcher polls IN ADDITION
    /// to the lease's own on-chain `delivery` locators. Empty (the default)
    /// = poll only the locators the tenant named in `schedule_workload`.
    /// Validated at construction (agent-chain's `SpecDelivery::new`): a
    /// malformed entry is a startup refusal, never a silently-skipped
    /// mailbox. An `https://` entry is verified against `mailbox_ca_files`
    /// alone (ADR-048: TLS 1.3, Ed25519 certificates); an on-chain locator is
    /// `http://` only. The secret-sync pass does not dial `https://` yet.
    #[serde(default)]
    pub mailboxes: Vec<String>,
    /// The PEM certificates that vouch for the `https://` entries of
    /// `mailboxes`: one file for each mailbox, in the same order, or one for
    /// all of them.
    #[serde(default)]
    pub mailbox_ca_files: Vec<PathBuf>,
    /// Issue #300 (ADR-045 §4's "a locator names a public service
    /// endpoint"): the explicit dev/E2E opt-in that lets the lease's
    /// ON-CHAIN delivery locators name NON-PUBLIC addresses (loopback,
    /// RFC 1918, link-local incl. 169.254.169.254, CGNAT, the IPv6
    /// analogues -- the table lives in agent-chain's
    /// `non_public_address_reason`). DEFAULT (false) refuses them: the
    /// Agent resolves each on-chain locator once, refuses it when any
    /// answer is non-public, and dials the checked IP (the DNS-rebinding
    /// defence). Operator-configured mailboxes (`mailboxes` above) are
    /// always exempt. **DANGEROUS -- dev/E2E stacks only**: the Compose
    /// dev stack's mailbox is a loopback/container address, so a local
    /// stack sets this to true; NEVER set it in production -- a non-public
    /// locator then becomes dialable by whoever writes the on-chain
    /// `delivery` argument (the Agent's own metadata services, LAN
    /// services and docker-socket-proxy are the classic targets).
    #[serde(default)]
    pub allow_non_public_locators_dev: bool,
    /// The Agent's X-Wing encryption-key seed file (ADR-045 §3, issue #229
    /// slice 2): the 32-byte decapsulation seed whose public half is
    /// published on chain through `set_encryption_key` and to which tenants
    /// seal workload-spec envelopes. Default `encryption.key` -- next to
    /// `identity.key` in the Agent's working directory. Generated once on
    /// first start in a chain mode; a present file of the wrong length is a
    /// loud refusal (never an overwrite -- an accidental truncation must not
    /// silently rotate the key and orphan every sealed envelope).
    #[serde(default = "default_encryption_key_path")]
    pub encryption_key_path: PathBuf,
    /// ADR-044 Amendment 1 rule 2: the bond amount the Agent places with its
    /// OWN key through `pallet-provider-registry::bond_stake` (the
    /// ADR-036 §1 collateral that gates `Verified -> Active`). `None`
    /// (the default) = the runtime's `MinProviderStake` -- resolved to
    /// `agent_chain::bond::MIN_PROVIDER_STAKE` at use, the one place the
    /// constant lives (with its drift guard), because this crate cannot
    /// depend on agent-chain. Any value set here MUST be at least
    /// `MinProviderStake`: a lower configured amount is a startup refusal
    /// (Amendment 1 required test 4), never a silently-clamped bond. The
    /// Agent never bonds more than this and never tops up on its own beyond
    /// reaching `MinProviderStake` (Amendment 1 rule 2).
    #[serde(default)]
    pub bond_amount: Option<u64>,
    /// ADR-046 §2's operational float the bond rule requires ON TOP of the
    /// bond amount (Amendment 1 rule 2's third condition: free balance >=
    /// bond amount + fee float; rule 6: `bond_stake` is not a duty, so it
    /// pays its fee like any signed call). The runtime is feeless until
    /// #230 wires `pallet-transaction-payment` (ADR-046 §7), so today this
    /// is a forward-looking guard; default 100 = 10% of MinProviderStake,
    /// the same fraction `deployments/scripts/fund-dev-providers.sh`'s
    /// `FEE_FLOAT` uses (the join-time Control Plane float was removed by
    /// the owner's 2026-12-09 B2 decision -- rule 5: the Control Plane
    /// never funds a provider). Re-evaluate when #230 sets the fee
    /// parameters. NOTE: PR #298 adds `float_threshold` (agent-cli's float
    /// monitor) -- the same ADR-046 §2 concept applied to duty submissions;
    /// the two fields stay deliberately separate (one is the bond
    /// precondition's float, the other the degraded-report line) and
    /// unifying the reporting after #298 merges is the named follow-up.
    #[serde(default = "default_bond_fee_float")]
    pub bond_fee_float: u64,
    /// ADR-029 Amendment 1: the fee budget of the Agent's `release_payout`
    /// calls, which pay this provider's held escrow charges once their hold
    /// ends: at most this many calls per 28 800 finalized blocks (one day),
    /// each costing a few base units. `0` disables the calls; anyone may
    /// still submit them. Active in `chain_mode = verify|pull` only, like the
    /// Agent's other provider-signed writes.
    #[serde(default = "default_payout_release_daily_limit")]
    pub payout_release_daily_limit: u32,
    /// What this provider asks before it starts a tenant's workload. Absent
    /// (the default) starts any lease, funded or not. Present, the Agent
    /// reads the lease's escrow and starts only on terms at least these.
    /// Needs `chain_mode = verify|pull`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment: Option<PaymentSettings>,
    /// The owner's rule for a tenant whose money ran out (ADR-029 Amendment
    /// 2): a workload whose escrow can pay nothing more is warned about, then
    /// stopped this long after, and is not started again. A lease with no
    /// escrow is not concerned. `0` never stops one. `chain_mode =
    /// verify|pull` only.
    #[serde(default = "default_exhausted_stop_secs")]
    pub exhausted_stop_secs: u64,
    /// Workloads of another chain are stopped without asking the operator
    /// first (`agent-cli confirm-chain`). For test stacks whose chain starts
    /// over: with a wrong chain spec it stops every running workload.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stop_other_chain_workloads: bool,
    /// ADR-029 Amendment 1: how long the Agent leaves the escrow of a stopped,
    /// failed or lost workload open before it closes it itself. A failed or
    /// lost workload is removed for good at that point, so this is also how
    /// long it can still be retried.
    #[serde(default = "default_close_escrow_wait_secs")]
    pub close_escrow_wait_secs: u64,
    /// ADR-029 Amendment 2: how often the Agent sends a partial statement
    /// (`stream_settle`) for each running lease, one hour by default. It pays
    /// one fee each time and collects what was measured so far. `0` sends none.
    #[serde(default = "default_partial_statement_secs")]
    pub partial_statement_secs: u64,
    /// A partial statement that would collect less than this is not sent. Keep
    /// it above the fee of the call.
    #[serde(default = "default_partial_statement_min_charge")]
    pub partial_statement_min_charge: u64,
}

fn default_exhausted_stop_secs() -> u64 {
    3_600
}

/// The provider's minimum terms (`[chain.payment]`). Prices are in the unit of
/// the escrow's price schedule; a minimum left out is zero.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PaymentSettings {
    #[serde(default)]
    pub min_price_cpu_core_second: u64,
    #[serde(default)]
    pub min_price_ram_mb_second: u64,
    #[serde(default)]
    pub min_price_storage_gb_second: u64,
    #[serde(default)]
    pub min_price_network_mb: u64,
    /// The escrow must still cover this long at the lease's full limits.
    #[serde(default = "default_min_funded_secs")]
    pub min_funded_secs: u64,
    /// The metering schema the escrow must name.
    #[serde(default = "default_accepted_schema_version")]
    pub metering_schema_version: u16,
}

fn default_min_funded_secs() -> u64 {
    3_600
}

fn default_accepted_schema_version() -> u16 {
    1
}

fn default_payout_release_daily_limit() -> u32 {
    20
}

fn default_close_escrow_wait_secs() -> u64 {
    3600
}

fn default_partial_statement_secs() -> u64 {
    3600
}

fn default_partial_statement_min_charge() -> u64 {
    10
}

fn default_encryption_key_path() -> PathBuf {
    PathBuf::from("encryption.key")
}

/// ADR-044 Amendment 1 rule 2's fee float default: 100 = 10% of
/// MinProviderStake (1_000), the same fraction
/// `deployments/scripts/fund-dev-providers.sh`'s `FEE_FLOAT` uses. See
/// `ChainSettings::bond_fee_float`.
fn default_bond_fee_float() -> u64 {
    100
}

fn default_max_finality_lag() -> u64 {
    DEFAULT_MAX_FINALITY_LAG
}

fn default_max_finality_stale_secs() -> u64 {
    DEFAULT_MAX_FINALITY_STALE_SECS
}

/// ADR-044 Amendment 5: two distinct boot peers, so one compromised peer
/// cannot be the Agent's only way to the chain.
fn default_min_boot_peers() -> usize {
    2
}

/// ADR-044 Amendment 5: what the Agent does while below the eclipse rule.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum EclipseEnforcement {
    /// Log loudly and keep taking new work (this release's default).
    #[default]
    Warn,
    /// Refuse new deployments on both paths until the rule is met.
    Refuse,
}

fn default_verification_timeout_secs() -> u64 {
    DEFAULT_VERIFICATION_TIMEOUT_SECS
}

fn default_float_threshold() -> u64 {
    DEFAULT_FLOAT_THRESHOLD
}

impl ChainSettings {
    /// What `mailbox_ca_files` hold, in order.
    pub fn mailbox_ca_bundles(&self) -> std::io::Result<Vec<Vec<u8>>> {
        self.mailbox_ca_files
            .iter()
            .map(|path| {
                std::fs::read(path).map_err(|error| {
                    let what = format!("chain.mailbox_ca_files {}: {error}", path.display());
                    std::io::Error::new(error.kind(), what)
                })
            })
            .collect()
    }
}

impl Default for ChainSettings {
    fn default() -> Self {
        Self {
            chain_mode: ChainMode::default(),
            source: ChainSource::default(),
            chain_spec_path: PathBuf::new(),
            operator_node_endpoint: String::new(),
            operator_node_tls_ca_path: PathBuf::new(),
            max_finality_lag: default_max_finality_lag(),
            max_finality_stale_secs: default_max_finality_stale_secs(),
            min_boot_peers: default_min_boot_peers(),
            eclipse_enforcement: EclipseEnforcement::default(),
            chain_spec_sha256: None,
            verification_timeout_secs: default_verification_timeout_secs(),
            float_threshold: default_float_threshold(),
            mailboxes: Vec::new(),
            mailbox_ca_files: Vec::new(),
            allow_non_public_locators_dev: false,
            encryption_key_path: default_encryption_key_path(),
            bond_amount: None,
            bond_fee_float: default_bond_fee_float(),
            payout_release_daily_limit: default_payout_release_daily_limit(),
            payment: None,
            exhausted_stop_secs: default_exhausted_stop_secs(),
            stop_other_chain_workloads: false,
            close_escrow_wait_secs: default_close_escrow_wait_secs(),
            partial_statement_secs: default_partial_statement_secs(),
            partial_statement_min_charge: default_partial_statement_min_charge(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ExecutorSettings {
    pub state_path: PathBuf,
    pub max_workloads: usize,
    pub max_cpu_cores: f32,
    pub max_memory_mb: i64,
    pub pids_limit: i64,
    /// ADR-025 §3: policy ceiling on a workload's declared egress_mbps,
    /// the same defense-in-depth role max_cpu_cores/max_memory_mb already
    /// play against a buggy or compromised scheduler sending an
    /// unreasonable reservation -- without this, egress_mbps was the only
    /// one of the four quotas with no local check before being handed to
    /// `tc`.
    pub max_egress_mbps: i32,
    /// The outgoing limit a workload gets when its order declares none (0). It is the
    /// provider's own rule, so no order is left without one: an order with no declared limit
    /// is held to this, not to no limit at all. Must be above 0; `max_egress_mbps` caps it.
    /// Read it through [`ExecutorSettings::egress_limit`].
    #[serde(default = "default_egress_mbps")]
    pub default_egress_mbps: i32,
    /// ADR-051 §3/§5: the host directory under which each workload's secrets
    /// are written (one `<workload_id>/` subdirectory each) and bind-mounted
    /// read-only into its container. It MUST be on a memory-backed filesystem
    /// (tmpfs or ramfs): the Agent refuses to write a secret anywhere else. It
    /// is a path as the Docker daemon sees it (the bind mount's source), so an
    /// Agent running in a container needs the same host path mounted into it.
    #[serde(default = "default_secrets_dir")]
    pub secrets_dir: PathBuf,
    /// ADR-079: the image (pinned by digest) the Agent runs to check that
    /// the host enforces the workload network policy. It needs `sh`, `ip`,
    /// `awk`, `dd` and busybox `nc` with `-v`.
    #[serde(default = "default_isolation_probe_image")]
    pub isolation_probe_image: String,
    /// ADR-079 §4: the most a workload container may write to its own
    /// filesystem, MB.
    #[serde(default = "default_max_disk_mb")]
    pub max_container_disk_mb: i64,
    /// ADR-079 §4: the size of each volume the Agent creates, MB.
    #[serde(default = "default_max_disk_mb")]
    pub max_volume_disk_mb: i64,
    /// The most volumes one deployment may name.
    #[serde(default = "default_max_volumes_per_deployment")]
    pub max_volumes_per_deployment: usize,
    /// The most volumes one consumer account may keep on this Agent. An
    /// existing volume is still mounted when the account holds more.
    #[serde(default = "default_max_volumes_per_account")]
    pub max_volumes_per_account: usize,
    /// ADR-079 §5: **development only.** Runs workloads on a host that
    /// cannot enforce a disk quota. `agent-cli` clears it unless every
    /// Control Plane endpoint is a loopback or private address.
    #[serde(default)]
    pub allow_unenforced_disk_quota_dev: bool,
    /// ADR-079: gives the workloads of one verified tenant a network of
    /// their own, on which they reach each other. Off by default: every
    /// workload is then isolated from every other.
    #[serde(default)]
    pub tenant_networks: bool,
    /// ADR-079: accounts (32-byte hex) whose workloads never get a tenant
    /// network, typically those that submit for several people. Must be
    /// present, even empty, when `tenant_networks` is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_network_denied_accounts: Option<Vec<String>>,
    /// ADR-033 §6/§7: the VM-workload ceiling, independent of
    /// `max_workloads` -- VMs carry meaningfully heavier per-instance
    /// overhead (a full guest kernel and its own memory footprint before
    /// any workload runs inside it) than a shared-kernel container, so
    /// reusing `max_workloads` for both would misrepresent real host
    /// capacity, per the ADR's own reasoning. **Defaults to 0**: VM
    /// workloads are disabled unless an operator explicitly configures a
    /// nonzero value, matching the ADR's "off by default even on
    /// KVM-capable hardware" rollout posture (§7) -- a 0 here must cause
    /// every VM deploy attempt to be rejected explicitly, never silently
    /// ignored (see `VmExecutor::deploy`).
    #[serde(default)]
    pub max_vm_workloads: usize,
    /// ADR-054 §5: whether this Agent may hand GPUs to containers. Off unless
    /// an operator turns it on; while off, a request for a GPU is refused.
    #[serde(default)]
    pub gpu_passthrough: bool,
    /// Policy ceiling on a VM workload's declared vcpu count, the same
    /// defense-in-depth role `max_cpu_cores` plays for Docker workloads.
    #[serde(default = "default_max_vm_vcpus")]
    pub max_vm_vcpus: u32,
    /// Policy ceiling on a VM workload's declared memory, MB -- the
    /// VM-side equivalent of `max_memory_mb`.
    #[serde(default = "default_max_vm_memory_mb")]
    pub max_vm_memory_mb: i64,
    /// ADR-033 §4: where fetched, digest-verified qcow2 images are cached
    /// content-addressed (keyed by their pinned SHA-256 digest) so a
    /// repeated deploy of the same digest never re-fetches -- the VM
    /// analog of `state_path`'s durable-local-storage convention.
    #[serde(default = "default_vm_image_cache_dir")]
    pub vm_image_cache_dir: PathBuf,
    /// The `cloud-hypervisor` binary this Agent spawns per VM (ADR-033
    /// §2: a subprocess per VM, driven over its local Unix-socket API --
    /// no libvirt, no shared daemon). A bare command name resolves via
    /// `PATH`, matching how `tc`/`SystemCommandRunner` are already
    /// invoked without a hardcoded absolute path.
    #[serde(default = "default_cloud_hypervisor_binary")]
    pub cloud_hypervisor_binary: PathBuf,
    /// Directory holding each running VM's Cloud Hypervisor API Unix
    /// socket -- one file per VM, named after its workload_id.
    #[serde(default = "default_vm_sockets_dir")]
    pub vm_sockets_dir: PathBuf,
    /// the largest virtual disk a VM may have, in bytes. Each VM is reserved this
    /// much against the free disk before its image is fetched, since a running copy can
    /// grow up to its virtual size. Default 20 GiB; the VM executor refuses a value above
    /// its own hard ceiling.
    #[serde(default = "default_vm_disk_limit_bytes")]
    pub vm_disk_limit_bytes: u64,
    /// ADR-079 amendment 1: the subnet the VMs' /30s are cut from, one per slot. No
    /// default: the VM backend refuses to start without it.
    #[serde(default)]
    pub vm_subnet: Option<String>,
    /// ADR-033 §7 / issue #168 point 4: the operator's explicit opt-in to
    /// running the VM execution backend at all, distinct from
    /// `max_vm_workloads`. The ADR is explicit that hardware capability
    /// (`agent-inventory`'s KVM probe) and operator consent are two
    /// separate gates: a KVM-capable host must not run VM workloads
    /// merely because the hardware happens to support it -- running a
    /// second execution model has real operational cost (VMM process
    /// management, qcow2 image storage, additional attack surface) an
    /// operator should consciously accept. Defaults to `false`; even a
    /// nonzero `max_vm_workloads` configured while this is `false` must
    /// not enable VM deploys (see agent-cli's wiring, which only
    /// constructs a `VmExecutor` at all when this is `true`).
    #[serde(default)]
    pub vm_enabled: bool,
    /// ADR-033 §6: resolves via `PATH`, matching `cloud_hypervisor_binary`
    /// and `SystemCommandRunner`'s own convention. See
    /// `agent_executor::vm::cloud_hypervisor::VmmSecurityPolicy`.
    #[serde(default = "default_setpriv_binary")]
    pub setpriv_binary: PathBuf,
    /// ADR-079 amendment 1 (per-VM ids): the numeric uid and gid range the VMs run as,
    /// written `START-END`. Slot N runs as START+N (uid and gid). Reserved by the operator
    /// for the VMs alone: no default, the VM backend refuses to start without it, and the
    /// range must not overlap an existing user, group, or subordinate range.
    #[serde(default)]
    pub vm_id_range: Option<String>,
    /// The firmware every VM boots (hypervisor-fw or CLOUDHV.fd). No default: the VM backend
    /// refuses to start unless the operator names a file that exists.
    #[serde(default)]
    pub vm_firmware: Option<PathBuf>,
    /// write the guest's serial console to `api.serial.log` in its folder. Off by default:
    /// the file has no size limit. The Agent-path proof turns it on.
    #[serde(default)]
    pub vm_serial_log: bool,
    /// A PEM file of extra trust roots for the VM image client only, such as a provider's own
    /// image mirror. None by default: the image client trusts the built-in roots alone. The file
    /// must be a plain file, owned by root or by the Agent's user and not writable by others, in a
    /// folder that root owns up to `/`. The mirror must have a public address: the rule against the
    /// host's own networks stays. The ADR-048 §2 rule (Ed25519) still applies to every chain.
    #[serde(default)]
    pub vm_image_trust_root: Option<PathBuf>,
    /// The supplementary group granting `/dev/kvm` access (conventionally
    /// `kvm` on most distributions' udev rules).
    #[serde(default = "default_vmm_kvm_group")]
    pub vmm_kvm_group: String,
}

fn default_max_vm_vcpus() -> u32 {
    8
}

fn default_max_vm_memory_mb() -> i64 {
    16_384
}

fn default_vm_image_cache_dir() -> PathBuf {
    PathBuf::from(".openinfra-state/vm-images")
}

fn default_cloud_hypervisor_binary() -> PathBuf {
    PathBuf::from("cloud-hypervisor")
}

fn default_vm_sockets_dir() -> PathBuf {
    // outside the Agent's state directory, which is root-only, so the VMM account can
    // reach its own folder.
    PathBuf::from("/var/lib/openinfra-vm")
}

fn default_vm_disk_limit_bytes() -> u64 {
    20 * 1024 * 1024 * 1024
}

fn default_setpriv_binary() -> PathBuf {
    PathBuf::from("setpriv")
}

fn default_max_disk_mb() -> i64 {
    10 * 1024
}

fn default_max_volumes_per_deployment() -> usize {
    8
}

fn default_max_volumes_per_account() -> usize {
    16
}

/// busybox 1.37.0 (musl), the multi-platform index digest.
pub fn default_isolation_probe_image() -> String {
    "busybox@sha256:5cec3fc171c87218698e85a52af7087de727372aae264a787b8112901a5b0092".to_string()
}

fn default_secrets_dir() -> PathBuf {
    PathBuf::from("/run/openinfra/secrets")
}

fn default_vmm_kvm_group() -> String {
    "kvm".to_string()
}

/// The default outgoing limit of a workload that declares none, in megabits per second.
fn default_egress_mbps() -> i32 {
    100
}

impl ExecutorSettings {
    /// The outgoing limit, in megabits per second, of an order that declares `declared`: that
    /// value, or the provider's default when it declares none (0). A provider whose maximum is
    /// below the default is held to its maximum.
    pub fn egress_limit(&self, declared: i32) -> i32 {
        if declared == 0 {
            self.default_egress_mbps.min(self.max_egress_mbps)
        } else {
            declared
        }
    }
}

impl Default for ExecutorSettings {
    fn default() -> Self {
        Self {
            state_path: PathBuf::from(".openinfra-state"),
            max_workloads: 8,
            max_cpu_cores: 8.0,
            max_memory_mb: 16_384,
            pids_limit: 128,
            max_egress_mbps: 10_000,
            default_egress_mbps: default_egress_mbps(),
            secrets_dir: default_secrets_dir(),
            isolation_probe_image: default_isolation_probe_image(),
            max_container_disk_mb: default_max_disk_mb(),
            max_volume_disk_mb: default_max_disk_mb(),
            max_volumes_per_deployment: default_max_volumes_per_deployment(),
            max_volumes_per_account: default_max_volumes_per_account(),
            allow_unenforced_disk_quota_dev: false,
            tenant_networks: false,
            tenant_network_denied_accounts: None,
            // ADR-033 §7: VM support is off by default, full stop --
            // even on hardware that would otherwise pass the KVM probe.
            max_vm_workloads: 0,
            gpu_passthrough: false,
            max_vm_vcpus: default_max_vm_vcpus(),
            max_vm_memory_mb: default_max_vm_memory_mb(),
            vm_image_cache_dir: default_vm_image_cache_dir(),
            cloud_hypervisor_binary: default_cloud_hypervisor_binary(),
            vm_sockets_dir: default_vm_sockets_dir(),
            vm_disk_limit_bytes: default_vm_disk_limit_bytes(),
            vm_subnet: None,
            // ADR-033 §7: off by default even on KVM-capable hardware --
            // see this field's own doc comment.
            vm_enabled: false,
            setpriv_binary: default_setpriv_binary(),
            vm_id_range: None,
            vm_firmware: None,
            vm_serial_log: false,
            vm_image_trust_root: None,
            vmm_kvm_group: default_vmm_kvm_group(),
        }
    }
}

/// Tenant observation (ADR-053 Amendment 4). Off by default.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ObservationSettings {
    /// Set only once a store backend is built into the Agent. Until then, startup
    /// refuses `enabled = true` rather than run without an observation store.
    pub enabled: bool,
    /// Records the queue holds per stream. A full queue drops and declares the record.
    pub queue_capacity: usize,
    /// Records per sealed batch.
    pub batch_records: usize,
    /// Milliseconds before a partly filled batch is written anyway.
    pub flush_interval_ms: u64,
}

impl Default for ObservationSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_capacity: 1024,
            batch_records: 64,
            flush_interval_ms: 1000,
        }
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            agent: AgentSettings {
                id: None,
                protocol_version: "1".to_string(),
                agent_version: "0.1.0".to_string(),
                listen_address: default_listen_address(),
                advertised_endpoint: String::new(),
                lease_records: false,
                bandwidth_ingress_mbps: 0,
                bandwidth_egress_mbps: 0,
                zone: String::new(),
                provider_snapshot_interval: default_provider_snapshot_interval(),
                provider_snapshot_emission: false,
            },
            security: SecuritySettings {
                key_path: PathBuf::from("identity.key"),
            },
            control_plane: ControlPlaneSettings {
                endpoint: "https://127.0.0.1:50051".to_string(),
                endpoints: Vec::new(),
                portal_keys: Vec::new(),
                portal_keys_file: None,
                portals: Vec::new(),
            },
            executor: ExecutorSettings::default(),
            chain: ChainSettings::default(),
            observation: ObservationSettings::default(),
            storage: StorageSettings::default(),
            tenant_callers: TenantCallersSettings::default(),
            functions: FunctionsSettings::default(),
            tenant_listener: TenantListenerSettings::default(),
            secret_sync: SecretSyncSettings::default(),
            mesh: MeshSettings::default(),
        }
    }
}

fn default_listen_address() -> String {
    "127.0.0.1:50052".to_string()
}

#[cfg(test)]
mod function_listener_tests {
    use super::*;

    fn on(max_delivered: u32, max_mb: u64) -> FunctionsSettings {
        FunctionsSettings {
            enabled: true,
            reserved: vec![],
            max_delivered,
            max_delivered_memory_mb: max_mb,
        }
    }

    #[test]
    fn functions_are_refused_on_the_tenant_listener_until_the_image_is_tied() {
        assert!(validate_functions_on_listener(&on(4, 512), true, false).is_err());
        assert!(validate_functions_on_listener(&on(4, 512), false, false).is_ok());
    }

    #[test]
    fn the_tenant_listener_block_is_lifted_only_when_the_tie_is_active() {
        assert!(validate_functions_on_listener(&on(4, 512), true, true).is_ok());
        let mut disabled = on(4, 512);
        disabled.enabled = false;
        assert!(validate_functions_on_listener(&disabled, true, false).is_ok());
    }

    #[test]
    fn a_single_delivery_cap_is_a_start_error() {
        assert!(validate_functions(&on(4, 0)).is_err());
        assert!(validate_functions(&on(0, 512)).is_err());
        assert!(validate_functions(&on(4, 512)).is_ok());
    }
}

#[cfg(test)]
mod control_plane_settings_tests {
    use super::ControlPlaneSettings;

    fn settings(endpoint: &str, endpoints: &[&str]) -> ControlPlaneSettings {
        ControlPlaneSettings {
            endpoint: endpoint.to_string(),
            endpoints: endpoints.iter().map(|e| e.to_string()).collect(),
            portal_keys: Vec::new(),
            portal_keys_file: None,
            portals: Vec::new(),
        }
    }

    #[test]
    fn single_endpoint_config_is_a_one_item_list() {
        let s = settings("https://cp-a:50051", &[]);
        assert_eq!(s.endpoint_list(), vec!["https://cp-a:50051".to_string()]);
        assert!(s.validate().is_ok());
    }

    #[test]
    fn endpoints_list_keeps_its_order_and_wins() {
        let s = settings(
            "https://cp-a:50051",
            &["https://cp-a:50051", "https://cp-b:50051"],
        );
        assert_eq!(
            s.endpoint_list(),
            vec![
                "https://cp-a:50051".to_string(),
                "https://cp-b:50051".to_string()
            ]
        );
        assert!(s.validate().is_ok());
        assert!(settings("", &["https://cp-b:50051"]).validate().is_ok());
    }

    #[test]
    fn empty_configuration_is_rejected() {
        assert!(settings("", &[]).validate().is_err());
        assert!(settings("  ", &[]).validate().is_err());
    }

    #[test]
    fn endpoint_disagreeing_with_list_head_is_rejected() {
        assert!(settings("https://cp-x:50051", &["https://cp-a:50051"])
            .validate()
            .is_err());
    }

    #[test]
    fn duplicates_and_blank_entries_are_rejected() {
        assert!(settings("", &["https://cp-a:50051", "https://cp-a:50051"])
            .validate()
            .is_err());
        assert!(settings("", &["https://cp-a:50051", " "])
            .validate()
            .is_err());
    }

    #[test]
    fn with_portals_each_endpoint_belongs_to_one() {
        use super::{portal_keys::PortalGroup, EndpointScope};
        let (a, b) = ("https://cp-a:50051", "https://cp-b:50051");
        let group = |account: u8, endpoints: &[&str]| PortalGroup {
            account: hex::encode([account; 32]),
            keys: vec![hex::encode([account + 10; 32])],
            endpoints: endpoints.iter().map(|url| url.to_string()).collect(),
            server_name: Some(format!("cp-{account}")),
            ca_file: None,
        };
        let mut s = settings("", &[a, b]);
        assert_eq!(s.endpoint_scope(a), EndpointScope::Everything);

        s.portals = vec![group(1, &[a]), group(2, &[b])];
        assert!(s.validate().is_ok());
        assert_eq!(s.endpoint_scope(a), EndpointScope::Account([1; 32]));
        assert_eq!(s.endpoint_scope(b), EndpointScope::Account([2; 32]));
        assert_eq!(s.endpoint_scope("https://x:1"), EndpointScope::Nothing);

        assert_eq!(s.portal_trust(a), Some(("cp-1", None)));
        assert_eq!(s.portal_trust(b), Some(("cp-2", None)));
        assert_eq!(s.portal_trust("https://x:1"), None);

        // Each group with endpoints has a server name of its own.
        let mut unnamed = group(2, &[b]);
        unnamed.server_name = None;
        let mut same = group(2, &[b]);
        same.server_name = Some("CP-1".to_string());
        for second in [unnamed, same] {
            s.portals = vec![group(1, &[a]), second];
            assert!(s.validate().is_err(), "{:?}", s.portals);
        }

        // A Portal the Agent never contacts names no endpoint.
        s.portals = vec![group(1, &[a, b]), group(2, &[])];
        assert!(s.validate().is_ok());

        for portals in [
            vec![group(1, &[a]), group(2, &[])],
            vec![group(1, &[a]), group(2, &[a, b])],
            vec![group(1, &[a, a, b])],
            vec![group(1, &[a, b, "https://x:1"])],
        ] {
            s.portals = portals;
            assert!(s.validate().is_err(), "{:?}", s.portals);
        }
    }

    #[test]
    fn each_contacted_portal_sees_its_own_settings() {
        use super::portal_keys::PortalGroup;
        let (a, b) = ("https://cp-a:50051", "https://cp-b:50051");
        let group = |account: u8, endpoints: &[&str]| PortalGroup {
            account: hex::encode([account; 32]),
            keys: vec![hex::encode([account + 10; 32])],
            endpoints: endpoints.iter().map(|url| url.to_string()).collect(),
            server_name: Some(format!("cp-{account}")),
            ca_file: None,
        };
        let mut s = settings("", &[a, b]);
        assert_eq!(s.contacted_portals(), vec![None]);
        assert_eq!(s.for_portal(None).endpoint_list(), s.endpoint_list());
        assert_eq!(s.sole_portal(), None);

        s.portals = vec![group(1, &[a]), group(2, &[b]), group(3, &[])];
        assert_eq!(s.contacted_portals(), vec![Some([1; 32]), Some([2; 32])]);
        let second = s.for_portal(Some([2; 32]));
        assert!(second.validate().is_ok());
        assert_eq!(second.endpoint_list(), vec![b.to_string()]);
        assert_eq!(second.sole_portal(), Some([2; 32]));
        assert_eq!(second.portal_trust(b), Some(("cp-2", None)));
        assert_eq!(second.portal_trust(a), None);
    }

    #[test]
    fn list_length_is_bounded() {
        let urls: Vec<String> = (0..9).map(|i| format!("https://cp{i}:50051")).collect();
        let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        assert!(settings("", &refs).validate().is_err());
    }

    #[test]
    fn old_config_without_endpoints_field_still_loads() {
        let s: ControlPlaneSettings =
            serde_yaml::from_str("endpoint: https://cp-a:50051\n").expect("parse");
        assert!(s.endpoints.is_empty());
        assert!(s.validate().is_ok());
        let s: ControlPlaneSettings =
            serde_yaml::from_str("endpoints:\n  - https://cp-a:50051\n  - https://cp-b:50051\n")
                .expect("parse");
        assert_eq!(s.endpoint_list().len(), 2);
    }
}

#[cfg(test)]
mod functions_settings_tests {
    use super::*;

    fn one(image: &str, memory_mb: u32) -> FunctionsSettings {
        FunctionsSettings {
            enabled: true,
            reserved: vec![ReservedFunctionSettings {
                lease_id: 1,
                image: image.to_string(),
                memory_mb,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn off_is_always_valid() {
        assert_eq!(validate_functions(&FunctionsSettings::default()), Ok(()));
    }

    #[test]
    fn a_digest_pinned_image_within_the_cap_is_valid() {
        let ok = one("registry.example/fn@sha256:abc", 512);
        assert_eq!(validate_functions(&ok), Ok(()));
    }

    #[test]
    fn a_tag_only_image_is_refused() {
        assert!(validate_functions(&one("registry.example/fn:latest", 128)).is_err());
    }

    #[test]
    fn memory_over_the_cap_is_refused() {
        assert!(validate_functions(&one("x@sha256:abc", invocation::MAX_MEMORY_MB + 1)).is_err());
    }

    #[test]
    fn enabled_with_no_function_is_refused() {
        let empty = FunctionsSettings {
            enabled: true,
            reserved: vec![],
            ..Default::default()
        };
        assert!(validate_functions(&empty).is_err());
    }
}

#[cfg(test)]
mod function_config_tests {
    use super::*;

    fn pinned() -> String {
        format!("registry.example/fn@sha256:{}", "a".repeat(64))
    }

    /// Delivered functions need caps: with no static lease and no cap the Agent does
    /// not start. A static lease keeps working without caps.
    #[test]
    fn an_uncapped_delivery_only_config_does_not_start() {
        let uncapped = FunctionsSettings {
            enabled: true,
            ..Default::default()
        };
        let err = validate_functions(&uncapped).expect_err("no caps, no static lease");
        assert!(err.contains("max_delivered"), "{err}");

        let half = FunctionsSettings {
            enabled: true,
            max_delivered: 2,
            ..Default::default()
        };
        assert!(
            validate_functions(&half).is_err(),
            "a count alone is not enough"
        );

        let capped = FunctionsSettings {
            enabled: true,
            max_delivered: 2,
            max_delivered_memory_mb: 1024,
            ..Default::default()
        };
        assert!(validate_functions(&capped).is_ok());

        let static_lease = FunctionsSettings {
            enabled: true,
            reserved: vec![ReservedFunctionSettings {
                lease_id: 7,
                image: pinned(),
                memory_mb: 128,
            }],
            ..Default::default()
        };
        assert!(
            validate_functions(&static_lease).is_ok(),
            "static leases keep working"
        );
    }
}

#[cfg(test)]
mod secret_sync_settings_tests {
    use super::*;

    #[test]
    fn the_pass_is_off_by_default_and_the_interval_has_a_floor() {
        let settings = SecretSyncSettings::default();
        assert!(!settings.enabled);
        assert_eq!(settings.effective_interval_secs(), 60);
        let fast = SecretSyncSettings {
            enabled: true,
            interval_secs: 1,
        };
        assert_eq!(
            fast.effective_interval_secs(),
            MIN_SECRET_SYNC_INTERVAL_SECS
        );
    }

    #[test]
    fn a_config_without_the_section_loads_with_the_pass_off() {
        let config: AgentConfig = AgentConfig::default();
        let mut value = serde_yaml::to_value(&config).expect("to yaml");
        value.as_mapping_mut().expect("map").remove("secret_sync");
        let loaded: AgentConfig = serde_yaml::from_value(value).expect("loads");
        assert!(!loaded.secret_sync.enabled);
    }
}
