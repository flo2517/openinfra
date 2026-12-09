pub mod disconnect;
pub mod errors;
pub mod identity;
pub mod local_state;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SecuritySettings {
    pub key_path: PathBuf,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ControlPlaneSettings {
    pub endpoint: String,
}

/// Issue #228 Phase A (ADR-044 §8, design §3.5): the Agent's chain access
/// mode. `off` is today's behaviour and the default; `verify` is Phase A's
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

/// The runtime versions this Agent build expects the finalized chain to
/// report (design §3.5's `supported_spec_versions`): the exact-match gate's
/// expected side. They live in CONFIG, never in gate code, so a runtime bump
/// is a config change -- and the gate exists precisely to refuse a chain
/// whose versions drifted from what this build speaks (ADR-044 §1's
/// runtime-compatibility rule, the Control Plane bridge's
/// `supportedSpecVersion` rule extended to the Agent).
///
/// The defaults track `origin/main`'s runtime as of this slice's rebase:
/// spec 10 / transaction 4 (the #264 bump to 7/4 plus the #268/#269/#272
/// bumps that followed it on main). When the runtime moves again, update
/// these defaults AND the deployed config -- the gate refuses anything else
/// until then, which is the point.
pub const DEFAULT_SUPPORTED_SPEC_VERSION: u32 = 10;
pub const DEFAULT_SUPPORTED_TRANSACTION_VERSION: u32 = 4;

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
    /// The runtime spec_version this build expects (exact match; see
    /// [`DEFAULT_SUPPORTED_SPEC_VERSION`]).
    #[serde(default = "default_supported_spec_version")]
    pub supported_spec_version: u32,
    /// The runtime transaction_version this build expects (exact match).
    #[serde(default = "default_supported_transaction_version")]
    pub supported_transaction_version: u32,
    /// ADR-044 §5's `MaxFinalityLag` in blocks (default 20).
    #[serde(default = "default_max_finality_lag")]
    pub max_finality_lag: u64,
    /// The wall-clock half of the lag gate, seconds (default 60).
    #[serde(default = "default_max_finality_stale_secs")]
    pub max_finality_stale_secs: u64,
    /// Bounded sub-budget for one verification, seconds (design §3.4).
    #[serde(default = "default_verification_timeout_secs")]
    pub verification_timeout_secs: u64,
}

fn default_supported_spec_version() -> u32 {
    DEFAULT_SUPPORTED_SPEC_VERSION
}

fn default_supported_transaction_version() -> u32 {
    DEFAULT_SUPPORTED_TRANSACTION_VERSION
}

fn default_max_finality_lag() -> u64 {
    DEFAULT_MAX_FINALITY_LAG
}

fn default_max_finality_stale_secs() -> u64 {
    DEFAULT_MAX_FINALITY_STALE_SECS
}

fn default_verification_timeout_secs() -> u64 {
    DEFAULT_VERIFICATION_TIMEOUT_SECS
}

impl Default for ChainSettings {
    fn default() -> Self {
        Self {
            chain_mode: ChainMode::default(),
            source: ChainSource::default(),
            chain_spec_path: PathBuf::new(),
            operator_node_endpoint: String::new(),
            operator_node_tls_ca_path: PathBuf::new(),
            supported_spec_version: default_supported_spec_version(),
            supported_transaction_version: default_supported_transaction_version(),
            max_finality_lag: default_max_finality_lag(),
            max_finality_stale_secs: default_max_finality_stale_secs(),
            verification_timeout_secs: default_verification_timeout_secs(),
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
    /// Dedicated unprivileged user/group the VMM process runs as -- never
    /// root, never the Agent's own uid (ADR-033 §6). The operator
    /// provisions this account; the Agent does not create it.
    #[serde(default = "default_vmm_account")]
    pub vmm_user: String,
    #[serde(default = "default_vmm_account")]
    pub vmm_group: String,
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
    PathBuf::from(".openinfra-state/vm-sockets")
}

fn default_setpriv_binary() -> PathBuf {
    PathBuf::from("setpriv")
}

fn default_vmm_account() -> String {
    "openinfra-vmm".to_string()
}

fn default_vmm_kvm_group() -> String {
    "kvm".to_string()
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
            // ADR-033 §7: VM support is off by default, full stop --
            // even on hardware that would otherwise pass the KVM probe.
            max_vm_workloads: 0,
            max_vm_vcpus: default_max_vm_vcpus(),
            max_vm_memory_mb: default_max_vm_memory_mb(),
            vm_image_cache_dir: default_vm_image_cache_dir(),
            cloud_hypervisor_binary: default_cloud_hypervisor_binary(),
            vm_sockets_dir: default_vm_sockets_dir(),
            // ADR-033 §7: off by default even on KVM-capable hardware --
            // see this field's own doc comment.
            vm_enabled: false,
            setpriv_binary: default_setpriv_binary(),
            vmm_user: default_vmm_account(),
            vmm_group: default_vmm_account(),
            vmm_kvm_group: default_vmm_kvm_group(),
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
                bandwidth_ingress_mbps: 0,
                bandwidth_egress_mbps: 0,
                zone: String::new(),
            },
            security: SecuritySettings {
                key_path: PathBuf::from("identity.key"),
            },
            control_plane: ControlPlaneSettings {
                endpoint: "https://127.0.0.1:50051".to_string(),
            },
            executor: ExecutorSettings::default(),
            chain: ChainSettings::default(),
        }
    }
}

fn default_listen_address() -> String {
    "127.0.0.1:50052".to_string()
}
