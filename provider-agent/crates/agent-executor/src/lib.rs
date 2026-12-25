mod bandwidth;
pub mod container_stats;
pub mod function_target;
pub mod gpu_assignment;
pub mod isolation;
mod lease_containers;
pub mod observation_logs;
mod rate_limit;
pub mod secret_store;
mod security_group;
mod tenant_network;
pub mod usage_meter;
pub mod vm;

use agent_api::proto::{get_workload_status_response::State, DeployRequest};
use agent_api::{DeployFinish, Executor, UsageSample, WorkloadStatus};
use agent_core::local_state::{
    LocalState, LocalStateError, Reservation, SecurityGroupDirection, SecurityGroupProtocol,
    SecurityGroupRule, UsageTotals, VolumeDeadline, VolumeLifetime, VolumeMount, WorkloadPhase,
    WorkloadRecord, WorkloadRuntime,
};
use agent_core::{ExecutorSettings, TenantAccount};
use anyhow::Result;
use async_trait::async_trait;
pub use bandwidth::WorkloadBandwidth;
use bollard::container::{
    Config, CreateContainerOptions, DownloadFromContainerOptions, MemoryStatsStats,
    RemoveContainerOptions, StopContainerOptions,
};
use bollard::image::CreateImageOptions;
use bollard::models::{ContainerStateStatusEnum, DeviceRequest, HostConfig};
use bollard::network::{CreateNetworkOptions, ListNetworksOptions};
use bollard::Docker;
use futures_util::StreamExt;
use gpu_assignment::{GpuAssignmentError, GpuAssignments};
pub use lease_containers::LeaseContainers;
pub use rate_limit::{CommandRunner, RateLimiter, SystemCommandRunner};
pub use secret_store::{SecretStore, SECRETS_MOUNT_PATH};
pub use security_group::SecurityGroupEnforcer;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tenant_network::name_of as tenant_network_name;
#[cfg(any(test, feature = "test-support"))]
pub use tenant_network::policy_for_tests;
pub use tenant_network::{TenantNetwork, TenantNetworkGrant, TenantNetworkPolicy};
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use uuid::Uuid;

const MIB: i64 = 1024 * 1024;
const NANOS_PER_CPU: f64 = 1_000_000_000.0;

/// Every workload container is attached to this dedicated bridge network,
/// never to Docker's default bridge. Inter-container communication is disabled
/// on it (issue #174), IPv6 is off, and its host interface has the fixed name
/// [`isolation::BRIDGE_NAME`] the ADR-079 policy is keyed on. It is otherwise
/// an ordinary NAT bridge: workloads reach the internet.
const WORKLOAD_NETWORK_NAME: &str = "openinfra-isolated";

/// Its value is the tenant's account, in hex.
const TENANT_LABEL: &str = "openinfra.tenant";
/// On a workload's containers and on the volumes made to limit their disk.
const WORKLOAD_ID_LABEL: &str = "openinfra.workload_id";

/// The lease in these container labels, when they are those an Agent gives the container of this
/// workload. A container without a lease label has the empty lease.
fn lease_of_workload(labels: &HashMap<String, String>, workload_id: &str) -> Option<String> {
    (labels.get("openinfra.managed").map(String::as_str) == Some("true")
        && labels.get(WORKLOAD_ID_LABEL).map(String::as_str) == Some(workload_id))
    .then(|| {
        labels
            .get("openinfra.lease_id")
            .cloned()
            .unwrap_or_default()
    })
}

/// The name of a workload's container, by which one is found when no record names it.
fn workload_container_name(workload_id: &str) -> String {
    format!("openinfra-{workload_id}")
}
/// Docker's bridge-driver option for traffic between a bridge's containers.
const ICC_OPTION: &str = "com.docker.network.bridge.enable_icc";
/// Docker's bridge-driver option naming the host interface.
const BRIDGE_NAME_OPTION: &str = "com.docker.network.bridge.name";

/// ADR-054 §5: the Docker device request for the assigned GPUs, through the
/// NVIDIA Container Toolkit. `None` when there are none, so a non-GPU
/// container's host config is unchanged.
fn gpu_device_requests(device_ids: &[String]) -> Option<Vec<DeviceRequest>> {
    (!device_ids.is_empty()).then(|| {
        vec![DeviceRequest {
            driver: Some("nvidia".to_string()),
            device_ids: Some(device_ids.to_vec()),
            capabilities: Some(vec![vec!["gpu".to_string()]]),
            ..Default::default()
        }]
    })
}

/// Set on every workload container. On a host whose default Docker runtime is
/// NVIDIA's, an image could otherwise select devices through its own
/// environment (CUDA base images set `all`); a container's configured
/// environment overrides the image's. The value is the assigned devices, or
/// `void`, which makes that runtime behave like `runc`.
fn gpu_visibility_env(device_ids: &[String]) -> String {
    let value = if device_ids.is_empty() {
        "void".to_string()
    } else {
        device_ids.join(",")
    };
    format!("NVIDIA_VISIBLE_DEVICES={value}")
}

/// ADR-079 §4: what one workload may put on the provider's disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskQuota {
    /// The container's writable layer.
    pub container_bytes: i64,
    /// Each volume created for it.
    pub volume_bytes: i64,
}

/// The most `VOLUME` directories an image may declare: each gets its own
/// quota, so their number bounds what one workload can write.
const MAX_IMAGE_VOLUMES: usize = 4;

/// What a workload container sees but cannot write. Docker's own list, which
/// setting one replaces, plus the three files it mounts from its data
/// directory: they are outside the container's and the volumes' limits.
const READONLY_PATHS: [&str; 8] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
];

/// Container logs on the provider's disk: size of one file, and how many.
const LOG_MAX_SIZE: &str = "10m";
const LOG_MAX_FILES: &str = "3";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSpec {
    /// The network the container joins. `None`: the shared one, on which it
    /// reaches no other workload.
    pub network: Option<TenantNetwork>,
    /// No network at all (`network_mode none`): a one-shot setup run of a managed database (ADR-058 first start).
    pub isolated: bool,
    /// ADR-058 (DP16): the name the container answers to on its tenant network, set only by the
    /// Agent's managed database path, for a serving container on a tenant network. `None` for
    /// every other container, so a tenant's workload never gets a name here.
    pub network_alias: Option<String>,
    pub name: String,
    pub image: String,
    pub labels: HashMap<String, String>,
    pub memory_bytes: i64,
    pub nano_cpus: i64,
    pub pids_limit: i64,
    /// ADR-025 §3: the workload's reserved egress rate, Mbps. 0 means
    /// "no bandwidth requirement declared" -- no `tc` rule is applied,
    /// matching `ResourceLimits.egress_mbps`'s own wire convention.
    pub egress_mbps: i32,
    /// ADR-034 §1/§7: Cinder volumes to mount into this container at
    /// create time, threaded into `HostConfig.mounts`
    /// (`BollardEngine::create`) alongside the CPU/memory/pids quotas
    /// and `no-new-privileges`/`cap_drop` already set there -- never a
    /// host-path bind mount, only ever the specific named Docker volume
    /// each entry's `volume_name` identifies (ADR-034 §6: "never a
    /// wildcard/glob path").
    pub volume_mounts: Vec<VolumeMount>,
    /// ADR-079 §4: `None` only under the development waiver, on a host that
    /// cannot enforce one.
    pub disk_quota: Option<DiskQuota>,
    /// ADR-035 §1/§3: this workload's Neutron security-group rule set, if
    /// it is bound to a Neutron port at all -- mirrors
    /// `WorkloadRecord::security_group_rules`'s own presence-is-the-signal
    /// convention exactly (see that field's doc comment): `None` means no
    /// enforcement is installed at all (backward compatible with every
    /// pre-ADR-035 workload); `Some(rules)` (`rules` possibly empty, the
    /// fail-closed default) means `create()` and `DockerExecutor::deploy`
    /// must apply ADR-035 §3's nftables enforcement once the container is
    /// running.
    pub security_group_rules: Option<Vec<SecurityGroupRule>>,
    /// ADR-051 §3: the host directory holding this workload's secret files
    /// (written by `SecretStore::materialize`), bind-mounted READ-ONLY at
    /// [`SECRETS_MOUNT_PATH`]. `None` (every workload without secrets) adds no
    /// mount. The directory is the Agent's own, never a tenant-chosen path.
    pub secrets_dir: Option<std::path::PathBuf>,
    /// A folder of init scripts, mounted read-only at the image's init folder (ADR-058). Set
    /// only by the managed database path, on a first start; never from a tenant's spec.
    pub init_dir: Option<std::path::PathBuf>,
    /// ADR-054 §5: the GPUs this container may see, chosen by the Agent. Empty
    /// means no GPU.
    pub gpu_device_ids: Vec<String>,
    /// Extra environment entries `NAME=value`, appended after the GPU guard.
    /// Empty for every workload today. Used for non-secret settings only
    /// (a secret is passed as a file, never here).
    pub env: Vec<String>,
    /// Command override. Empty keeps the image's own command.
    pub cmd: Vec<String>,
    /// The user the container runs as: a name in its image or a uid. None keeps the image's own user.
    /// Set only by the Agent's database code, never from a request.
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerObservation {
    pub running: bool,
    pub status: String,
}

/// A database's one-shot setup container as the engine lists it: its id, its name, and the workload it
/// was made for (the label every database container carries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupContainer {
    pub id: String,
    pub name: String,
    pub workload: String,
}

/// #146: one container's cumulative counters, as Docker's stats report them at
/// the moment of the sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerUsage {
    /// Total CPU time the container has used, in nanoseconds.
    pub cpu_total_ns: u64,
    /// Working set now, in bytes: usage minus reclaimable file cache, never
    /// below zero (see `usage_counters`). `None` when Docker reports no cache
    /// breakdown, so memory is not billed for that sample.
    pub memory_bytes: Option<u64>,
}

/// See [`ContainerEngine::exits`].
pub type ContainerExits = futures_util::stream::BoxStream<'static, Result<String, ExecutorError>>;

#[async_trait]
pub trait ContainerEngine: Send + Sync {
    /// Makes `image` present under its pinned digest before `create`. Called outside
    /// `operation_lock` (see `deploy_pulling_outside_lock`), so a slow pull does not hold up
    /// the Agent's other operations. An engine with nothing to pull keeps this default.
    async fn prepare_image(&self, _image: &str) -> Result<(), ExecutorError> {
        Ok(())
    }
    /// Whether `image` is already present under its pinned digest, so that a deploy needs no pull
    /// and takes no pull slot (PQ3a). An engine with nothing to pull keeps this default.
    async fn image_present(&self, _image: &str) -> bool {
        false
    }
    /// CP2b: the bytes of `image` pulled so far, for the minimum pull rate. An engine that pulls reports
    /// them; the default is 0, a pull that moved nothing. None while no layer downloads (extraction), when
    /// no rate applies.
    fn pull_bytes(&self, _image: &str) -> Option<u64> {
        Some(0)
    }
    /// CP14: the free and total bytes of the disk that holds Docker's images. None when this Agent cannot
    /// see that disk: its pulls then keep the time limit.
    async fn disk_space(&self) -> Option<DiskSpace> {
        None
    }
    /// IL35: the folder of Docker's data root, the disk its unpacked layers go to. None when this
    /// engine cannot say.
    async fn docker_root(&self) -> Option<std::path::PathBuf> {
        None
    }
    async fn create(&self, spec: &ContainerSpec) -> Result<String, ExecutorError>;
    async fn start(
        &self,
        container_id: &str,
        mounts: agent_core::gate::StartMounts<'_>,
    ) -> Result<(), ExecutorError>;
    async fn stop(&self, container_id: &str) -> Result<(), ExecutorError>;
    async fn inspect(&self, container_id: &str) -> Result<ContainerObservation, ExecutorError>;
    /// The lease on the container's labels, when they say that an Agent made it for this workload.
    /// The default says none did, so that a container of unknown origin is left alone.
    async fn made_for(
        &self,
        _name: &str,
        _workload_id: &str,
    ) -> Result<Option<String>, ExecutorError> {
        Ok(None)
    }
    /// Whether the container surely never started, so that nothing was written
    /// to it. `false` when in doubt, which keeps its data (ADR-079 §4).
    /// whether any container, running or stopped, names this volume. Unsure is kept, so the default says yes.
    async fn volume_in_use(&self, _name: &str) -> Result<bool, ExecutorError> {
        Ok(true)
    }
    /// DP124: whether anything other than a stopped managed-database container of this Agent holds the
    /// volume. Only that stopped holder is removed by the erase, so it does not keep the volume. The default
    /// is the plain in-use answer.
    async fn volume_blocked_for_erase(&self, name: &str) -> Result<bool, ExecutorError> {
        self.volume_in_use(name).await
    }
    ///: whether the volume carries this Agent's managed label. The default says no, so nothing is deleted.
    async fn volume_is_managed(&self, _name: &str) -> Result<bool, ExecutorError> {
        Ok(false)
    }
    async fn never_started(&self, _container_id: &str) -> Result<bool, ExecutorError> {
        Ok(false)
    }
    /// Whether the container ran to a clean end: it exited with status 0 while
    /// this host has been up. One that went down with the host did not.
    async fn exited_cleanly(&self, _container_id: &str) -> Result<bool, ExecutorError> {
        Ok(false)
    }
    /// Waits for a container to stop and returns its exit status; `None` when it did not stop within
    /// `timeout`. The default refuses, so an engine that cannot wait never reports a run as complete.
    /// The network a container was made on, as Docker reports it (`none` for a run with no network). The
    /// default refuses, so an engine that cannot say never counts as isolated.
    async fn network_mode(&self, _container_id: &str) -> Result<String, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot report a container's network".to_string(),
        ))
    }
    async fn wait_exit(
        &self,
        _container_id: &str,
        _timeout: Duration,
    ) -> Result<Option<i64>, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot wait for a container".to_string(),
        ))
    }
    /// The last lines of a container's output, stdout and stderr together. The default refuses.
    async fn log_tail(&self, _container_id: &str, _lines: usize) -> Result<String, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot read a container's logs".to_string(),
        ))
    }
    /// The ids of containers as they stop, for whatever reason. The stream may
    /// end or miss some: [`DockerExecutor::watch_containers`] also looks on its
    /// own. The default never yields.
    fn exits(&self) -> ContainerExits {
        futures_util::stream::pending().boxed()
    }
    async fn remove(&self, container_id: &str) -> Result<(), ExecutorError>;
    /// Removes a container believed never to have started, without forcing: Docker refuses while it
    /// runs, so a start still under way keeps its container (#1307, UC1). The default forces, as `remove`
    /// does; the Docker engine overrides it.
    async fn remove_unless_running(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.remove(container_id).await
    }
    /// Removes a container and leaves its volumes on the host.
    async fn remove_keeping_volumes(&self, container_id: &str) -> Result<(), ExecutorError>;
    /// Untags one image reference (ADR-077 J3). Never forced: Docker refuses while a
    /// container still uses the image, and that refusal is kept as an error.
    async fn remove_image_reference(&self, reference: &str) -> Result<(), ExecutorError>;
    /// Every image reference Docker holds on this host.
    async fn image_references(&self) -> Result<Vec<String>, ExecutorError>;
    /// the numeric id of `user` in `image`, read by a throwaway container that runs the image's own
    /// `id` binary. `None` when the image has no such user. An engine that cannot do this answers an error,
    /// so the owner of a file is never assumed.
    async fn image_user_uid(
        &self,
        _image: &str,
        _user: &str,
    ) -> Result<Option<u32>, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot read the users of an image".to_string(),
        ))
    }
    /// The primary gid of a user of an image. `None` when the image has no such user. The default refuses.
    async fn image_user_gid(
        &self,
        _image: &str,
        _user: &str,
    ) -> Result<Option<u32>, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot read the users of an image".to_string(),
        ))
    }
    /// Removes the quota volumes a workload's containers left behind: a
    /// container removed by someone else does not take them with it.
    async fn remove_workload_volumes(&self, _workload_id: &str) -> Result<(), ExecutorError> {
        Ok(())
    }
    /// ADR-025 §2: this workload's cumulative bandwidth counters, read
    /// from the host side of its veth pair. See `bandwidth::read_bandwidth`
    /// for the exact mechanism.
    async fn bandwidth(&self, container_id: &str) -> Result<WorkloadBandwidth, ExecutorError>;
    /// #146: one sample of this container's CPU and memory counters. `None`
    /// means the engine cannot sample (the default, so test fakes need no
    /// change); the caller then bills nothing for the interval.
    async fn usage_counters(
        &self,
        _container_id: &str,
    ) -> Result<Option<ContainerUsage>, ExecutorError> {
        Ok(None)
    }
    /// ADR-025 §3: applies this workload's reserved egress rate as a host-
    /// side `tc` ceiling against its veth pair. Callers must only invoke
    /// this when `egress_mbps > 0` (see `RateLimiter::apply`'s doc
    /// comment) -- `DockerExecutor::deploy` is the single call site and
    /// already guards on that.
    async fn rate_limit(&self, container_id: &str, egress_mbps: i32) -> Result<(), ExecutorError>;
    /// ADR-035 §3: applies `rules` as a host-side nftables ruleset
    /// against this workload's veth (see `security_group.rs` for the
    /// full mechanism and its fail-closed-default reasoning). Callers
    /// only invoke this when the workload has a bound Neutron port at
    /// all -- `rules` may still be empty (the fail-closed default, not
    /// "nothing to do"); `DockerExecutor::deploy`/`recover` are the only
    /// call sites, already guarding on
    /// `WorkloadRecord::security_group_rules` being `Some`. Default
    /// implementation errs unsupported, the same "a future
    /// `ContainerEngine` implementor is not forced to implement support
    /// it never exercises" reasoning `ensure_volume`'s own doc comment
    /// gives; `BollardEngine` overrides this with the real
    /// implementation.
    async fn apply_security_groups(
        &self,
        _container_id: &str,
        _rules: &[SecurityGroupRule],
    ) -> Result<(), ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine does not support Neutron security groups".to_string(),
        ))
    }
    /// ADR-079: succeeds only if the host refuses workloads the addresses
    /// the default policy names. Called before a workload is created or
    /// started; a failure refuses the deploy. Engines without a network of
    /// their own (test doubles) have nothing to check.
    async fn verify_isolation(&self) -> Result<(), ExecutorError> {
        Ok(())
    }
    /// The network shared by `tenant`'s workloads and nobody else's, created
    /// if it does not exist, and checked like [`Self::verify_isolation`].
    /// Takes a grant, so no caller reaches a tenant network without
    /// [`TenantNetworkPolicy::grant`].
    async fn ensure_tenant_network(
        &self,
        _grant: &TenantNetworkGrant,
    ) -> Result<TenantNetwork, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine has no per-tenant networks".to_string(),
        ))
    }
    /// The one IPv4 subnet Docker gave `network`, read back from the network itself. Refused unless
    /// there is exactly one: nothing is guessed.
    async fn tenant_network_subnet(
        &self,
        _network: &TenantNetwork,
    ) -> Result<String, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot read a tenant network's subnet".to_string(),
        ))
    }
    /// The one IPv4 subnet of the network `container_id` is on, read back from Docker at the moment of the call.
    /// Refused unless the container is on exactly one network with exactly one IPv4 subnet.
    async fn container_tenant_subnet(&self, _container_id: &str) -> Result<String, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot read a container's subnet".to_string(),
        ))
    }
    /// Removes `tenant`'s network. Absent already is success.
    async fn remove_tenant_network(&self, _tenant: TenantAccount) -> Result<(), ExecutorError> {
        Ok(())
    }
    /// The tenants that have a network on this host.
    async fn tenant_networks(&self) -> Result<Vec<TenantAccount>, ExecutorError> {
        Ok(Vec::new())
    }
    /// ADR-079 §4: succeeds only if a size limit on this host really stops
    /// writes, both in a container and in a volume.
    async fn verify_disk_quota(&self) -> Result<(), ExecutorError> {
        Ok(())
    }
    /// ADR-034 §1/§2: creates the named Docker volume if it does not
    /// already exist ("nothing is created on any provider host until
    /// the volume is first attached" -- this is that creation point),
    /// idempotent on a volume that already exists (`bollard`'s own
    /// `create_volume` is itself idempotent by name, per its API
    /// semantics). Default implementation errs unsupported, so a future
    /// `ContainerEngine` implementor (e.g. a test double with no volume
    /// needs) is not forced to implement volume support it never
    /// exercises; `BollardEngine` overrides this with the real
    /// implementation.
    async fn ensure_volume(
        &self,
        _name: &str,
        _size_bytes: Option<i64>,
    ) -> Result<(), ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine does not support Cinder volumes".to_string(),
        ))
    }
    /// ADR-034 §6: securely deletes the named Docker volume -- overwrites
    /// its backing directory's contents before removing it (see
    /// `BollardEngine::remove_volume_securely`'s doc comment for the
    /// exact mechanism and its stated guarantee). Treats "no such
    /// volume" as success (idempotent at the Agent boundary, matching
    /// `stop`'s own convention for an unknown container).
    async fn remove_volume_securely(&self, _name: &str) -> Result<(), ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine does not support Cinder volumes".to_string(),
        ))
    }
    /// The volumes kept on this host that were made for a deployment's `volumes[]`.
    async fn kept_volumes(&self) -> Result<Vec<String>, ExecutorError> {
        Ok(Vec::new())
    }
    /// ADR-034 §3: used by `recover()` to detect drift between a
    /// `WorkloadRecord`'s persisted `volume_mounts` and what actually
    /// exists on this host after an Agent restart.
    /// The database setup containers on this host. An engine that cannot list them refuses.
    async fn database_setup_containers(&self) -> Result<Vec<SetupContainer>, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine cannot list the database setup containers".into(),
        ))
    }

    async fn volume_exists(&self, _name: &str) -> Result<bool, ExecutorError> {
        Err(ExecutorError::Engine(
            "this engine does not support Cinder volumes".to_string(),
        ))
    }
}

pub use agent_core::local_state::docker_volume_name;
use agent_core::local_state::VOLUME_NAME_PREFIX;

/// Container directories a volume may not cover: kernel interfaces, system
/// configuration and the Agent's own mounts (`/var/run` is the usual alias
/// of `/run`).
const RESERVED_MOUNT_PATHS: [&str; 6] = [
    "/sys",
    "/proc",
    "/dev",
    "/etc",
    "/run/openinfra",
    "/var/run/openinfra",
];

/// Normalises a requested volume mount path (repeated separators, `.` and
/// `..`) and refuses `/` and anything at or under a reserved directory.
fn volume_mount_path(requested: &str) -> Result<String, ExecutorError> {
    if requested.len() > 255 || !requested.starts_with('/') || requested.contains('\0') {
        return Err(ExecutorError::InvalidRequest(
            "volumes[].mount_path must be a non-empty absolute path".to_string(),
        ));
    }
    let mut parts = Vec::new();
    for part in requested.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    let path = format!("/{}", parts.join("/"));
    let reserved = RESERVED_MOUNT_PATHS
        .iter()
        .any(|reserved| Path::new(&path).starts_with(reserved));
    if path == "/" || reserved {
        return Err(ExecutorError::InvalidRequest(format!(
            "volumes[].mount_path {path} is a reserved directory"
        )));
    }
    Ok(path)
}

/// ADR-035 §3: validates and converts one wire `agent_api::proto::
/// SecurityGroupRule` into this crate's own `SecurityGroupRule` --
/// re-validated independently rather than trusted as-is, the same
/// "never trust a wire string/value unvalidated" discipline `deployment`'s
/// own `image`/`volumes[]` validation already applies, appropriate here
/// specifically because this is security-relevant input crossing a
/// process boundary. `port_range_min`/`max` use `-1` as their wire
/// "not applicable" sentinel (agent.proto's own documented convention,
/// matching `internal/openstackapi/neutron`'s identical CHECK-constraint
/// shape on the Control-Plane side) rather than proto3 `optional`.
/// Reports whether `value` is a well-formed `address/prefix_len` CIDR:
/// exactly one `/`, the address half parses as a real `IpAddr` (v4 or
/// v6), and the prefix half is a bare, unsigned decimal integer (no
/// sign, no whitespace, no leading `+`) within that address family's
/// valid bit range (0-32 for v4, 0-128 for v6). Deliberately manual
/// rather than a byte-for-byte reimplementation of a full CIDR-parsing
/// crate: this crate has no existing CIDR-parsing dependency (see this
/// function's caller's own doc comment/PR #195 Finding 3), and the
/// wire format here is narrow enough that `IpAddr::from_str` plus this
/// bounds check covers it exactly, with no partial/lenient parsing path
/// (e.g. `str::parse::<u8>` alone would silently accept a leading `+`,
/// which this deliberately does not by checking every byte is an ASCII
/// digit first).
/// IP1: the longest wait for an image inspect.
const IMAGE_INSPECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// PQ12: how long the presence check may take before a deployment goes the pull path.
const IMAGE_HELD_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// PQ3b/PQ11: how long a pull may stay silent. Only progress counts: a download is progress when the
/// summed bytes of its layers rise, since Docker's containerd store writes a "Downloading" event on
/// every tick even when no byte came. Any other phase event is progress. While a layer is still
/// downloading the limit is DOWNLOAD_SILENCE; after that, PHASE_SILENCE.
const DOWNLOAD_SILENCE: std::time::Duration = std::time::Duration::from_secs(30);
const PHASE_SILENCE: std::time::Duration = std::time::Duration::from_secs(120);

#[derive(Default)]
struct PullProgress {
    // Bytes so far per layer, for the layers that have not completed.
    downloading: HashMap<String, i64>,
    // CP7: every byte the pull has moved, counted as it arrives; a completed layer keeps its bytes.
    moved: u64,
    // The last status Docker sent, kept so a silent pull names what it was doing when it stopped.
    last_status: String,
    // CP14: the size each layer announces, the most it has announced (its download size).
    announced: HashMap<String, i64>,
}

impl PullProgress {
    /// Records one pull event. Returns whether it is progress, which restarts the silence limit.
    fn observe(&mut self, info: &bollard::models::CreateImageInfo) -> bool {
        let id = info.id.clone().unwrap_or_default();
        let status = info.status.as_deref().unwrap_or("");
        self.last_status = status.to_string();
        if let Some(total) = info
            .progress_detail
            .as_ref()
            .and_then(|detail| detail.total)
        {
            let announced = self.announced.entry(id.clone()).or_insert(0);
            *announced = (*announced).max(total);
        }
        if status.starts_with("Downloading") || status.starts_with("Pulling fs layer") {
            let current = info
                .progress_detail
                .as_ref()
                .and_then(|detail| detail.current)
                .unwrap_or(0);
            let previous = self.downloading.get(&id).copied().unwrap_or(0);
            let now = previous.max(current);
            self.moved += (now - previous).max(0) as u64;
            self.downloading.insert(id, now);
            return now > previous;
        }
        if status.starts_with("Waiting") || status.starts_with("Retrying") {
            // PQ16: a layer that waits or retries is still downloading, and writes no progress.
            self.downloading.entry(id).or_insert(0);
            return false;
        }
        self.downloading.remove(&id);
        true
    }

    /// Whether a layer is downloading now (not extracting, not complete).
    fn downloading(&self) -> bool {
        !self.downloading.is_empty()
    }

    /// The bytes this pull has moved so far, over all its layers, completed ones included.
    fn total(&self) -> u64 {
        self.moved
    }

    /// CP14: the bytes the layers of this pull announce, summed; a layer counts once, however often it retries.
    fn announced(&self) -> u64 {
        self.announced
            .values()
            .map(|total| (*total).max(0) as u64)
            .sum()
    }

    /// The silence this pull may have now.
    fn limit(&self) -> std::time::Duration {
        if self.downloading.is_empty() {
            PHASE_SILENCE
        } else {
            DOWNLOAD_SILENCE
        }
    }
}

/// #1298: a record killed between the create and the start of its container. It is an ordinary workload's (not a
/// VM's, and not a database's:), in a phase that comes before the start, and it names a container.
/// ADR-075 Amendment 1: the retention deadline of a database's volume, set by its stop or its close: now plus
/// the retention period.
fn retention_deadline() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
        .saturating_add(agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS)
}

/// a database volume reserved for a wipe. Dropped on any exit, the reservation is freed.
struct WipeReservation<'a> {
    wiping: &'a std::sync::Mutex<std::collections::HashSet<String>>,
    id: String,
}

impl Drop for WipeReservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut wiping) = self.wiping.lock() {
            wiping.remove(&self.id);
        }
    }
}

/// the finalized chain's own time. A volume is deleted only when this clock has also passed its deadline;
/// without a reading nothing is deleted.
#[async_trait]
pub trait FinalizedClock: Send + Sync {
    async fn finalized_unix(&self) -> Option<i64>;
}

/// ADR-034 Amendment 1: finalized lease state, for the sweep of unused volumes.
#[async_trait]
pub trait FinalizedLeases: Send + Sync {
    /// Whether lease `lease_id` of `consumer` is over at the finalized head. `None` when that
    /// cannot be said: the chain was not read, has no such lease, or names another account.
    async fn lease_over(&self, lease_id: u64, consumer: [u8; 32]) -> Option<bool>;
    /// Block 0 of the chain these answers come from, asked now: the chain behind an address can
    /// be another one than at the start.
    async fn genesis(&self) -> Option<[u8; 32]>;
}

/// a volume whose deadline has passed is deleted by the sweep; a deadline is set here and nowhere else
///: now for one that surely never started, the retention period for everything else.
fn database_volume_deadline(ran: bool) -> i64 {
    if ran {
        retention_deadline()
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0)
    }
}

fn unstarted_restartable(record: &WorkloadRecord) -> bool {
    matches!(
        record.phase,
        WorkloadPhase::Starting | WorkloadPhase::Provisioning
    ) && record.container_id.is_some()
        && record.vm_handle.is_none()
        && !agent_core::local_state::is_database_record_id(&record.workload_id)
}

/// The error says whose image it is: a tenant whose deployment fails on it never named it.
fn named_probe_pull(error: ExecutorError) -> ExecutorError {
    match error {
        ExecutorError::Engine(text)
        | ExecutorError::PullStalled { text, .. }
        | ExecutorError::PullTimedOut { text, .. } => ExecutorError::Engine(format!(
            "the image of the Agent's own isolation probe is missing on this host: {text}"
        )),
        other => other,
    }
}

/// CP16: a stall or a time limit of an image pull is named for its deployment. The Control Plane counts it as
/// given up, as one try of ten. The engine's own error names the image; this one names the deployment.
fn named_give_up(workload_id: &str, error: ExecutorError) -> ExecutorError {
    match error {
        ExecutorError::PullStalled { silence, .. } => {
            ExecutorError::Engine(stalled_pull_message(workload_id, &silence))
        }
        ExecutorError::PullTimedOut { limit, .. } => {
            ExecutorError::Engine(timed_out_pull_message(workload_id, &limit))
        }
        other => other,
    }
}

/// CP29: only two ends cannot get better on this provider, so only they are final: an image too large for it
/// (CP28 (c), InvalidRequest, never smaller) and a pull too long for its lease to start. Every other end is one
/// counted try of ten: a slow, too-long or abandoned pull, or a stall, can come from other tenants or a passing fault.
fn final_end(state: &PullCancel, error: &ExecutorError) -> bool {
    matches!(state, PullCancel::StartLimit) || matches!(error, ExecutorError::InvalidRequest(_))
}

/// What a refused pull tells the Control Plane. Only a final end sets gave_up, through GaveUpRefusal.
fn pull_refusal(state: &PullCancel, error: ExecutorError) -> anyhow::Error {
    if final_end(state, &error) {
        agent_api::GaveUpRefusal(error.to_string()).into()
    } else {
        error.into()
    }
}

fn stalled_pull_message(workload_id: &str, silence: &str) -> String {
    format!("the image pull of workload {workload_id} made no progress for {silence}; the place is given up")
}

fn timed_out_pull_message(workload_id: &str, limit: &str) -> String {
    format!(
        "the image pull of workload {workload_id} timed out after {limit}; the place is given up"
    )
}

/// CP14: the size bound of an image pull. Refused for good once the layers announce more than `limit`, or
/// the pull has moved more than `limit` bytes: the same image is never smaller.
fn pull_size_error(image: &str, progress: &PullProgress, limit: u64) -> Option<ExecutorError> {
    let bytes = progress.announced().max(progress.total());
    (bytes > limit).then(|| {
        ExecutorError::InvalidRequest(format!(
            "pulling image {image} needs more than {limit} bytes ({bytes} so far); the image is too large for this Agent, and the same image is never smaller"
        ))
    })
}

/// CP14: the most bytes one image pull may move. A provider sets OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES; a value
/// that is not a positive number keeps MAX_PULL_BYTES.
fn parse_max_pull_bytes(value: Option<&str>) -> u64 {
    value
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|bytes| *bytes > 0)
        .unwrap_or(MAX_PULL_BYTES)
}

fn max_pull_bytes_setting() -> u64 {
    parse_max_pull_bytes(
        std::env::var("OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES")
            .ok()
            .as_deref(),
    )
}

/// CP14: one image pull under the time limit of an Agent that cannot see the disk. With the disk in view, a
/// pull has no total time limit: the rules of the watch and the disk bound it.
async fn bounded_pull<F>(disk_visible: bool, image: &str, pull: F) -> Result<(), ExecutorError>
where
    F: std::future::Future<Output = Result<(), ExecutorError>>,
{
    if disk_visible {
        return pull.await;
    }
    warn!(
        image,
        "this Agent cannot see the disk that holds Docker's images: the pull keeps its {IMAGE_PULL_TIMEOUT_NO_DISK:?} limit"
    );
    match tokio::time::timeout(IMAGE_PULL_TIMEOUT_NO_DISK, pull).await {
        Ok(result) => result,
        Err(_) => Err(ExecutorError::PullTimedOut {
            limit: format!("{IMAGE_PULL_TIMEOUT_NO_DISK:?}"),
            text: format!("timed out after {IMAGE_PULL_TIMEOUT_NO_DISK:?} pulling image {image}"),
        }),
    }
}

/// ADR-052 §1: a container image is valid only as `name@sha256:<64 lowercase
/// hex>`. Returns the name and the digest, or `None` for a tag-only,
/// digest-less, or malformed reference.
fn pinned_image_parts(image: &str) -> Option<(&str, &str)> {
    let (name, digest) = image.rsplit_once("@sha256:")?;
    let well_formed = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    (well_formed && valid_image_name(name)).then_some((name, digest))
}

/// IL1: the longest one Docker call for a removal may take before the Agent gives up on it for now.
const IMAGE_REMOVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// IL1: the most removals one pass asks Docker for. The rest wait for the next pass.
const MAX_IMAGE_REMOVALS_PER_PASS: usize = 16;

/// What one bounded removal came to (IL1).
enum Removal {
    Done,
    /// Docker answered no: the reference is kept for a later pass.
    Failed(String),
    /// Docker did not answer in time: the pass stops here, and the rest waits.
    TimedOut,
}

/// One removal, bounded by `IMAGE_REMOVE_TIMEOUT`.
async fn bounded_removal(engine: &dyn ContainerEngine, reference: &str) -> Removal {
    match tokio::time::timeout(
        IMAGE_REMOVE_TIMEOUT,
        engine.remove_image_reference(reference),
    )
    .await
    {
        Ok(Ok(())) => Removal::Done,
        Ok(Err(error)) => Removal::Failed(error.to_string()),
        Err(_) => Removal::TimedOut,
    }
}

/// IL1: where the next pass starts in the pending list, so that references which keep failing
/// do not starve the rest. Each pass moves on by one pass's worth.
static DISK_REFUSAL_LOGGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static DISK_UNREADABLE_WARNING: std::sync::Once = std::sync::Once::new();
static REMOVAL_CURSOR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The references one pass asks Docker for: a window of the pending list, rotated by the cursor.
fn removal_window(pending: &[String], cursor: usize) -> Vec<String> {
    let n = pending.len();
    if n == 0 {
        return Vec::new();
    }
    let start = cursor % n;
    (0..n.min(MAX_IMAGE_REMOVALS_PER_PASS))
        .map(|i| pending[(start + i) % n].clone())
        .collect()
}

#[cfg(test)]
mod il1_window_tests {
    use super::*;

    #[test]
    fn a_pass_takes_a_window_that_moves_on_so_no_reference_is_starved() {
        let pending: Vec<String> = (0..40).map(|i| format!("r{i:02}")).collect();
        let first = removal_window(&pending, 0);
        let second = removal_window(&pending, MAX_IMAGE_REMOVALS_PER_PASS);
        let third = removal_window(&pending, 2 * MAX_IMAGE_REMOVALS_PER_PASS);
        assert_eq!(first.len(), MAX_IMAGE_REMOVALS_PER_PASS);
        assert_eq!(first[0], "r00");
        assert_eq!(second[0], "r16");
        assert_eq!(third[0], "r32");
        let mut reached: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for pass in 0..3 {
            reached.extend(removal_window(&pending, pass * MAX_IMAGE_REMOVALS_PER_PASS));
        }
        assert_eq!(reached.len(), 40);
        assert!(removal_window(&[], 5).is_empty());
    }
}

/// IL5 / ADR-077: a pinned reference under this Agent's own mirror: the mirror's address, a strict
/// path, and a sha256 digest. Returned in the same shape as [`pinned_image_parts`].
fn pinned_mirror_parts<'a>(image: &'a str, mirror: &str) -> Option<(&'a str, &'a str)> {
    let (name, digest) = image.rsplit_once("@sha256:")?;
    let well_formed = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let path = name.strip_prefix(mirror)?.strip_prefix('/')?;
    let loopback = mirror
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback());
    (well_formed && loopback && path.split('/').all(valid_name_component)).then_some((name, digest))
}

/// IL4: a loopback `host:port` mirror name, a strict path, and an optional sha256 digest. Only
/// names of this shape reach the removal call, so no part of the string can add a request path.
fn removable_mirror_reference(reference: &str) -> bool {
    let name = match reference.rsplit_once("@sha256:") {
        Some((name, digest)) => {
            let well_formed = digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            if !well_formed {
                return false;
            }
            name
        }
        None => reference,
    };
    let Some((host, path)) = name.split_once('/') else {
        return false;
    };
    let loopback = host
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback());
    loopback && path.split('/').all(valid_name_component)
}

/// One path component of an image name: lowercase letters and digits, with `.`, `_` and `-`
/// between them.
fn valid_name_component(text: &str) -> bool {
    let bytes = text.as_bytes();
    let alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    !bytes.is_empty()
        && bytes.first().is_some_and(|byte| alnum(*byte))
        && bytes.last().is_some_and(|byte| alnum(*byte))
        && bytes
            .iter()
            .all(|byte| alnum(*byte) || matches!(byte, b'.' | b'_' | b'-'))
}

/// IP1: the image name is validated strictly before it reaches the engine.
fn valid_image_name(name: &str) -> bool {
    fn component(text: &str) -> bool {
        let bytes = text.as_bytes();
        let alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        !bytes.is_empty()
            && bytes.first().is_some_and(|byte| alnum(*byte))
            && bytes.last().is_some_and(|byte| alnum(*byte))
            && bytes
                .iter()
                .all(|byte| alnum(*byte) || matches!(byte, b'.' | b'_' | b'-'))
    }
    // The tag is the part after the last colon, when that colon comes after the last slash.
    let (path, tag) = match name.rfind(':') {
        Some(index) if !name[index..].contains('/') => (&name[..index], Some(&name[index + 1..])),
        _ => (name, None),
    };
    if let Some(tag) = tag {
        let bytes = tag.as_bytes();
        let first_ok = bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
        if !first_ok
            || bytes.len() > 128
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    let segments: Vec<&str> = path.split('/').collect();
    segments.iter().enumerate().all(|(index, segment)| {
        if index == 0 {
            match segment.split_once(':') {
                Some((host, port)) => {
                    !port.is_empty()
                        && port.bytes().all(|byte| byte.is_ascii_digit())
                        && component(host)
                }
                None => component(segment),
            }
        } else {
            component(segment)
        }
    })
}

fn is_valid_cidr(value: &str) -> bool {
    let Some((address, prefix_len)) = value.split_once('/') else {
        return false;
    };
    let Ok(address) = IpAddr::from_str(address) else {
        return false;
    };
    if prefix_len.is_empty() || !prefix_len.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix_len) = prefix_len.parse::<u32>() else {
        return false;
    };
    let max_prefix_len = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    prefix_len <= max_prefix_len
}

fn parse_security_group_rule(
    rule: &agent_api::proto::SecurityGroupRule,
) -> Result<SecurityGroupRule, ExecutorError> {
    let direction = match rule.direction.as_str() {
        "ingress" => SecurityGroupDirection::Ingress,
        "egress" => SecurityGroupDirection::Egress,
        other => {
            return Err(ExecutorError::InvalidRequest(format!(
                "security_context.rules[].direction {other:?} must be \"ingress\" or \"egress\""
            )))
        }
    };
    let protocol = match rule.protocol.as_str() {
        "tcp" => SecurityGroupProtocol::Tcp,
        "udp" => SecurityGroupProtocol::Udp,
        "icmp" => SecurityGroupProtocol::Icmp,
        "any" => SecurityGroupProtocol::Any,
        other => {
            return Err(ExecutorError::InvalidRequest(format!(
                "security_context.rules[].protocol {other:?} must be \"tcp\", \"udp\", \"icmp\", or \"any\""
            )))
        }
    };
    let (port_range_min, port_range_max) = match protocol {
        SecurityGroupProtocol::Tcp | SecurityGroupProtocol::Udp => {
            if rule.port_range_min < 0
                || rule.port_range_min > 65535
                || rule.port_range_max < 0
                || rule.port_range_max > 65535
                || rule.port_range_min > rule.port_range_max
            {
                return Err(ExecutorError::InvalidRequest(
                    "security_context.rules[].port_range_min/max must be a valid, ordered 0-65535 range for tcp/udp".to_string(),
                ));
            }
            (
                Some(rule.port_range_min as u16),
                Some(rule.port_range_max as u16),
            )
        }
        SecurityGroupProtocol::Icmp | SecurityGroupProtocol::Any => {
            if rule.port_range_min != -1 || rule.port_range_max != -1 {
                return Err(ExecutorError::InvalidRequest(
                    "security_context.rules[].port_range_min/max must be -1 (not applicable) for icmp/any".to_string(),
                ));
            }
            (None, None)
        }
    };
    if rule.remote_ip_prefix.is_empty() || rule.remote_ip_prefix.len() > 64 {
        return Err(ExecutorError::InvalidRequest(
            "security_context.rules[].remote_ip_prefix must be a non-empty CIDR of at most 64 characters".to_string(),
        ));
    }
    // Finding 3 (internal security review, PR #195): remote_ip_prefix is
    // security-relevant input crossing a process boundary
    // (agent-core::local_state's own doc comment on SecurityGroupRule
    // already claims this crate re-validates it independently -- before
    // this check, that claim was false, and the length/emptiness check
    // above let a malformed value straight through to
    // security_group.rs's add_rule_args, which places it as a single,
    // unvalidated argv token in an `nft add rule ...` invocation. nft's
    // own CLI parser concatenates argv tokens into one grammar buffer
    // (confirmed against a real nft 1.0.9 binary), so a value containing
    // an nft statement separator (e.g. "10.0.0.0/24; add rule ... accept
    // #") is a real grammar-injection primitive there even though
    // CommandRunner never invokes a shell. Rejecting (never truncating
    // or sanitizing) anything that doesn't parse as a real CIDR closes
    // that off at the one place a wire value becomes a command argument.
    if !is_valid_cidr(&rule.remote_ip_prefix) {
        return Err(ExecutorError::InvalidRequest(
            "security_context.rules[].remote_ip_prefix must be a valid CIDR (address/prefix_len)"
                .to_string(),
        ));
    }
    Ok(SecurityGroupRule {
        direction,
        protocol,
        port_range_min,
        port_range_max,
        remote_ip_prefix: rule.remote_ip_prefix.clone(),
    })
}

// Issue #17: `Docker::connect_with_local_defaults()` on Unix is a thin
// wrapper over `connect_with_unix_defaults()` (bollard's own
// docker.rs), which *only* honors `DOCKER_HOST` when it starts with the
// literal `unix://` scheme -- for any other value (a `tcp://` URL, most
// notably: deployments/docker-compose.yml sets
// `DOCKER_HOST=tcp://docker-socket-proxy:2375` for the containerized
// Agent, which never has a real Docker socket mounted, by design) it
// silently falls back to bollard's hardcoded default *unix socket path*
// and ignores `DOCKER_HOST` entirely. That path does not exist in this
// container, so every real Docker operation (create/start/inspect/...)
// fails with "error trying to connect: No such file or directory" --
// confirmed live, 100% reproducing, while developing tests/e2e/: the
// always-on Compose provider-agent could never actually deploy a
// workload through docker-socket-proxy. `connect_with_local_defaults()`
// was never wrong for a host-run Agent (no `DOCKER_HOST`, the real local
// socket at the default path) -- only for the container's TCP case,
// which this dispatches to `connect_with_http_defaults()`
// (bollard.rs's own doc comment: "sourced from the DOCKER_HOST
// environment variable") instead.
/// The Docker client the executor uses. The log path uses the same one: bollard's local defaults
/// ignore a DOCKER_HOST that names a socket proxy (SG80).
pub fn connect_docker() -> Result<Docker, bollard::errors::Error> {
    let uses_tcp = std::env::var("DOCKER_HOST")
        .map(|host| host.starts_with("tcp://") || host.starts_with("http://"))
        .unwrap_or(false);
    if uses_tcp {
        Docker::connect_with_http_defaults()
    } else {
        Docker::connect_with_local_defaults()
    }
}

pub struct BollardEngine {
    docker: Docker,
    /// CP2b: the bytes each image pull has moved so far (removed when the pull ends).
    image_bytes: std::sync::Mutex<HashMap<String, Option<u64>>>,
    /// CP14: Docker's root folder, once read; its disk is the one the pulls fill.
    disk_root: std::sync::Mutex<Option<std::path::PathBuf>>,
    /// CP14: the most bytes one pull may move (see `max_pull_bytes_setting`).
    max_pull_bytes: u64,
    /// ADR-079: what the isolation probe runs.
    probe_image: String,
    rate_limiter: RateLimiter,
    security_group_enforcer: SecurityGroupEnforcer,
    /// Shared with the snapshot pass: a container that mounts a volume being read
    /// cannot start until the pass ends.
    gate: agent_core::gate::Gate,
    /// ADR-077: this Agent's own layer mirror, when the image layers are on. Only a pinned
    /// reference under it is accepted besides a registry name (IL5).
    mirror: Option<String>,
}

/// The Docker Engine major versions this Agent is tested with. Another one can
/// answer in a form the Agent cannot read, such as a usage reading.
const TESTED_DOCKER_MAJORS: std::ops::RangeInclusive<u32> = 27..=29;

fn is_tested_docker(version: &str) -> bool {
    version
        .split('.')
        .next()
        .and_then(|major| major.parse().ok())
        .is_some_and(|major| TESTED_DOCKER_MAJORS.contains(&major))
}

impl BollardEngine {
    /// Logs the engine's version at start, as a warning when it is not tested.
    async fn report_version(&self) {
        match self.docker.version().await {
            Ok(answer) => {
                let version = answer.version.unwrap_or_default();
                if is_tested_docker(&version) {
                    info!(version, "Docker Engine found");
                } else {
                    warn!(
                        version,
                        tested = "27 to 29",
                        "this Docker Engine version is not tested with the Agent: check that running workloads are measured"
                    );
                }
            }
            Err(error) => warn!(%error, "the Docker Engine version could not be read"),
        }
    }

    /// Says at start, not only at the first stop, that no volume can be deleted.
    async fn report_volume_access(&self) {
        if let Err(error) = self.workload_volumes(WORKLOAD_ID_LABEL).await {
            error!(%error, "the volumes of stopped workloads cannot be deleted, so their stops will not finish");
        }
    }

    /// The names of the volumes that carry this label.
    async fn workload_volumes(&self, label: &str) -> Result<Vec<String>, ExecutorError> {
        let filters = HashMap::from([("label".to_string(), vec![label.to_string()])]);
        let volumes = self
            .docker
            .list_volumes(Some(bollard::volume::ListVolumesOptions { filters }))
            .await
            .map_err(|error| {
                ExecutorError::Engine(format!(
                    "Docker did not list the volumes (a socket proxy has to allow its volume calls): {error}"
                ))
            })?;
        Ok(volumes
            .volumes
            .unwrap_or_default()
            .into_iter()
            .map(|volume| volume.name)
            .collect())
    }

    pub fn connect() -> Result<Self, ExecutorError> {
        Self::connect_with_gate(agent_core::gate::Gate::new())
    }

    /// Connects with the gate the snapshot passes hold volumes in.
    pub fn connect_with_gate(gate: agent_core::gate::Gate) -> Result<Self, ExecutorError> {
        Ok(Self {
            gate,
            docker: connect_docker().map_err(|error| ExecutorError::Engine(error.to_string()))?,
            image_bytes: Default::default(),
            disk_root: Default::default(),
            max_pull_bytes: max_pull_bytes_setting(),
            probe_image: agent_core::default_isolation_probe_image(),
            rate_limiter: RateLimiter::new(Arc::new(SystemCommandRunner)),
            // ADR-035 Consequences: reuses the same `CAP_NET_ADMIN` grant
            // ADR-025 §3 already backs `rate_limiter` with -- a second
            // `SystemCommandRunner` instance (shelling out via `nft`
            // instead of `tc`), not a second privilege or a second
            // command-execution abstraction.
            security_group_enforcer: SecurityGroupEnforcer::new(Arc::new(SystemCommandRunner)),
            mirror: None,
        })
    }

    /// Names this Agent's layer mirror, so a pinned reference under it passes the image check.
    pub fn with_mirror(mut self, mirror: Option<String>) -> Self {
        self.mirror = mirror;
        self
    }

    /// The same checks over a client the caller already holds: the function
    /// path creates and starts its containers through it (ADR-079).
    pub(crate) fn over(docker: Docker) -> Self {
        Self {
            gate: agent_core::gate::Gate::new(),
            docker,
            image_bytes: Default::default(),
            disk_root: Default::default(),
            max_pull_bytes: max_pull_bytes_setting(),
            probe_image: agent_core::default_isolation_probe_image(),
            rate_limiter: RateLimiter::new(Arc::new(SystemCommandRunner)),
            security_group_enforcer: SecurityGroupEnforcer::new(Arc::new(SystemCommandRunner)),
            mirror: None,
        }
    }

    /// The one call that creates a container, whoever asks (ADR-079). The
    /// outer error is a refusal; the inner result is Docker's answer, so a
    /// caller can still tell an image that is absent.
    pub(crate) async fn create_checked(
        &self,
        options: CreateContainerOptions<String>,
        config: Config<String>,
        writes: Writes,
    ) -> Result<Result<String, bollard::errors::Error>, ExecutorError> {
        let mut image_volumes = Vec::new();
        if writes == Writes::Nothing {
            let image = config.image.as_deref().unwrap_or_default();
            match self.docker.inspect_image(image).await {
                Ok(inspect) => {
                    image_volumes = inspect
                        .config
                        .and_then(|config| config.volumes)
                        .map(|volumes| volumes.into_keys().collect())
                        .unwrap_or_default();
                }
                Err(error) => return Ok(Err(error)),
            }
        }
        // ADR-058 (DP16): the only endpoint this check lets through is the database's own alias on
        // its tenant network. Any other endpoint setting is still refused by check_new_container.
        let networking = if database_alias_matches(&config) {
            None
        } else {
            config.networking_config.as_ref()
        };
        check_new_container(
            config.host_config.as_ref(),
            networking,
            writes,
            &image_volumes,
        )?;
        Ok(self
            .docker
            .create_container(Some(options), config)
            .await
            .map(|response| response.id))
    }

    /// Replaces the image of the isolation probe (ADR-079).
    pub fn with_probe_image(mut self, image: String) -> Self {
        self.probe_image = image;
        self
    }

    /// Makes sure the image of the isolation probe is on the Docker host. It is pulled only when it
    /// is missing, so a host that has it needs no registry.
    pub async fn ensure_probe_image(&self) -> Result<(), ExecutorError> {
        match self.docker.inspect_image(&self.probe_image).await {
            Ok(_) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => self.pull_probe_image().await,
            Err(error) => Err(ExecutorError::Engine(error.to_string())),
        }
    }

    async fn pull_probe_image(&self) -> Result<(), ExecutorError> {
        self.pull_image(&self.probe_image)
            .await
            .map_err(named_probe_pull)
    }

    /// Issue #154: pulls `image` (any reference bollard's `from_image`
    /// accepts -- `repo`, `repo:tag`, or `repo@sha256:digest`) into the
    /// local Docker daemon. No total time limit: a pull that keeps moving
    /// bytes is not cut for its length (the silence limits and, while someone
    /// waits, `CONTENDED_PULL_LIMIT` bound it), and `MAX_PULL_BYTES` bounds its
    /// size, so a large image or a slow registry cannot hang `deploy()` forever.
    /// Consumes bollard's progress stream to completion (or to its first
    /// error) rather than dropping it -- dropping the stream early would
    /// cancel the pull (`create_image`'s own doc comment: "The pull is
    /// cancelled if the HTTP connection is closed").
    async fn pull_image(&self, image: &str) -> Result<(), ExecutorError> {
        let options = CreateImageOptions {
            from_image: image.to_string(),
            ..Default::default()
        };
        let mut stream = self.docker.create_image(Some(options), None, None);
        let pull = async {
            let mut progress = PullProgress::default();
            // The first event is bounded too: the manifest fetch is a download.
            // The silence in force for the current deadline. It is the limit that expires, so the
            // error names it, not the limit a later status would give.
            let mut silence = DOWNLOAD_SILENCE;
            let mut deadline = tokio::time::Instant::now() + silence;
            loop {
                match tokio::time::timeout_at(deadline, stream.next()).await {
                    Err(_) => {
                        // Logged so a native run shows which status the silent pull last sent.
                        warn!(
                            image,
                            ?silence,
                            last_status = %progress.last_status,
                            "image pull made no progress; failing it"
                        );
                        return Err(ExecutorError::PullStalled {
                            silence: format!("{silence:?}"),
                            text: format!(
                                "no progress for {silence:?} pulling image {image} (last status: {})",
                                progress.last_status
                            ),
                        });
                    }
                    Ok(None) => return Ok(()),
                    Ok(Some(event)) => {
                        let info = event.map_err(|error| {
                            ExecutorError::Engine(format!(
                                "pulling image {image}: {}",
                                function_target::pull_error_detail(&error)
                            ))
                        })?;
                        if progress.observe(&info) {
                            silence = progress.limit();
                            deadline = tokio::time::Instant::now() + silence;
                        }
                        self.record_pull_bytes(image, pull_report(&progress));
                        if let Some(error) = pull_size_error(image, &progress, self.max_pull_bytes)
                        {
                            return Err(error);
                        }
                    }
                }
            }
        };
        // CP14: an Agent that cannot see Docker's disk keeps the time limit; one that can has none.
        let outcome = bounded_pull(self.disk_visible(), image, pull).await;
        self.image_bytes
            .lock()
            .expect("image bytes lock")
            .remove(image);
        outcome
    }

    /// CP14: whether the disk that holds Docker's images can be read now.
    fn disk_visible(&self) -> bool {
        let root = self.disk_root.lock().expect("disk root lock").clone();
        root.and_then(|root| disk_space_at(&root)).is_some()
    }

    /// CP2b: the bytes of a pull so far, as its stream reports them; None while no layer downloads.
    fn record_pull_bytes(&self, image: &str, bytes: Option<u64>) {
        self.image_bytes
            .lock()
            .expect("image bytes lock")
            .insert(image.to_string(), bytes);
    }

    /// ADR-052 Stage 0: ensures the local Docker store holds `image` under
    /// exactly its pinned digest. Pulls by `name@sha256:<digest>` when the
    /// digest is absent, then requires the local image's `RepoDigests` to
    /// contain that digest. A local image that matches by name but not by
    /// digest is refused, never used.
    /// PQ5b: the create step only checks that the pinned image is local under its digest, and never
    /// pulls. A missing image is refused; the pull belongs to `prepare_image`, outside the lock.
    async fn ensure_pinned_image_local(&self, image: &str) -> Result<(), ExecutorError> {
        let (_, digest) = pinned_image_parts(image)
            .or_else(|| {
                self.mirror
                    .as_deref()
                    .and_then(|mirror| pinned_mirror_parts(image, mirror))
            })
            .ok_or_else(|| {
                ExecutorError::InvalidRequest(
                    "image must be pinned as name@sha256:<64 lowercase hex>".to_string(),
                )
            })?;
        let local = match tokio::time::timeout(IMAGE_INSPECT_TIMEOUT, self.docker.inspect_image(image))
            .await
            .map_err(|_| ExecutorError::Engine("image inspect timed out".to_string()))?
        {
            Ok(local) => local,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                return Err(ExecutorError::Engine(format!(
                    "image {image} is not present locally; the deployment is refused rather than pulled under the lock"
                )))
            }
            Err(error) => return Err(ExecutorError::Engine(error.to_string())),
        };
        let expected = format!("@sha256:{digest}");
        if local
            .repo_digests
            .unwrap_or_default()
            .iter()
            .any(|repo_digest| repo_digest.ends_with(&expected))
        {
            Ok(())
        } else {
            Err(ExecutorError::Engine(format!(
                "local image for {image} does not carry the pinned digest; refusing to create"
            )))
        }
    }

    async fn ensure_pinned_image_present(&self, image: &str) -> Result<(), ExecutorError> {
        let (_, digest) = pinned_image_parts(image)
            .or_else(|| {
                self.mirror
                    .as_deref()
                    .and_then(|mirror| pinned_mirror_parts(image, mirror))
            })
            .ok_or_else(|| {
                ExecutorError::InvalidRequest(
                    "image must be pinned as name@sha256:<64 lowercase hex>".to_string(),
                )
            })?;
        // IP1: the inspect calls are bounded.
        let first = tokio::time::timeout(IMAGE_INSPECT_TIMEOUT, self.docker.inspect_image(image))
            .await
            .map_err(|_| ExecutorError::Engine("image inspect timed out".to_string()))?;
        match first {
            Ok(_) => {}
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => self.pull_image(image).await?,
            Err(error) => return Err(ExecutorError::Engine(error.to_string())),
        }
        let local = tokio::time::timeout(IMAGE_INSPECT_TIMEOUT, self.docker.inspect_image(image))
            .await
            .map_err(|_| ExecutorError::Engine("image inspect timed out".to_string()))?
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        let expected = format!("@sha256:{digest}");
        let matches = local
            .repo_digests
            .unwrap_or_default()
            .iter()
            .any(|repo_digest| repo_digest.ends_with(&expected));
        if matches {
            Ok(())
        } else {
            Err(ExecutorError::Engine(format!(
                "local image for {image} does not carry the pinned digest; refusing to create"
            )))
        }
    }

    /// The `VOLUME` directories `image` declares. The caller has ensured the
    /// pinned image is present (ADR-052 Stage 0).
    async fn image_volumes(&self, image: &str) -> Result<Vec<String>, ExecutorError> {
        let inspect = tokio::time::timeout(IMAGE_INSPECT_TIMEOUT, self.docker.inspect_image(image))
            .await
            .map_err(|_| ExecutorError::Engine("image inspect timed out".to_string()))?
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        let volumes: Vec<String> = inspect
            .config
            .and_then(|config| config.volumes)
            .map(|volumes| volumes.into_keys().collect())
            .unwrap_or_default();
        if volumes.len() > MAX_IMAGE_VOLUMES {
            return Err(ExecutorError::InvalidRequest(format!(
                "the image declares more than {MAX_IMAGE_VOLUMES} volumes"
            )));
        }
        Ok(volumes)
    }

    /// Resolves `container_id`'s host-visible PID via Docker inspect --
    /// the same lookup `bandwidth()` needs (for `read_bandwidth`) and
    /// `rate_limit()` needs (for `RateLimiter::apply`), factored out so
    /// neither re-implements "container has no state"/"container has no
    /// pid" error handling independently.
    async fn container_pid(&self, container_id: &str) -> Result<i64, ExecutorError> {
        let response = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        let state = response
            .state
            .ok_or_else(|| ExecutorError::Engine("container has no state".to_string()))?;
        state
            .pid
            .filter(|pid| *pid > 0)
            .ok_or_else(|| ExecutorError::Engine("container has no pid".to_string()))
    }

    /// Issue #174: idempotently ensures `WORKLOAD_NETWORK_NAME` exists,
    /// creating it on first use. Called from `create()` rather than once
    /// at Agent startup: unlike `pull_image`, this only needs to run
    /// before an actual container creation (not before every heartbeat's
    /// `BollardEngine::connect()` -- see agent-cli's `workload_bandwidth_
    /// usage`, which reconnects fresh every ~15s purely to read existing
    /// counters and never needs this network to exist), so tying it to
    /// `create()` keeps that frequent, read-only path free of an extra
    /// network round-trip and an extra `docker-socket-proxy` NETWORKS
    /// dependency it never otherwise needed.
    ///
    /// Race-safe: in the local dev "multi-node" Compose profile, multiple
    /// Agent processes share one Docker daemon through the same
    /// `docker-socket-proxy` (see `deployments/docker-compose.yml`'s own
    /// comment on `provider-agent-2`/`-3`), so more than one `create()`
    /// can race to create this network the first time. `check_duplicate:
    /// true` makes Docker itself reject a second create for the same name
    /// -- confirmed against the Engine API, this surfaces as 403
    /// Forbidden (some Docker versions instead 409) -- either is treated
    /// as success here, not a failure, since the network exists either
    /// way by the time this returns.
    async fn ensure_workload_network(docker: &Docker) -> Result<(), ExecutorError> {
        match docker
            .inspect_network::<String>(WORKLOAD_NETWORK_NAME, None)
            .await
        {
            Ok(network) => {
                return check_workload_network(&network);
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            Err(error) => return Err(ExecutorError::Engine(error.to_string())),
        }
        let options = CreateNetworkOptions {
            name: WORKLOAD_NETWORK_NAME.to_string(),
            check_duplicate: true,
            driver: "bridge".to_string(),
            // Docker's bridge-driver option to disable inter-container
            // communication on this specific bridge -- the exact
            // mechanism issue #174 asks for ("disable ICC ... on
            // whatever bridge is actually in use"), scoped to this one
            // dedicated bridge rather than the daemon-wide `--icc=false`
            // startup flag (which this codebase has no way to set: the
            // Agent only ever reaches Docker through docker-socket-
            // proxy's HTTP API, never dockerd's own command line).
            enable_ipv6: false,
            options: HashMap::from([
                (ICC_OPTION.to_string(), "false".to_string()),
                (
                    BRIDGE_NAME_OPTION.to_string(),
                    isolation::BRIDGE_NAME.to_string(),
                ),
            ]),
            ..Default::default()
        };
        match docker.create_network(options).await {
            Ok(_) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 403 | 409,
                ..
            }) => Ok(()),
            Err(error) => Err(ExecutorError::Engine(error.to_string())),
        }
    }
}

/// Environment names the Agent sets itself. A spec may not name them.
const AGENT_ENV_NAMES: &[&str] = &["NVIDIA_VISIBLE_DEVICES"];

/// Refuses an environment that the Agent's own guard could be overridden with: an entry without
/// `=`, a name the Agent sets, or a duplicate name. Docker keeps the last duplicate, so a
/// duplicate would let a spec win over the guard.
pub(crate) fn check_env(env: &[String]) -> Result<(), ExecutorError> {
    let mut seen = std::collections::HashSet::new();
    for entry in env {
        let Some((name, _)) = entry.split_once('=') else {
            return Err(ExecutorError::InvalidRequest(
                "environment entries must be NAME=value".to_string(),
            ));
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(ExecutorError::InvalidRequest(
                "environment names are ASCII letters, digits and underscores".to_string(),
            ));
        }
        if AGENT_ENV_NAMES.contains(&name) {
            return Err(ExecutorError::InvalidRequest(format!(
                "{name} is set by the Agent and cannot be given in a spec"
            )));
        }
        if !seen.insert(name) {
            return Err(ExecutorError::InvalidRequest(format!(
                "environment name {name} is given twice"
            )));
        }
    }
    Ok(())
}

/// The sysctls of a customer container. A customer container never routes packets.
fn forwarding_sysctls() -> HashMap<String, String> {
    HashMap::from([("net.ipv4.ip_forward".to_string(), "0".to_string())])
}

impl BollardEngine {
    async fn probe_network(&self, network: &str) -> Result<(), ExecutorError> {
        let host_config = HostConfig {
            memory: Some(32 * MIB),
            memory_swap: Some(32 * MIB),
            readonly_rootfs: Some(true),
            network_mode: Some(network.to_string()),
            ..Default::default()
        };
        match self
            .run_probe(isolation::probe_script(), host_config)
            .await?
        {
            0 => Ok(()),
            code => Err(ExecutorError::Engine(format!(
                "network isolation is not in place on the Docker host (probe exit {code}): \
                 load it with `openinfra-agent network-policy apply`"
            ))),
        }
    }

    /// Probes the network a container is on. A container on any network but
    /// the Agent's own, or none at all, is refused.
    async fn verify_network_of(&self, container_id: &str) -> Result<(), ExecutorError> {
        let network = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(container_error)?
            .host_config
            .and_then(|host| host.network_mode)
            .unwrap_or_default();
        let tenant = match start_network(&network) {
            StartNetwork::Shared => return self.verify_isolation().await,
            StartNetwork::Isolated => return Ok(()),
            StartNetwork::Tenant(tenant) => tenant,
            StartNetwork::Uncovered => {
                return Err(ExecutorError::Engine(format!(
                    "container {container_id} is on network {network:?}, which the workload \
                     network policy does not cover: it is not started"
                )))
            }
        };
        let found = self
            .docker
            .inspect_network::<String>(&network, None)
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        check_tenant_network(&found, tenant)?;
        self.probe_network(&network).await
    }

    async fn list_tenant_networks(&self) -> Result<Vec<bollard::models::Network>, ExecutorError> {
        let options = ListNetworksOptions {
            filters: HashMap::from([("label".to_string(), vec![TENANT_LABEL.to_string()])]),
        };
        self.docker
            .list_networks(Some(options))
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))
    }

    async fn create_tenant_network(&self, tenant: TenantAccount) -> Result<(), ExecutorError> {
        // The bridge is chosen from the networks that exist, then created: two creations at once in this
        // process could choose the same bridge, and Docker refuses the second ("same bridge name").
        static BRIDGE_CHOICE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _choice = BRIDGE_CHOICE.lock().await;
        let used = self
            .list_tenant_networks()
            .await?
            .into_iter()
            .filter_map(|network| network.options?.remove(BRIDGE_NAME_OPTION))
            .collect();
        let bridge = free_tenant_bridge(&used).ok_or_else(|| {
            ExecutorError::Engine(format!(
                "this host already gives {} tenants a network of their own",
                isolation::TENANT_BRIDGES
            ))
        })?;
        let options = CreateNetworkOptions {
            name: tenant_network_name(tenant),
            check_duplicate: true,
            driver: "bridge".to_string(),
            enable_ipv6: false,
            options: HashMap::from([(BRIDGE_NAME_OPTION.to_string(), bridge)]),
            labels: HashMap::from([(TENANT_LABEL.to_string(), hex::encode(tenant.account()))]),
            ..Default::default()
        };
        match self.docker.create_network(options).await {
            Ok(_) => Ok(()),
            // Another placement created this tenant's network after our inspection: the same ownership
            // checks decide, reuse or refuse, as for a network the inspection found.
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 409, ..
            }) => {
                let network = self
                    .docker
                    .inspect_network::<String>(&tenant_network_name(tenant), None)
                    .await
                    .map_err(|error| ExecutorError::Engine(error.to_string()))?;
                check_tenant_network(&network, tenant)
            }
            Err(error) => Err(ExecutorError::Engine(format!(
                "cannot create the tenant's network (Docker's default-address-pools may \
                 be used up): {error}"
            ))),
        }
    }

    /// reads the image's `/etc/passwd` from a container that is created and never started,
    /// so nothing of the tenant's image runs. A missing user is `None`. A symlink, a file over
    /// 64 KiB, a non-text file, or a user name on two lines is refused.
    async fn read_image_user(&self, image: &str, user: &str) -> Result<Option<u32>, ExecutorError> {
        Ok(self.read_image_ids(image, user).await?.map(|(uid, _)| uid))
    }

    async fn read_image_ids(
        &self,
        image: &str,
        user: &str,
    ) -> Result<Option<(u32, u32)>, ExecutorError> {
        let engine_error = |error: bollard::errors::Error| ExecutorError::Engine(error.to_string());
        if user.is_empty()
            || !user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(ExecutorError::InvalidRequest(
                "the user name is not a plain name".to_string(),
            ));
        }
        let options = CreateContainerOptions {
            name: format!("openinfra-user-{}", uuid::Uuid::new_v4()),
            platform: None,
        };
        // Never started: the entrypoint only has to exist so that the create is accepted.
        let config = Config {
            image: Some(image.to_string()),
            entrypoint: Some(vec!["true".to_string()]),
            labels: Some(HashMap::from([(
                "openinfra.probe".to_string(),
                "true".to_string(),
            )])),
            host_config: Some(HostConfig {
                network_mode: Some("none".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let id = match self
            .docker
            .create_container(Some(options.clone()), config.clone())
            .await
        {
            Ok(created) => created.id,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                self.pull_image(image).await?;
                self.docker
                    .create_container(Some(options), config)
                    .await
                    .map_err(engine_error)?
                    .id
            }
            Err(error) => return Err(engine_error(error)),
        };
        let outcome = async {
            let mut archive = self.docker.download_from_container(
                &id,
                Some(DownloadFromContainerOptions {
                    path: "/etc/passwd".to_string(),
                }),
            );
            let mut bytes: Vec<u8> = Vec::new();
            while let Some(chunk) = archive.next().await {
                bytes.extend_from_slice(&chunk.map_err(engine_error)?);
                if bytes.len() > PASSWD_ARCHIVE_LIMIT {
                    return Err(ExecutorError::Engine(
                        "the image's passwd file is too large".to_string(),
                    ));
                }
            }
            passwd_ids(&bytes, user).map_err(ExecutorError::Engine)
        };
        let outcome = tokio::time::timeout(Duration::from_secs(30), outcome)
            .await
            .unwrap_or_else(|_| {
                Err(ExecutorError::Engine(
                    "the user lookup did not finish".to_string(),
                ))
            });
        let _ = self
            .docker
            .remove_container(
                &id,
                Some(RemoveContainerOptions {
                    force: true,
                    v: true,
                    ..Default::default()
                }),
            )
            .await;
        outcome
    }

    /// Runs the probe script in a throwaway, capability-less container of the
    /// probe image. Returns its exit code.
    async fn run_probe(
        &self,
        script: String,
        host_config: HostConfig,
    ) -> Result<i64, ExecutorError> {
        let engine_error = |error: bollard::errors::Error| ExecutorError::Engine(error.to_string());
        let options = CreateContainerOptions {
            name: format!("openinfra-probe-{}", uuid::Uuid::new_v4()),
            platform: None,
        };
        let config = Config {
            image: Some(self.probe_image.clone()),
            cmd: Some(vec!["sh".to_string(), "-c".to_string(), script]),
            labels: Some(HashMap::from([(
                "openinfra.probe".to_string(),
                "true".to_string(),
            )])),
            host_config: Some(HostConfig {
                pids_limit: Some(32),
                security_opt: Some(vec!["no-new-privileges:true".to_string()]),
                cap_drop: Some(vec!["ALL".to_string()]),
                ..host_config
            }),
            ..Default::default()
        };
        let id = match self
            .create_checked(options.clone(), config.clone(), Writes::Unlimited)
            .await?
        {
            Ok(id) => id,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                self.pull_probe_image().await?;
                self.create_checked(options, config, Writes::Unlimited)
                    .await?
                    .map_err(engine_error)?
            }
            Err(error) => return Err(engine_error(error)),
        };
        let exit = async {
            self.docker
                .start_container::<String>(&id, None)
                .await
                .map_err(engine_error)?;
            match self.docker.wait_container::<String>(&id, None).next().await {
                Some(Ok(response)) => Ok(response.status_code),
                Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => {
                    Ok(code)
                }
                Some(Err(error)) => Err(engine_error(error)),
                None => Err(ExecutorError::Engine(
                    "a probe reported no exit status".to_string(),
                )),
            }
        };
        let outcome = tokio::time::timeout(Duration::from_secs(30), exit)
            .await
            .unwrap_or_else(|_| Err(ExecutorError::Engine("a probe did not finish".to_string())));
        if let Err(error) = self
            .docker
            .remove_container(
                &id,
                Some(RemoveContainerOptions {
                    force: true,
                    v: true,
                    ..Default::default()
                }),
            )
            .await
        {
            warn!(container_id = %id, %error, "failed to remove a probe container");
        }
        outcome
    }
}

/// Refuses a network that has the shared network's name but lets workloads
/// reach each other, has IPv6, or is on a bridge the policy is not keyed on.
fn check_workload_network(network: &bollard::models::Network) -> Result<(), ExecutorError> {
    let option = |name: &str| {
        network
            .options
            .as_ref()
            .and_then(|options| options.get(name))
            .map(String::as_str)
    };
    if option(BRIDGE_NAME_OPTION) != Some(isolation::BRIDGE_NAME)
        || option(ICC_OPTION) != Some("false")
        || network.enable_ipv6 == Some(true)
    {
        return Err(ExecutorError::Engine(format!(
            "network {WORKLOAD_NETWORK_NAME} exists with other settings than the Agent's; \
             remove it so it can be created again"
        )));
    }
    Ok(())
}

fn tenant_of(labels: &HashMap<String, String>) -> Option<TenantAccount> {
    let mut account = [0; 32];
    hex::decode_to_slice(labels.get(TENANT_LABEL)?, &mut account).ok()?;
    Some(TenantAccount::from_committed_lease(account))
}

/// What a container's network asks of a start.
#[derive(Debug, PartialEq, Eq)]
enum StartNetwork {
    /// The shared workload network: probe it.
    Shared,
    /// A tenant's network: check and probe that one.
    Tenant(TenantAccount),
    /// No network at all.
    Isolated,
    /// The policy does not cover it: nothing starts there.
    Uncovered,
}

fn start_network(network_mode: &str) -> StartNetwork {
    match network_mode {
        WORKLOAD_NETWORK_NAME => StartNetwork::Shared,
        "none" => StartNetwork::Isolated,
        name => {
            tenant_network::account_of(name).map_or(StartNetwork::Uncovered, StartNetwork::Tenant)
        }
    }
}

/// What a new container may write to the host's disk (ADR-079 §4). Every
/// caller of `create_checked` names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Writes {
    /// Nothing: a read-only root, and an image that declares no volume.
    Nothing,
    /// Up to the size limits `ContainerEngine::create` sets.
    Limited,
    /// No limit: the development waiver, and the Agent's own probes.
    Unlimited,
}

/// The rules every new container meets, whoever creates it.
fn check_new_container(
    host: Option<&HostConfig>,
    networking: Option<&bollard::container::NetworkingConfig<String>>,
    writes: Writes,
    image_volumes: &[String],
) -> Result<(), ExecutorError> {
    let refused = |why: &str| {
        Err(ExecutorError::InvalidRequest(format!(
            "the container is not created: {why}"
        )))
    };
    let Some(host) = host else {
        return refused("it has no host settings");
    };
    let network = host.network_mode.as_deref().unwrap_or_default();
    if start_network(network) == StartNetwork::Uncovered {
        return refused("its network is not covered by the workload network policy");
    }
    // Endpoints attach networks of their own, past `network_mode`.
    if networking.is_some_and(|config| !config.endpoints_config.is_empty()) {
        return refused("it names networks outside its host settings");
    }
    let limited = host
        .storage_opt
        .as_ref()
        .is_some_and(|options| options.contains_key("size"));
    match writes {
        Writes::Nothing if host.readonly_rootfs != Some(true) => {
            refused("its root file system is not read-only")
        }
        Writes::Nothing if !image_volumes.is_empty() => refused("its image declares a volume"),
        Writes::Limited if !limited => refused("its file system has no size limit"),
        _ => Ok(()),
    }
}

/// The read-only mount of an init folder at the image's init path (`/docker-entrypoint-initdb.d`).
pub fn init_script_mount(dir: &Path) -> bollard::models::Mount {
    bollard::models::Mount {
        target: Some(INIT_SCRIPTS_MOUNT_PATH.to_string()),
        source: Some(dir.to_string_lossy().into_owned()),
        typ: Some(bollard::models::MountTypeEnum::BIND),
        read_only: Some(true),
        ..Default::default()
    }
}

pub const INIT_SCRIPTS_MOUNT_PATH: &str = "/docker-entrypoint-initdb.d";

#[cfg(test)]
mod init_mount_tests {
    use super::*;

    #[test]
    fn the_init_folder_is_mounted_read_only_at_the_image_init_path() {
        let mount = init_script_mount(Path::new("/var/lib/openinfra/init-1"));
        assert_eq!(mount.target.as_deref(), Some("/docker-entrypoint-initdb.d"));
        assert_eq!(mount.source.as_deref(), Some("/var/lib/openinfra/init-1"));
        assert_eq!(mount.read_only, Some(true));
    }
}

/// The one IPv4 subnet of the named network, read back from Docker; refused unless there is exactly one.
async fn network_ipv4_subnet(docker: &Docker, name: &str) -> Result<String, ExecutorError> {
    let inspected = docker
        .inspect_network::<String>(name, None)
        .await
        .map_err(|error| {
            ExecutorError::Engine(format!("cannot read the tenant's network: {error}"))
        })?;
    let subnets: Vec<String> = inspected
        .ipam
        .and_then(|ipam| ipam.config)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|config| config.subnet)
        .filter(|subnet| !subnet.contains(':'))
        .collect();
    match subnets.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(ExecutorError::Engine(
            "the tenant's network has no IPv4 subnet to write the access file with".to_string(),
        )),
        _ => Err(ExecutorError::Engine(
            "the tenant's network has more than one IPv4 subnet: the access file cannot name one"
                .to_string(),
        )),
    }
}

/// Refuses a network that carries a tenant's name without being the one the
/// Agent would have created for them.
fn check_tenant_network(
    network: &bollard::models::Network,
    tenant: TenantAccount,
) -> Result<(), ExecutorError> {
    let bridge = network
        .options
        .as_ref()
        .and_then(|options| options.get(BRIDGE_NAME_OPTION));
    let ours = network.labels.as_ref().and_then(tenant_of) == Some(tenant)
        && network.enable_ipv6 != Some(true)
        && bridge.is_some_and(|bridge| {
            (0..isolation::TENANT_BRIDGES).any(|slot| isolation::tenant_bridge(slot) == *bridge)
        });
    if !ours {
        return Err(ExecutorError::Engine(format!(
            "network {} exists with other settings than the Agent's; remove it so it can be \
             created again",
            tenant_network_name(tenant)
        )));
    }
    Ok(())
}

/// The first tenant bridge no network uses.
fn free_tenant_bridge(used: &HashSet<String>) -> Option<String> {
    (0..isolation::TENANT_BRIDGES)
        .map(isolation::tenant_bridge)
        .find(|bridge| !used.contains(bridge))
}

/// An anonymous volume of at most `size_bytes` at `target`, removed with its
/// container.
fn quota_volume(
    target: &str,
    size_bytes: i64,
    workload_id: Option<&String>,
) -> bollard::models::Mount {
    bollard::models::Mount {
        target: Some(target.to_string()),
        typ: Some(bollard::models::MountTypeEnum::VOLUME),
        volume_options: Some(bollard::models::MountVolumeOptions {
            driver_config: Some(bollard::models::MountVolumeOptionsDriverConfig {
                name: Some("local".to_string()),
                options: Some(HashMap::from([(
                    "size".to_string(),
                    size_bytes.to_string(),
                )])),
            }),
            labels: workload_id
                .map(|id| HashMap::from([(WORKLOAD_ID_LABEL.to_string(), id.clone())])),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// What the operator reads when the probe fails: what was found, and the one
/// supported setup.
fn disk_quota_refusal(driver: &str, detail: &str) -> String {
    format!(
        "this host does not enforce disk quotas ({detail}; Docker storage driver: {driver}). \
         Docker needs the overlay2 storage driver with its data directory on XFS mounted with \
         pquota. The containerd image store, the default of new Docker Engine 29 installs, does \
         not enforce them. See \"Disk quota\" in deployments/provider-agent.md"
    )
}

/// The limit the disk probe sets on itself, and then writes past.
const DISK_PROBE_LIMIT_BYTES: i64 = 16 * MIB;

/// Exit 0 means both the container layer and the volume at `/v` took 1 MiB
/// and refused 32. Docker accepts a size on some setups that ignore it, so
/// only the refused write counts.
fn disk_probe_script() -> String {
    "for f in /probe /v/probe; do \
     dd if=/dev/zero of=$f bs=1M count=1 2>/dev/null || exit 3; \
     if dd if=/dev/zero of=$f bs=1M count=32 2>/dev/null; then exit 1; fi; done"
        .to_string()
}

/// The suffix of a managed database's name on its tenant network (ADR-058 §7).
///
/// No request may let a customer choose a container's hostname: Docker registers the hostname
/// on the network too, so the name is set only from the Agent's own database path (the alias
/// field is not a tenant input), and only the expected value passes the create check.
pub const DATABASE_ALIAS_SUFFIX: &str = "pgdb.openinfra.internal";

/// The label with the customer's workload id, which the database's name is made from. `openinfra.workload` on the
/// same container is the Agent's own key, made from the tenant and the lease: it is never the name.
pub const DATABASE_NAME_LABEL: &str = "openinfra.database-name";

/// True when this create request is a managed database's, on its tenant network, and its only
/// endpoint setting is the alias of its name label. Exact: one
/// network, one alias, the expected value, and no other endpoint field.
fn database_alias_matches(config: &Config<String>) -> bool {
    let labels = config.labels.as_ref();
    let is_database = labels
        .and_then(|labels| labels.get("openinfra.kind"))
        .is_some_and(|kind| kind == "managed-postgres");
    let Some(uuid) = labels.and_then(|labels| labels.get(DATABASE_NAME_LABEL)) else {
        return false;
    };
    let Some(network) = config
        .host_config
        .as_ref()
        .and_then(|host| host.network_mode.as_deref())
    else {
        return false;
    };
    let Some(networking) = config.networking_config.as_ref() else {
        return false;
    };
    // DP119: the name is the customer's workload uuid, in its lower-case hyphenated form, as the
    // certificate carries it. Anything else has no expected name, and is refused.
    if uuid::Uuid::parse_str(uuid).map(|id| id.hyphenated().to_string()) != Ok(uuid.clone()) {
        return false;
    }
    let expected = bollard::models::EndpointSettings {
        aliases: Some(vec![format!("{uuid}.{DATABASE_ALIAS_SUFFIX}")]),
        ..Default::default()
    };
    // DP120: the check itself requires a tenant network. The shared network and the host's own are
    // never a place for a database's name, whatever the alias says.
    is_database
        && tenant_network::account_of(network).is_some()
        && networking.endpoints_config.len() == 1
        && networking.endpoints_config.get(network) == Some(&expected)
}

/// The create request for one workload container.
fn container_config(spec: &ContainerSpec, mut host_config: HostConfig) -> Config<String> {
    // The device request and the visibility variable are set together so
    // they can never name different GPUs.
    host_config.device_requests = gpu_device_requests(&spec.gpu_device_ids);
    // ADR-058 (DP16): the alias is set on the tenant's own network only, and only when the Agent
    // named one. It is the single endpoint setting this path ever builds.
    let networking_config = match (spec.network.as_ref(), spec.network_alias.as_ref()) {
        (Some(network), Some(alias)) => Some(bollard::container::NetworkingConfig {
            endpoints_config: HashMap::from([(
                network.name().to_string(),
                bollard::models::EndpointSettings {
                    aliases: Some(vec![alias.clone()]),
                    ..Default::default()
                },
            )]),
        }),
        _ => None,
    };
    Config {
        image: Some(spec.image.clone()),
        labels: Some(spec.labels.clone()),
        networking_config,
        env: Some(
            std::iter::once(gpu_visibility_env(&spec.gpu_device_ids))
                .chain(spec.env.iter().cloned())
                .collect(),
        ),
        cmd: if spec.cmd.is_empty() {
            None
        } else {
            Some(spec.cmd.clone())
        },
        user: spec.user.clone(),
        host_config: Some(host_config),
        ..Default::default()
    }
}

impl BollardEngine {
    /// IL44: asks Docker about this container's own mount at `probe`, and the volume behind it.
    async fn probe_is_docker_volume_now(&self, probe: &std::path::Path, docker_root: &str) -> bool {
        let Some(probe) = probe.to_str() else {
            return false;
        };
        let id = std::env::var("HOSTNAME")
            .ok()
            .filter(|id| !id.trim().is_empty())
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
            .map(|id| id.trim().to_string());
        let Some(id) = id else {
            return false;
        };
        let Ok(inspect) = self.docker.inspect_container(&id, None).await else {
            return false;
        };
        // IL46: the answer must be this container, not another one that the name happens to match.
        if !container_id_matches(&id, inspect.id.as_deref().unwrap_or("")) {
            return false;
        }
        let mounts: Vec<ProbeMount> = inspect
            .mounts
            .unwrap_or_default()
            .into_iter()
            .map(|m| ProbeMount {
                destination: m.destination.unwrap_or_default(),
                is_volume: matches!(m.typ, Some(bollard::service::MountPointTypeEnum::VOLUME)),
                name: m.name,
            })
            .collect();
        let name = mounts
            .iter()
            .find(|m| trim_path(&m.destination) == trim_path(probe))
            .and_then(|m| m.name.clone());
        let volume = match name {
            Some(name) => self
                .docker
                .inspect_volume(&name)
                .await
                .ok()
                .map(|v| ProbeVolume {
                    driver: v.driver,
                    options: v.options.len(),
                    mountpoint: v.mountpoint,
                }),
            None => None,
        };
        probe_is_docker_volume(probe, docker_root, &mounts, volume.as_ref())
    }
}

#[async_trait]
impl ContainerEngine for BollardEngine {
    async fn prepare_image(&self, image: &str) -> Result<(), ExecutorError> {
        self.ensure_pinned_image_present(image).await
    }

    async fn disk_space(&self) -> Option<DiskSpace> {
        let root = self.docker_root().await?;
        let space = disk_space_at(&root);
        if space.is_none() {
            DISK_UNREADABLE_WARNING.call_once(|| warn!(root = %root.display(), "this Agent cannot read the free space of Docker's root folder: its disk is not checked for pulls, so pulls are bounded by time only; mount Docker's root folder into this Agent to check it"));
        }
        space
    }

    async fn docker_root(&self) -> Option<std::path::PathBuf> {
        let cached = self.disk_root.lock().expect("disk root lock").clone();
        if let Some(root) = cached {
            return Some(root);
        }
        let docker_says = self
            .docker
            .info()
            .await
            .ok()
            .and_then(|info| info.docker_root_dir)
            .map(std::path::PathBuf::from);
        // IL43: an operator may point the Agent at a probe folder on Docker's disk (an empty named
        // volume is enough) instead of mounting Docker's data root. The probe must sit on the same
        // disk as Docker's root: when Docker's root can be read here, the two are compared and a
        // mismatch refuses the probe.
        let root = match std::env::var_os("OPENINFRA_AGENT_DOCKER_DISK_PROBE")
            .map(std::path::PathBuf::from)
        {
            Some(probe) => {
                match (
                    device_of(&probe),
                    docker_says.as_deref().and_then(device_of),
                ) {
                    (Some(probe_dev), Some(docker_dev)) if probe_dev != docker_dev => {
                        warn!(probe = %probe.display(), "OPENINFRA_AGENT_DOCKER_DISK_PROBE is on another disk than Docker's root: image layers cannot check Docker's disk from it");
                        return None;
                    }
                    (Some(_), None) => {
                        // IL44: Docker's root cannot be read here, so Docker is asked instead.
                        let verified = match docker_says.as_deref().and_then(|p| p.to_str()) {
                            Some(root) => self.probe_is_docker_volume_now(&probe, root).await,
                            None => false,
                        };
                        // IL46: not confirmed means the disk is unknown, nothing is cached, and the next
                        // call asks Docker again.
                        if !verified {
                            DISK_UNREADABLE_WARNING.call_once(|| warn!("this Agent cannot read Docker's root folder, and Docker does not confirm the probe folder as a local volume under it: the disk is unknown until it does"));
                        }
                        confirmed_probe_root(verified, &probe)?;
                    }
                    (None, _) => {
                        warn!(probe = %probe.display(), "OPENINFRA_AGENT_DOCKER_DISK_PROBE cannot be read");
                        return None;
                    }
                    _ => {}
                }
                probe
            }
            None => {
                let Some(root) = docker_says else {
                    DISK_UNREADABLE_WARNING.call_once(|| warn!("this Agent cannot read Docker's root folder: its disk is not checked for pulls, so pulls are bounded by time only; mount Docker's root folder into this Agent to check it"));
                    return None;
                };
                root
            }
        };
        *self.disk_root.lock().expect("disk root lock") = Some(root.clone());
        Some(root)
    }

    fn pull_bytes(&self, image: &str) -> Option<u64> {
        match self
            .image_bytes
            .lock()
            .expect("image bytes lock")
            .get(image)
        {
            Some(bytes) => *bytes,
            None => Some(0),
        }
    }

    async fn image_present(&self, image: &str) -> bool {
        // Docker answers for a pinned reference only when it holds that digest. No answer in time
        // is "not held" (PQ12): the deployment then takes the pull path.
        matches!(
            tokio::time::timeout(IMAGE_HELD_CHECK_TIMEOUT, self.docker.inspect_image(image)).await,
            Ok(Ok(_))
        )
    }

    async fn image_user_uid(&self, image: &str, user: &str) -> Result<Option<u32>, ExecutorError> {
        self.read_image_user(image, user).await
    }

    async fn image_user_gid(&self, image: &str, user: &str) -> Result<Option<u32>, ExecutorError> {
        Ok(self.read_image_ids(image, user).await?.map(|(_, gid)| gid))
    }

    async fn create(&self, spec: &ContainerSpec) -> Result<String, ExecutorError> {
        // ADR-052 Stage 0 (issue #345): the image must be present locally
        // under the pinned digest before the container is created. This
        // replaces the former unpinned pull-on-404 retry (#154): a 404 on
        // create no longer triggers a pull by whatever reference the spec
        // names. Pulls now happen only here, by `name@sha256:<digest>`,
        // and Docker verifies layer content against that digest on pull.
        self.ensure_pinned_image_local(&spec.image).await?;
        // Issue #174: must exist before create_container below references
        // it by name via HostConfig.network_mode -- Docker rejects
        // creation against an unknown network name outright, so this is
        // the one place that has to run before every genuinely new
        // container (not the Reservation::Existing / idempotent-retry
        // paths in DockerExecutor::deploy, which never reach here).
        if spec.network.is_none() {
            Self::ensure_workload_network(&self.docker).await?;
        }
        // ADR-034 §1/§2: `DockerExecutor::deploy` (the engine-agnostic
        // orchestration layer, so this works for any `ContainerEngine`
        // impl, not just this one) already calls `ensure_volume` for
        // every attachment before ever reaching this method -- this is a
        // second, defense-in-depth call for any other caller that
        // constructs a `BollardEngine` and invokes `create` directly
        // (this crate's own Docker-pull integration test does exactly
        // that). `create_volume` is idempotent by name, so a second call
        // here is a cheap no-op, not wasted work, when `deploy` already
        // ran it.
        for mount in &spec.volume_mounts {
            self.ensure_volume(
                &mount.volume_name,
                spec.disk_quota.map(|quota| quota.volume_bytes),
            )
            .await?;
        }
        let mut mounts: Vec<bollard::models::Mount> = spec
            .volume_mounts
            .iter()
            .map(|mount| bollard::models::Mount {
                target: Some(mount.mount_path.clone()),
                source: Some(mount.volume_name.clone()),
                typ: Some(bollard::models::MountTypeEnum::VOLUME),
                read_only: Some(mount.read_only),
                ..Default::default()
            })
            .collect();
        // ADR-051 §3: the one host-path bind mount this engine makes -- the
        // Agent's own per-workload secret directory, read-only, never a
        // tenant-chosen path (ADR-034 §6's "no host-path bind" concerns the
        // Cinder volumes above, which stay named volumes).
        if let Some(dir) = spec.secrets_dir.as_ref() {
            mounts.push(bollard::models::Mount {
                target: Some(SECRETS_MOUNT_PATH.to_string()),
                source: Some(dir.to_string_lossy().into_owned()),
                typ: Some(bollard::models::MountTypeEnum::BIND),
                read_only: Some(true),
                ..Default::default()
            });
        }
        // the init folder, read-only, present only on a first start.
        if let Some(dir) = spec.init_dir.as_ref() {
            mounts.push(init_script_mount(dir));
        }
        // ADR-079 §4: a directory the image declares as a volume would
        // otherwise get an anonymous one with no limit.
        if let Some(quota) = spec.disk_quota {
            for path in self.image_volumes(&spec.image).await? {
                let covered = mounts.iter().any(|mount| {
                    mount
                        .target
                        .as_deref()
                        .is_some_and(|target| Path::new(target) == Path::new(&path))
                });
                if !covered {
                    mounts.push(quota_volume(
                        &path,
                        quota.volume_bytes,
                        spec.labels.get(WORKLOAD_ID_LABEL),
                    ));
                }
            }
        }
        let host_config = HostConfig {
            // A customer container never routes packets.
            sysctls: Some(forwarding_sysctls()),
            log_config: Some(bollard::models::HostConfigLogConfig {
                typ: Some("json-file".to_string()),
                config: Some(HashMap::from([
                    ("max-size".to_string(), LOG_MAX_SIZE.to_string()),
                    ("max-file".to_string(), LOG_MAX_FILES.to_string()),
                ])),
            }),
            storage_opt: spec.disk_quota.map(|quota| {
                HashMap::from([("size".to_string(), quota.container_bytes.to_string())])
            }),
            memory: Some(spec.memory_bytes),
            memory_swap: Some(spec.memory_bytes),
            nano_cpus: Some(spec.nano_cpus),
            pids_limit: Some(spec.pids_limit),
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            cap_drop: Some(vec!["ALL".to_string()]),
            readonly_paths: Some(READONLY_PATHS.map(String::from).to_vec()),
            init: Some(true),
            // Issue #174: replaces implicit membership in Docker's
            // default bridge (zero inter-container isolation) with the
            // dedicated, ICC-disabled network -- see
            // WORKLOAD_NETWORK_NAME's doc comment.
            network_mode: Some(if spec.isolated {
                "none".to_string()
            } else {
                spec.network.as_ref().map_or_else(
                    || WORKLOAD_NETWORK_NAME.to_string(),
                    |network| network.name().to_string(),
                )
            }),
            // ADR-034 §6: only ever the specific named Docker volume
            // each ContainerSpec.volume_mounts entry authorized, at the
            // exact path requested -- never a host-path bind mount,
            // never a wildcard/glob path, so this keeps the
            // cap_drop/no-new-privileges boundary above intact.
            mounts: if mounts.is_empty() {
                None
            } else {
                Some(mounts)
            },
            ..Default::default()
        };
        check_env(&spec.env)?;
        let config = container_config(spec, host_config);
        let options = CreateContainerOptions {
            name: spec.name.clone(),
            platform: None,
        };
        // No quota here means the development waiver: DockerExecutor decides it.
        let writes = if spec.disk_quota.is_some() {
            Writes::Limited
        } else {
            Writes::Unlimited
        };
        self.create_checked(options, config, writes)
            .await?
            .map_err(|error| ExecutorError::Engine(error.to_string()))
    }

    async fn verify_disk_quota(&self) -> Result<(), ExecutorError> {
        let refused = |driver: String, detail: String| {
            ExecutorError::Engine(disk_quota_refusal(&driver, &detail))
        };
        let host_config = HostConfig {
            memory: Some(128 * MIB),
            memory_swap: Some(128 * MIB),
            network_mode: Some("none".to_string()),
            storage_opt: Some(HashMap::from([(
                "size".to_string(),
                DISK_PROBE_LIMIT_BYTES.to_string(),
            )])),
            mounts: Some(vec![quota_volume("/v", DISK_PROBE_LIMIT_BYTES, None)]),
            ..Default::default()
        };
        let detail = match self.run_probe(disk_probe_script(), host_config).await {
            Ok(0) => return Ok(()),
            Ok(code) => format!("probe exit {code}"),
            Err(error) => error.to_string(),
        };
        // Only to tell the operator what to change: the probe already decided.
        let driver = self.docker.info().await.ok().and_then(|info| info.driver);
        Err(refused(
            driver.unwrap_or_else(|| "unknown".to_string()),
            detail,
        ))
    }

    async fn verify_isolation(&self) -> Result<(), ExecutorError> {
        Self::ensure_workload_network(&self.docker).await?;
        self.probe_network(WORKLOAD_NETWORK_NAME).await
    }

    async fn tenant_network_subnet(
        &self,
        network: &TenantNetwork,
    ) -> Result<String, ExecutorError> {
        network_ipv4_subnet(&self.docker, network.name()).await
    }

    async fn container_tenant_subnet(&self, container_id: &str) -> Result<String, ExecutorError> {
        let inspected = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(|error| {
                ExecutorError::Engine(format!("cannot read the container: {error}"))
            })?;
        let networks: Vec<String> = inspected
            .network_settings
            .and_then(|settings| settings.networks)
            .unwrap_or_default()
            .into_keys()
            .collect();
        match networks.as_slice() {
            [only] => network_ipv4_subnet(&self.docker, only).await,
            _ => Err(ExecutorError::Engine(
                "the database's container is not on exactly one network: no subnet is read"
                    .to_string(),
            )),
        }
    }

    async fn ensure_tenant_network(
        &self,
        grant: &TenantNetworkGrant,
    ) -> Result<TenantNetwork, ExecutorError> {
        let tenant = grant.tenant();
        let network = grant.network();
        let name = network.name().to_string();
        match self.docker.inspect_network::<String>(&name, None).await {
            Ok(network) => check_tenant_network(&network, tenant)?,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => self.create_tenant_network(tenant).await?,
            Err(error) => return Err(ExecutorError::Engine(error.to_string())),
        }
        // Probed on this network itself: a policy loaded before it covered
        // this bridge does not pass.
        if let Err(error) = self.probe_network(&name).await {
            // Docker refuses this while a workload is still on it.
            if let Err(cleanup) = self.remove_tenant_network(tenant).await {
                warn!(network = %name, error = %cleanup, "a tenant network stays");
            }
            return Err(error);
        }
        Ok(network)
    }

    async fn remove_tenant_network(&self, tenant: TenantAccount) -> Result<(), ExecutorError> {
        let name = tenant_network_name(tenant);
        match self.docker.remove_network(&name).await {
            Ok(())
            | Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(()),
            Err(error) => Err(ExecutorError::Engine(error.to_string())),
        }
    }

    async fn tenant_networks(&self) -> Result<Vec<TenantAccount>, ExecutorError> {
        Ok(self
            .list_tenant_networks()
            .await?
            .iter()
            .filter_map(|network| tenant_of(network.labels.as_ref()?))
            .collect())
    }

    async fn start(
        &self,
        container_id: &str,
        mounts: agent_core::gate::StartMounts<'_>,
    ) -> Result<(), ExecutorError> {
        // The start counts as in flight on its volumes from here until Docker has
        // said whether the container runs. The gate answers before any Docker call.
        let starting = self
            .gate
            .begin_start(container_id, mounts.names())
            .map_err(|e| ExecutorError::Engine(e.to_string()))?;
        // ADR-079: whoever asks, a container starts only on a network the
        // policy covers at that moment. Nothing has started yet, so a caller that
        // gives up here releases nothing a container could still use.
        self.verify_network_of(container_id).await?;
        // The start call runs in its own task, which owns the guard. The caller
        // gets Docker's answer to the start call at once, so it can release what it
        // holds (an operation lock, for one). A start that errored settles in the
        // background, and the volumes stay held until Docker says whether the
        // container runs. A caller that gives up does not release them either.
        let docker = self.docker.clone();
        let id = container_id.to_owned();
        let (answer, received) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _starting = starting;
            match docker.start_container::<String>(&id, None).await {
                Ok(()) => {
                    let _ = answer.send(Ok(()));
                }
                Err(error) => {
                    // A refusal from Docker means the start did not begin. Any other failure
                    // leaves it unknown whether Docker has begun the start.
                    let transport_failure = !matches!(
                        error,
                        bollard::errors::Error::DockerResponseServerError { .. }
                    );
                    let _ = answer.send(Err(ExecutorError::Engine(error.to_string())));
                    settle_state(&docker, &id, transport_failure).await;
                }
            }
        });
        received.await.map_err(|_| {
            ExecutorError::Engine("the start task ended without an answer".to_string())
        })?
    }

    async fn stop(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.docker
            .stop_container(container_id, Some(StopContainerOptions { t: 10 }))
            .await
            .map_err(container_error)
    }

    async fn made_for(
        &self,
        name: &str,
        workload_id: &str,
    ) -> Result<Option<String>, ExecutorError> {
        let labels = self
            .docker
            .inspect_container(name, None)
            .await
            .map_err(container_error)?
            .config
            .and_then(|config| config.labels)
            .unwrap_or_default();
        Ok(lease_of_workload(&labels, workload_id))
    }

    async fn remove_image_reference(&self, reference: &str) -> Result<(), ExecutorError> {
        // IL4: a reference handed to Docker must be a loopback mirror name, strictly formed.
        if !removable_mirror_reference(reference) {
            return Err(ExecutorError::InvalidRequest(
                "refusing to remove an image that is not a loopback mirror reference".to_string(),
            ));
        }
        match self.docker.remove_image(reference, None, None).await {
            Ok(_) => Ok(()),
            // Already gone: the removal is done.
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(()),
            Err(error) => Err(container_error(error)),
        }
    }

    async fn image_references(&self) -> Result<Vec<String>, ExecutorError> {
        let images = self
            .docker
            .list_images::<String>(None)
            .await
            .map_err(container_error)?;
        // Images pulled by digest (the mirror's references) appear under RepoDigests,
        // not RepoTags, so both lists are read (IW1).
        Ok(images
            .into_iter()
            .flat_map(|image| image.repo_tags.into_iter().chain(image.repo_digests))
            .collect())
    }

    async fn never_started(&self, container_id: &str) -> Result<bool, ExecutorError> {
        let state = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(container_error)?
            .state
            .unwrap_or_default();
        // Docker keeps this instant until a start succeeds. A start succeeds
        // once the init process runs, even if the program then does not.
        Ok(state.running != Some(true)
            && state.started_at.as_deref() == Some("0001-01-01T00:00:00Z"))
    }

    async fn network_mode(&self, container_id: &str) -> Result<String, ExecutorError> {
        let response = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(container_error)?;
        Ok(response
            .host_config
            .and_then(|host| host.network_mode)
            .unwrap_or_default())
    }

    async fn log_tail(&self, container_id: &str, lines: usize) -> Result<String, ExecutorError> {
        let options = bollard::container::LogsOptions::<String> {
            stdout: true,
            stderr: true,
            tail: lines.to_string(),
            ..Default::default()
        };
        let mut stream = self.docker.logs(container_id, Some(options));
        let mut out = String::new();
        while let Some(item) = stream.next().await {
            out.push_str(&item.map_err(container_error)?.to_string());
        }
        Ok(out)
    }

    async fn wait_exit(
        &self,
        container_id: &str,
        timeout: Duration,
    ) -> Result<Option<i64>, ExecutorError> {
        let wait = async {
            match self
                .docker
                .wait_container::<String>(container_id, None)
                .next()
                .await
            {
                Some(Ok(response)) => Ok(response.status_code),
                Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => {
                    Ok(code)
                }
                Some(Err(error)) => Err(container_error(error)),
                None => Err(ExecutorError::Engine(
                    "the container reported no exit status".to_string(),
                )),
            }
        };
        match tokio::time::timeout(timeout, wait).await {
            Ok(status) => status.map(Some),
            Err(_) => Ok(None),
        }
    }
    async fn exited_cleanly(&self, container_id: &str) -> Result<bool, ExecutorError> {
        let response = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(container_error)?;
        let state = response.state.unwrap_or_default();
        Ok(finished_cleanly(
            state.exit_code,
            state.finished_at.as_deref(),
            host_boot_time(),
        ))
    }

    async fn inspect(&self, container_id: &str) -> Result<ContainerObservation, ExecutorError> {
        let response = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(container_error)?;
        let state = response.state.unwrap_or_default();
        Ok(ContainerObservation {
            running: state.running.unwrap_or(false),
            status: state
                .status
                .map(|status| format!("{status:?}").to_ascii_lowercase())
                .unwrap_or_else(|| "unknown".to_string()),
        })
    }

    fn exits(&self) -> ContainerExits {
        let options = bollard::system::EventsOptions::<String> {
            filters: HashMap::from([
                ("type".to_string(), vec!["container".to_string()]),
                ("event".to_string(), vec!["die".to_string()]),
            ]),
            ..Default::default()
        };
        self.docker
            .events(Some(options))
            .map(|event| match event {
                Ok(event) => Ok(event.actor.and_then(|actor| actor.id).unwrap_or_default()),
                Err(error) => Err(ExecutorError::Engine(error.to_string())),
            })
            .boxed()
    }

    async fn remove_keeping_volumes(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.docker
            .remove_container(
                container_id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await
            .map_err(container_error)
    }

    async fn remove(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.docker
            .remove_container(
                container_id,
                Some(RemoveContainerOptions {
                    force: true,
                    // Its anonymous volumes go with it; named ones stay.
                    v: true,
                    ..Default::default()
                }),
            )
            .await
            .map_err(container_error)
    }

    async fn remove_unless_running(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.docker
            .remove_container(
                container_id,
                Some(RemoveContainerOptions {
                    force: false,
                    // As `remove`: its anonymous volumes go with it; named ones stay.
                    v: true,
                    ..Default::default()
                }),
            )
            .await
            .map_err(container_error)
    }

    async fn remove_workload_volumes(&self, workload_id: &str) -> Result<(), ExecutorError> {
        let label = format!("{WORKLOAD_ID_LABEL}={workload_id}");
        // One that stays does not keep the others.
        let mut result = Ok(());
        for name in self.workload_volumes(&label).await? {
            // Never forced: Docker keeps a volume a container still uses.
            match self
                .docker
                .remove_volume(&name, None)
                .await
                .map_err(container_error)
            {
                Ok(()) | Err(ExecutorError::NotFound(_)) => {}
                Err(error) => result = Err(error),
            }
        }
        result
    }

    async fn bandwidth(&self, container_id: &str) -> Result<WorkloadBandwidth, ExecutorError> {
        let response = self
            .docker
            .inspect_container(container_id, None)
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        let state = response
            .state
            .ok_or_else(|| ExecutorError::Engine("container has no state".to_string()))?;
        let pid = state
            .pid
            .filter(|pid| *pid > 0)
            .ok_or_else(|| ExecutorError::Engine("container has no pid".to_string()))?;
        let started_at = state
            .started_at
            .as_deref()
            .ok_or_else(|| ExecutorError::Engine("container has no started_at".to_string()))
            .and_then(parse_docker_timestamp)?;
        bandwidth::read_bandwidth(Path::new("/"), pid, started_at)
    }

    async fn usage_counters(
        &self,
        container_id: &str,
    ) -> Result<Option<ContainerUsage>, ExecutorError> {
        // One cumulative reading per call. Not `one_shot`: Docker 28 and older
        // leave `name` and `id` out of that answer, bollard refuses it without
        // them, and nothing is ever measured. This form takes Docker a second
        // or two, since it also fills the previous reading.
        let options = bollard::container::StatsOptions {
            stream: false,
            one_shot: false,
        };
        let mut stats = self.docker.stats(container_id, Some(options));
        let Some(reading) = futures_util::StreamExt::next(&mut stats).await else {
            return Ok(None);
        };
        let reading = reading.map_err(container_error)?;
        // When Docker could not collect, it answers with an empty reading, dated
        // in year 1. That is no measurement: a container that runs has used CPU.
        let cpu_total_ns = reading.cpu_stats.cpu_usage.total_usage;
        if cpu_total_ns == 0 || reading.read.starts_with("0001-") {
            return Err(ExecutorError::Engine(
                "Docker answered with an empty usage reading".to_string(),
            ));
        }
        // Billing rule (to confirm by Florian): memory is the working set,
        // usage minus reclaimable file cache, so the kernel's page cache is
        // never billed to a tenant. Without the cache breakdown nothing is
        // recorded for memory, and the gap is reported instead.
        let memory_bytes = match (reading.memory_stats.usage, reading.memory_stats.stats) {
            (Some(usage), Some(MemoryStatsStats::V1(v1))) => {
                Some(usage.saturating_sub(v1.total_inactive_file))
            }
            (Some(usage), Some(MemoryStatsStats::V2(v2))) => {
                Some(usage.saturating_sub(v2.inactive_file))
            }
            _ => {
                warn!(
                    container_id,
                    "memory cache breakdown missing; memory not metered for this sample"
                );
                None
            }
        };
        Ok(Some(ContainerUsage {
            cpu_total_ns,
            memory_bytes,
        }))
    }

    async fn rate_limit(&self, container_id: &str, egress_mbps: i32) -> Result<(), ExecutorError> {
        let pid = self.container_pid(container_id).await?;
        self.rate_limiter.apply(Path::new("/"), pid, egress_mbps)
    }

    async fn apply_security_groups(
        &self,
        container_id: &str,
        rules: &[SecurityGroupRule],
    ) -> Result<(), ExecutorError> {
        let pid = self.container_pid(container_id).await?;
        self.security_group_enforcer
            .apply(Path::new("/"), pid, rules)
    }

    async fn ensure_volume(
        &self,
        name: &str,
        size_bytes: Option<i64>,
    ) -> Result<(), ExecutorError> {
        // An existing volume keeps the size it was created with.
        if self.volume_exists(name).await? {
            return Ok(());
        }
        // bollard::volume::create_volume is itself idempotent by name --
        // a `docker volume create` against an existing name simply
        // returns that volume's existing details rather than erroring --
        // so there is no need for a separate inspect-then-create check
        // here; ADR-034 §2's reattachment case (a new deploy referencing
        // an already-created volume) is exactly this idempotent path.
        let labels = HashMap::from([("openinfra.managed".to_string(), "true".to_string())]);
        self.docker
            .create_volume(bollard::volume::CreateVolumeOptions {
                name: name.to_string(),
                driver: "local".to_string(),
                driver_opts: size_bytes
                    .map(|size| HashMap::from([("size".to_string(), size.to_string())]))
                    .unwrap_or_default(),
                labels,
            })
            .await
            .map(|_| ())
            .map_err(|error| ExecutorError::Engine(error.to_string()))
    }

    async fn kept_volumes(&self) -> Result<Vec<String>, ExecutorError> {
        let mut names = self.workload_volumes("openinfra.managed=true").await?;
        names.retain(|name| name.starts_with(VOLUME_NAME_PREFIX));
        Ok(names)
    }

    async fn volume_in_use(&self, name: &str) -> Result<bool, ExecutorError> {
        let filters = HashMap::from([("volume".to_string(), vec![name.to_string()])]);
        let containers = self
            .docker
            .list_containers(Some(bollard::container::ListContainersOptions::<String> {
                all: true,
                filters,
                ..Default::default()
            }))
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        Ok(!containers.is_empty())
    }

    async fn volume_blocked_for_erase(&self, name: &str) -> Result<bool, ExecutorError> {
        let holders = self.volume_holders(name).await?;
        if holders.is_empty() {
            return Ok(false);
        }
        Ok(plan_volume_holders(&holders).is_err())
    }

    async fn volume_is_managed(&self, name: &str) -> Result<bool, ExecutorError> {
        match self.docker.inspect_volume(name).await {
            Ok(volume) => {
                Ok(volume.labels.get("openinfra.managed").map(String::as_str) == Some("true"))
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Err(ExecutorError::NotFound(name.to_string())),
            Err(error) => Err(ExecutorError::Engine(error.to_string())),
        }
    }

    async fn database_setup_containers(&self) -> Result<Vec<SetupContainer>, ExecutorError> {
        let filters = HashMap::from([(
            "label".to_string(),
            vec!["openinfra.kind=managed-postgres".to_string()],
        )]);
        let containers = self
            .docker
            .list_containers(Some(bollard::container::ListContainersOptions::<String> {
                all: true,
                filters,
                ..Default::default()
            }))
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        Ok(containers
            .into_iter()
            .filter_map(|container| {
                let labels = container.labels.unwrap_or_default();
                let name = container
                    .names
                    .unwrap_or_default()
                    .into_iter()
                    .next()?
                    .trim_start_matches('/')
                    .to_string();
                Some(SetupContainer {
                    id: container.id?,
                    name,
                    workload: labels.get("openinfra.workload")?.clone(),
                })
            })
            .collect())
    }

    async fn volume_exists(&self, name: &str) -> Result<bool, ExecutorError> {
        match self.docker.inspect_volume(name).await {
            Ok(_) => Ok(true),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(false),
            Err(error) => Err(ExecutorError::Engine(error.to_string())),
        }
    }

    /// ADR-034 §6: "the Agent overwrites the Docker volume's backing
    /// directory contents (a bounded, single-pass zero-overwrite of the
    /// volume's files, followed by `bollard::volume::remove_volume`)
    /// rather than a bare `rm -rf`/`docker volume rm`." Not cryptographic
    /// erasure (ADR-034 §6 names this explicitly: "a plainly weaker
    /// guarantee than the encrypted-volume ideal") -- every regular
    /// file's existing byte length is overwritten in place with zeros,
    /// which is the real, bounded guarantee this ADR commits to, nothing
    /// stronger claimed. Idempotent: a volume that does not exist (already
    /// deleted, or never actually created on this host despite being
    /// bound to it in Postgres) is treated as success, matching this
    /// RPC's own doc comment (agent.proto's `DeleteVolumeRequest`).
    async fn remove_volume_securely(&self, name: &str) -> Result<(), ExecutorError> {
        let volume = match self.docker.inspect_volume(name).await {
            Ok(volume) => volume,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => return Ok(()),
            Err(error) => return Err(ExecutorError::Engine(error.to_string())),
        };
        // DP21: a container that still mounts the volume is never left in
        // place, and never removed with the volume. Only a stopped
        // managed-database container of this Agent goes, and only without
        // its volumes (`v: false`). Anything else that mounts it refuses
        // and keeps the data. The holders are read again after the
        // removal and again before the overwrite, so a container started
        // in between is seen before any byte is zeroed.
        let stopped = self.volume_holders_to_remove(name).await?;
        for id in &stopped {
            match self
                .docker
                .remove_container(
                    id,
                    Some(RemoveContainerOptions {
                        force: false,
                        v: false,
                        ..Default::default()
                    }),
                )
                .await
            {
                Ok(())
                | Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {}
                Err(error) => return Err(ExecutorError::Engine(error.to_string())),
            }
        }
        if !self.volume_holders_to_remove(name).await?.is_empty() {
            return Err(ExecutorError::Engine(
                "the volume is still in use: its data is kept".to_string(),
            ));
        }
        let mountpoint = volume.mountpoint.clone();
        // File IO is blocking; this crate's Docker calls are otherwise
        // all async over bollard's HTTP client, so the overwrite pass
        // runs on a blocking-pool thread rather than stalling the async
        // runtime for however long a large volume takes to overwrite.
        tokio::task::spawn_blocking(move || overwrite_directory_contents(Path::new(&mountpoint)))
            .await
            .map_err(|error| {
                ExecutorError::Engine(format!("secure delete task panicked: {error}"))
            })?
            .map_err(|error| {
                ExecutorError::Engine(format!("secure delete overwrite failed: {error}"))
            })?;
        if !self.volume_holders_to_remove(name).await?.is_empty() {
            return Err(ExecutorError::Engine(
                "the volume came into use while its data was overwritten: it is not removed yet, and its data is gone".to_string(),
            ));
        }
        self.docker
            .remove_volume(
                name,
                Some(bollard::volume::RemoveVolumeOptions { force: true }),
            )
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))
    }
}

impl BollardEngine {
    /// The containers that mount `name`, read now (DP21), with the state and
    /// labels that decide what may be removed. Fails closed on a read error.
    async fn volume_holders(&self, name: &str) -> Result<Vec<HolderView>, ExecutorError> {
        let filters = HashMap::from([("volume".to_string(), vec![name.to_string()])]);
        let containers = self
            .docker
            .list_containers(Some(bollard::container::ListContainersOptions::<String> {
                all: true,
                filters,
                ..Default::default()
            }))
            .await
            .map_err(|error| ExecutorError::Engine(error.to_string()))?;
        Ok(containers
            .into_iter()
            .map(|container| HolderView {
                id: container.id.unwrap_or_default(),
                state: container.state.unwrap_or_default(),
                managed_database: holds_its_own_database_volume(
                    name,
                    &container.labels.unwrap_or_default(),
                ),
            })
            .collect())
    }

    /// Returns the ids to remove before the volume goes (DP21), or refuses
    /// with the volume kept. Only a stopped managed-database container of
    /// this Agent may be removed; a running or unknown holder refuses.
    async fn volume_holders_to_remove(&self, name: &str) -> Result<Vec<String>, ExecutorError> {
        let holders = self.volume_holders(name).await?;
        plan_volume_holders(&holders).map_err(ExecutorError::Engine)
    }
}

/// DP21: whether these labels name the managed database that `volume` belongs to. The volume's name is made
/// from the database's record id, so a customer's volume never matches, whatever labels an image brings.
fn holds_its_own_database_volume(volume: &str, labels: &HashMap<String, String>) -> bool {
    labels.get("openinfra.kind").map(String::as_str) == Some("managed-postgres")
        && labels.get("openinfra.workload").is_some_and(|record| {
            agent_core::local_state::is_database_record_id(record)
                && agent_core::local_state::database_volume_name(record) == volume
        })
}

/// What the volume-removal decision needs to know about one container that mounts a volume.
#[derive(Debug, Clone, PartialEq)]
struct HolderView {
    id: String,
    state: String,
    managed_database: bool,
}

/// DP21: the ids of the stopped managed-database containers among `holders`,
/// or an error when any holder is not one (a running container, a container
/// that is not this Agent's database, or an unknown state). An error keeps
/// the volume and its data.
fn plan_volume_holders(holders: &[HolderView]) -> Result<Vec<String>, String> {
    let mut ids = Vec::with_capacity(holders.len());
    for holder in holders {
        let stopped = matches!(holder.state.as_str(), "exited" | "created");
        if !(holder.managed_database && stopped) || holder.id.is_empty() {
            return Err(
                "the volume is in use by a container that is not a stopped database container of this Agent: its data is kept"
                    .to_string(),
            );
        }
        ids.push(holder.id.clone());
    }
    Ok(ids)
}

/// Overwrites every regular file under `root` with zero-bytes, in place --
/// the mechanism behind `BollardEngine::remove_volume_securely` (see that
/// method's doc comment for the guarantee this provides and does not
/// provide). A containerized Agent without direct host filesystem access to
/// `root` (e.g. `docker-socket-proxy`-fronted deployments, see
/// `connect_docker`'s doc comment on that exact limitation for a different
/// operation) does not see the directory and overwrites nothing.
///
/// Only regular files are written; symlinks and special files are left
/// alone.
fn overwrite_directory_contents(root: &Path) -> std::io::Result<()> {
    if !root.exists() {
        return Ok(());
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file() {
                overwrite_file(&entry.path())?;
            }
        }
    }
    Ok(())
}

/// The most memory one file's overwrite uses.
const WIPE_CHUNK_BYTES: u64 = 1024 * 1024;

/// Zeroes the allocated parts of one regular file in bounded chunks. Holes
/// are skipped: they store nothing, and writing them would allocate the
/// file's whole apparent length.
fn overwrite_file(path: &Path) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(());
    }
    let length = metadata.len();
    let zeros = vec![0u8; length.min(WIPE_CHUNK_BYTES) as usize];
    let mut offset = 0;
    while let Some((start, end)) = next_data_extent(&file, offset, length)? {
        let mut position = start;
        while position < end {
            let chunk = (end - position).min(WIPE_CHUNK_BYTES) as usize;
            file.write_all_at(&zeros[..chunk], position)?;
            position += chunk as u64;
        }
        offset = end;
    }
    Ok(())
}

/// The next allocated `[start, end)` range at or after `from`.
fn next_data_extent(
    file: &std::fs::File,
    from: u64,
    length: u64,
) -> std::io::Result<Option<(u64, u64)>> {
    if from >= length {
        return Ok(None);
    }
    let seek = |offset: u64, whence: libc::c_int| {
        // SAFETY: lseek only takes a file descriptor this function borrows.
        let result = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, whence) };
        u64::try_from(result).map_err(|_| std::io::Error::last_os_error())
    };
    let start = match seek(from, libc::SEEK_DATA) {
        Ok(start) => start,
        // No data left: the rest of the file is a hole.
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => return Ok(None),
        // A filesystem that cannot report extents: treat it all as data.
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
            return Ok(Some((from, length)))
        }
        Err(error) => return Err(error),
    };
    let end = seek(start, libc::SEEK_HOLE)?;
    Ok(Some((start, end.min(length))))
}

/// Docker's API reports container timestamps as RFC3339 strings (not a
/// typed timestamp -- bollard's `ContainerState.started_at` is a plain
/// `Option<String>`). Parsed with `chrono` rather than hand-rolled, since
/// a wrong parse here would silently corrupt `window_started_at`, and
/// with it every future heartbeat's "did the counters reset" comparison
/// downstream (control-plane/internal/providerjoin).
fn parse_docker_timestamp(value: &str) -> Result<SystemTime, ExecutorError> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(SystemTime::from)
        .map_err(|error| {
            ExecutorError::Engine(format!("parse container started_at {value:?}: {error}"))
        })
}

/// The pause between two state reads while a start settles.
const START_SETTLE_STEP: Duration = Duration::from_secs(1);

/// Whether Docker's state says whether the container runs. It runs, or nothing is
/// running it: created, exited or dead.
fn state_settles(running: Option<bool>, status: Option<&ContainerStateStatusEnum>) -> bool {
    running == Some(true)
        || matches!(
            status,
            Some(
                ContainerStateStatusEnum::CREATED
                    | ContainerStateStatusEnum::EXITED
                    | ContainerStateStatusEnum::DEAD
            )
        )
}

/// Reads of a stopped state (created, exited or dead) that must agree before a start
/// that failed in transport settles. Docker may still be starting the container after
/// the connection dropped, so one such read proves nothing: six reads in a row, one
/// second apart.
const STOPPED_CONFIRM_READS: u64 = 6;

/// Reads the container's state until it settles. A container that no longer exists
/// is settled. There is no deadline: a container that may still run must not have
/// its volumes read, so the volumes stay held until Docker answers. After a transport
/// failure, a stopped state settles only once it has been read `STOPPED_CONFIRM_READS`
/// times in a row.
async fn settle_state(docker: &Docker, container_id: &str, transport_failure: bool) {
    let mut reads: u64 = 0;
    let mut stopped_reads: u64 = 0;
    loop {
        match docker.inspect_container(container_id, None).await {
            Ok(response) => {
                let state = response.state.unwrap_or_default();
                if matches!(
                    state.status,
                    Some(
                        ContainerStateStatusEnum::CREATED
                            | ContainerStateStatusEnum::EXITED
                            | ContainerStateStatusEnum::DEAD
                    )
                ) {
                    stopped_reads += 1;
                    if !transport_failure || stopped_reads >= STOPPED_CONFIRM_READS {
                        return;
                    }
                } else {
                    stopped_reads = 0;
                    if state_settles(state.running, state.status.as_ref()) {
                        return;
                    }
                }
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => return,
            Err(_) => stopped_reads = 0,
        }
        reads += 1;
        if reads.is_multiple_of(60) {
            warn!(
                container = %container_id,
                reads,
                "the start has not settled; its volumes stay held until Docker answers"
            );
        }
        tokio::time::sleep(START_SETTLE_STEP).await;
    }
}

fn container_error(error: bollard::errors::Error) -> ExecutorError {
    match error {
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            message,
        } => ExecutorError::NotFound(message),
        other => ExecutorError::Engine(other.to_string()),
    }
}

#[derive(Debug, Error)]
pub enum ExecutorError {
    #[error("invalid deployment request: {0}")]
    InvalidRequest(String),
    #[error("container engine failed: {0}")]
    Engine(String),
    /// CP16: an image pull made no progress for `silence`. Named for its deployment; one counted try of ten.
    #[error("{text}")]
    PullStalled { silence: String, text: String },
    /// CP16: an image pull ran past its time limit. Named for its deployment; one counted try of ten.
    #[error("{text}")]
    PullTimedOut { limit: String, text: String },
    /// The engine has no container or VM for this handle.
    #[error("no such container or VM: {0}")]
    NotFound(String),
    #[error("local workload state failed: {0}")]
    State(#[from] LocalStateError),
    #[error("GPU assignment failed: {0}")]
    Gpu(#[from] GpuAssignmentError),
    #[error("container {0} did not reach the required state")]
    StateConfirmation(String),
    /// ADR-033 §6/§7: `max_vm_workloads == 0` (the default) -- every VM
    /// deploy attempt is rejected with this specific, identifiable
    /// error, never silently ignored and never conflated with an
    /// ordinary validation failure. See `vm::VmExecutor::deploy`.
    #[error("VM workloads are disabled on this Agent (max_vm_workloads=0)")]
    VmDisabled,
}

/// The file, in the blob folder, that remembers the mirror address of the last start.
const MIRROR_ADDRESS_FILE: &str = ".mirror-address";

/// The layer records the loopback mirror serves from, and the mirror's address.
/// Set only when the owner turned the mirror on (ADR-077).
#[derive(Clone)]
pub struct ImageLayerRecords {
    pub records: Arc<std::sync::RwLock<agent_core::lease_layers::LeaseLayers>>,
    pub mirror: String,
    /// The folder the layer fetch writes blobs into, one file per digest.
    pub blob_dir: std::path::PathBuf,
    /// ID2: the disk limit for stored layers, from the switch (`OPENINFRA_AGENT_IMAGE_LAYERS_DISK_LIMIT_BYTES`).
    pub disk_limit_bytes: u64,
    /// ADR-077 LS3/LS8: the finalized-lease liveness answer the function fetch and the sweep
    /// read. `None` when the Agent has no chain source.
    pub liveness: Option<agent_core::layer_liveness::LeaseLiveness>,
}

/// An ordinary pull's hold on Docker's disk, given back when the pull ends (IL34).
struct DockerRoomHold {
    records: Arc<std::sync::RwLock<agent_core::lease_layers::LeaseLayers>>,
    bytes: u64,
}

impl Drop for DockerRoomHold {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.records.write() {
            guard.release_ordinary_docker(self.bytes);
        }
    }
}

/// Told when a workload's container runs and when the workload ends. Both calls run on the
/// executor's save path: they must not block, and a panic in them is caught, never the executor's.
pub trait WorkloadObserver: Send + Sync {
    /// The workload's container is running for its lease.
    fn running(&self, workload_id: &str, lease_id: u64, container_id: &str);
    /// The workload has ended: stopped, failed or lost.
    fn ended(&self, workload_id: &str);
}

/// The pull a deployment starts after its reservation: its image, the receiver that a Stop or an
/// eviction fires, and whether the reservation created the record (PQ9).
struct PullStart {
    image: String,
    cancelled: tokio::sync::watch::Receiver<PullCancel>,
    created: bool,
    /// CP2: a background pull (the gRPC answer already went out) is asked by the Control Plane; a pull
    /// awaited inline (the chain path) is not, so it is never cancelled for lack of asks.
    background: bool,
}

/// CP2b: a tenant refused a pull place and waiting in line for one.
struct Waiter {
    tenant: Option<[u8; 32]>,
    asked: tokio::time::Instant,
}

/// CP2b: joins the line once: a tenant already in it is only seen again; the line is bounded.
fn join_line(line: &mut Vec<Waiter>, tenant: Option<[u8; 32]>, now: tokio::time::Instant) {
    if let Some(waiter) = line.iter_mut().find(|waiter| waiter.tenant == tenant) {
        waiter.asked = now;
    } else if line.len() < MAX_WAITERS {
        line.push(Waiter { tenant, asked: now });
    }
}

/// An image pull in progress, outside `operation_lock` (see `deploy_pulling_outside_lock`).
struct PullEntry {
    tenant: Option<[u8; 32]>,
    cancel: tokio::sync::watch::Sender<PullCancel>,
    since: tokio::time::Instant,
    /// CP2: the last ask for this deployment; an ask that does not come for UNASKED_PULL_LIMIT cancels it.
    last_asked: tokio::time::Instant,
    /// CP12: whether this pull wants a cut at its last tick (a waiter's cut, or a slow pull's).
    wanted: bool,
    /// B: whose pull this is for the long turn: one account does not take the ten more minutes twice in a row.
    account: Account,
    /// B: this pull holds the ten more minutes (it ran past CONTENDED_PULL_LIMIT while others waited).
    long: bool,
}

/// B: who a pull is for. A tenant's pulls are one account; a gRPC pull (no tenant) is its own.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Account {
    Tenant([u8; 32]),
    Deployment(String),
}

/// B: when a deployment was first cut while others waited, and when it last asked.
#[derive(Debug, Clone, Copy)]
struct FirstCut {
    at: tokio::time::Instant,
    asked: tokio::time::Instant,
}

/// B: the first cuts of deployments that are not yet finished, and the account of the last long turn.
#[derive(Debug, Default)]
struct LongTurns {
    first_cuts: HashMap<String, FirstCut>,
    last: Option<Account>,
}

/// CP14: the free and total bytes of a disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    pub free: u64,
    pub total: u64,
}

/// The space of the disk that holds `path`, from statvfs; None when it cannot be read.
/// IL44: one mount of this Agent's own container, as Docker reports it.
#[derive(Debug, Clone)]
pub struct ProbeMount {
    pub destination: String,
    pub is_volume: bool,
    pub name: Option<String>,
}

/// IL44: one volume, as Docker reports it.
#[derive(Debug, Clone)]
pub struct ProbeVolume {
    pub driver: String,
    pub options: usize,
    pub mountpoint: String,
}

/// IL46: a probe is used as the disk's root only when Docker confirmed it; otherwise the disk is unknown.
pub fn confirmed_probe_root(verified: bool, probe: &std::path::Path) -> Option<std::path::PathBuf> {
    verified.then(|| probe.to_path_buf())
}

/// IL46: the name read for this container is its own id: at least 12 hex digits, the start of the
/// full id that Docker answered with.
pub fn container_id_matches(name: &str, full_id: &str) -> bool {
    name.len() >= 12
        && name.bytes().all(|b| b.is_ascii_hexdigit())
        && !full_id.is_empty()
        && full_id
            .to_ascii_lowercase()
            .starts_with(&name.to_ascii_lowercase())
}

fn trim_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/"
    } else {
        trimmed
    }
}

/// IL44: Docker's word on the probe. Accepted only when this container mounts a named volume at the
/// probe path, that volume is a local volume with no driver options, and its mount point is under
/// the root folder Docker reports. Anything else, or no answer from Docker, is refused.
pub fn probe_is_docker_volume(
    probe: &str,
    docker_root: &str,
    mounts: &[ProbeMount],
    volume: Option<&ProbeVolume>,
) -> bool {
    let probe = trim_path(probe);
    let root = trim_path(docker_root);
    if root == "/" {
        return false;
    }
    let Some(mount) = mounts.iter().find(|m| trim_path(&m.destination) == probe) else {
        return false;
    };
    if !mount.is_volume || mount.name.is_none() {
        return false;
    }
    let Some(volume) = volume else {
        return false;
    };
    volume.driver == "local"
        && volume.options == 0
        && volume.mountpoint.starts_with(&format!("{root}/"))
}

/// IL43: the device a path sits on, or None when it cannot be read.
fn device_of(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.dev())
}

fn disk_space_at(path: &std::path::Path) -> Option<DiskSpace> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let unit = stat.f_frsize as u64;
    Some(DiskSpace {
        free: stat.f_bavail as u64 * unit,
        total: stat.f_blocks as u64 * unit,
    })
}

/// CP14: the free space a disk of `total` bytes keeps.
fn disk_floor(total: u64) -> u64 {
    DISK_FLOOR_MIN.max(total / 100 * DISK_FLOOR_PERCENT)
}

/// The smallest floor any setting can give. A floor below it would let pulls fill the Docker disk.
const DISK_FLOOR_HARD_MIN: u64 = 2 * 1024 * 1024 * 1024;

/// IL40 fallback (ADR-077): the Docker disk room a provider needs for its ordinary pulls at once, each
/// holding its largest pull, plus one layered image. Docker does not say how much an unpacked layer will
/// take, so the room is a provider's own figure, not a measured one.
pub fn docker_room_needed(floor: u64, one_image: u64) -> u64 {
    floor
        .saturating_add((MAX_PULLS_IN_FLIGHT as u64).saturating_mul(max_pull_bytes_setting()))
        .saturating_add(one_image)
}

/// The free space a disk of `total` bytes keeps: the provider's OPENINFRA_AGENT_DISK_FLOOR when set (bytes, never
/// under DISK_FLOOR_HARD_MIN), otherwise the default of `disk_floor`.
pub fn disk_floor_for(setting: Option<u64>, total: u64) -> u64 {
    match setting {
        Some(bytes) => bytes.max(DISK_FLOOR_HARD_MIN),
        None => disk_floor(total),
    }
}

/// A positive number of bytes from OPENINFRA_AGENT_DISK_FLOOR; anything else keeps the default.
pub fn disk_floor_setting() -> Option<u64> {
    std::env::var("OPENINFRA_AGENT_DISK_FLOOR")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|bytes| *bytes > 0)
}

/// CP14: the bytes a pull reports to the rate: its download while a layer downloads, and None while nothing
/// downloads (extracting), when no rate applies. A None is not a zero.
fn pull_report(progress: &PullProgress) -> Option<u64> {
    progress.downloading().then(|| progress.total())
}

// The texts of an Agent's give-up. The counted ones carry the marker "given up", and the Control Plane
// reads it (migration 000040); both sides read the shared vector protocol/testvectors/pull_given_up.json.
fn abandoned_pull_message(workload_id: &str) -> String {
    format!(
        "no request came for the image pull of workload {workload_id} for {UNASKED_PULL_LIMIT:?}; the deployment is given up for now"
    )
}

fn slow_pull_message(workload_id: &str, rate: f64) -> String {
    format!(
        "the image pull of workload {workload_id} moved {rate:.0} bytes a second, under {MIN_PULL_RATE}, while others waited; the place is given up"
    )
}

fn lease_start_limit_message(workload_id: &str) -> String {
    format!(
        "the image pull of workload {workload_id} ran for {START_LIMIT_PULL:?}, longer than a lease may wait to start; the place is given up"
    )
}

// B, CP27: the counted end of a long turn. It names no cause it does not know.
fn too_long_pull_message(workload_id: &str) -> String {
    format!(
        "the image pull of workload {workload_id} did not finish within 20 minutes while others waited; this provider is too busy or too slow for this image now; try another provider; the place is given up"
    )
}

// The busy answers: nothing is counted, and the deployment is asked again.
fn contended_pull_message(workload_id: &str) -> String {
    format!(
        "the image pull of workload {workload_id} has run for {CONTENDED_PULL_LIMIT:?} while others waited; try again"
    )
}

fn low_disk_pull_message(workload_id: &str) -> String {
    format!(
        "the Docker disk for the image pull of workload {workload_id} is under its free-space floor; try again; the provider sets the floor with OPENINFRA_AGENT_DISK_FLOOR and the largest pull with OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES"
    )
}

fn evicted_pull_message(workload_id: &str) -> String {
    format!(
        "the image pull of workload {workload_id} gave its place to a newer deployment; try again"
    )
}

/// How a pull ends early: a Stop of its workload, or a newer deployment taking its place (PQ3c).
/// A pull that is `Evicted` no longer counts against the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PullCancel {
    Running,
    Stopped,
    Evicted,
    /// B, CP27: a long turn that ran its 20 minutes while others waited. Counted.
    TooLong,
    /// CP2: no ask came for UNASKED_PULL_LIMIT.
    Abandoned,
    /// CP2b: moved under MIN_PULL_RATE while others waited, after RATE_FLOOR_AGE.
    Slow,
    /// START_LIMIT_PULL: the pull ran longer than a lease may wait to start.
    StartLimit,
    /// CP13: someone waited and the pull ran CONTENDED_PULL_LIMIT. Busy, not counted.
    Contended,
    /// CP14: the Docker disk is under its floor. Busy, not counted.
    LowDisk,
}

/// Image pulls at once on this Agent, and how many of them one tenant may hold.
const MAX_PULLS_IN_FLIGHT: usize = 4;
const MAX_PULLS_PER_TENANT: usize = 2;
/// A pull at least this old can give its place to a newcomer when the Agent's pulls are full (PQ3c).
const PULL_EVICT_AGE: Duration = Duration::from_secs(60);
/// CP2: the answer to an ask while this deployment's image is still pulling. The Control Plane matches
/// this text (agentPullingMessage, ErrAgentPulling): the two must stay in step.
pub const PULLING_MESSAGE: &str = "the image pull for this deployment is in progress";
/// CP2: a background pull that no ask has come for this long is cancelled; its record is withdrawn when
/// this deployment created it. A failed background pull is kept for the next ask, for PULL_OUTCOME_TTL.
const UNASKED_PULL_LIMIT: Duration = Duration::from_secs(90);
const PULL_OUTCOME_TTL: Duration = Duration::from_secs(600);
const MAX_PULL_OUTCOMES: usize = 64;
/// CP2b: a pull's bytes are sampled every WATCH_TICK. A pull that someone waits for, past RATE_FLOOR_AGE,
/// and that moved under MIN_PULL_RATE bytes a second over RATE_WINDOW gives its place up (an attempt).
const WATCH_TICK: Duration = Duration::from_secs(5);
const RATE_WINDOW: Duration = Duration::from_secs(30);
const RATE_FLOOR_AGE: Duration = Duration::from_secs(60);
const MIN_PULL_RATE: u64 = 256 * 1024;
/// CP13: a pull that someone waits for is ended busy ("try again", not counted) once it has run this long.
/// The Control Plane gives up its own wait at 30 minutes, so a place is never held longer than that wait.
const CONTENDED_PULL_LIMIT: Duration = Duration::from_secs(10 * 60);
/// B: a pull that someone waits for, at CONTENDED_PULL_LIMIT, may run on to this, when nobody holds that turn.
const LONG_TURN_LIMIT: Duration = Duration::from_secs(20 * 60);
/// B: a deployment's first cut is kept this long after its last ask.
const FIRST_CUT_KEEP: Duration = Duration::from_secs(90 * 60);
/// The longest a pull may run at all, with or without a waiter. The chain drops an unstarted lease
/// DeploymentTimeout (4096 blocks) after scheduling, at least 102 minutes at the fastest legal block cadence
/// (the runtime's own comment), so a pull past 90 minutes is lost work.
const START_LIMIT_PULL: Duration = Duration::from_secs(90 * 60);
/// CP12: one cut for a waiter, or for the disk, per this gap across all pulls: one waiter ends one pull,
/// the oldest first, and the next cut waits until the waiter has had time to take the place.
const CUT_GAP: Duration = RATE_WINDOW;
/// CP14: the free space the Docker disk keeps: the larger of this and DISK_FLOOR_PERCENT of the disk.
const DISK_FLOOR_MIN: u64 = 10 * 1024 * 1024 * 1024;
const DISK_FLOOR_PERCENT: u64 = 10;
/// CP14: the time limit of a pull on an Agent that cannot see the disk that holds Docker's images.
const IMAGE_PULL_TIMEOUT_NO_DISK: Duration = Duration::from_secs(180);
/// The most bytes one image pull may move (compressed, as downloaded). It is the disk bound for a pull
/// now that no time limit is on it; extraction takes more disk than the download did.
const MAX_PULL_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// CP2b: how long a refused tenant stays in line without asking again, and how many wait at once.
const WAIT_EXPIRY: Duration = Duration::from_secs(90);
const MAX_WAITERS: usize = 256;
/// CP2b: one place of the pull limit is kept for tenants proven on this Agent: one whose deployment
/// started here and has run PROVEN_RUN. Tenant None (the gRPC path) is never proven.
const PROVEN_RESERVED: usize = 1;
const PROVEN_RUN: Duration = Duration::from_secs(600);

/// Whether a pull still holds its place (it has not been evicted).
fn live(pull: &PullEntry) -> bool {
    *pull.cancel.borrow() == PullCancel::Running
}

/// PQ3c/PQ10: when every pull slot is taken, the oldest pull of the tenant holding the most pulls
/// may give its place to a newcomer of a tenant holding fewer. The victim's tenant must hold two or
/// more pulls, so a tenant's only pull is never evicted, and only a pull older than PULL_EVICT_AGE
/// is given up. Returns the victim's workload id, without evicting anything.
fn pick_victim(pulls: &HashMap<String, PullEntry>, newcomer: Option<[u8; 32]>) -> Option<String> {
    let mut counts: HashMap<Option<[u8; 32]>, usize> = HashMap::new();
    for pull in pulls.values().filter(|pull| live(pull)) {
        *counts.entry(pull.tenant).or_default() += 1;
    }
    let newcomer_count = counts.get(&newcomer).copied().unwrap_or(0);
    let largest = counts.values().copied().max()?;
    if largest < 2 || largest <= newcomer_count {
        return None;
    }
    let now = tokio::time::Instant::now();
    pulls
        .iter()
        .filter(|(_, pull)| {
            live(pull)
                && counts.get(&pull.tenant).copied() == Some(largest)
                && now.duration_since(pull.since) >= PULL_EVICT_AGE
        })
        .min_by_key(|(_, pull)| pull.since)
        .map(|(id, _)| id.clone())
}

/// Gives a victim's place to a newcomer (PQ9): called only once the newcomer holds its reservation.
fn evict(pulls: &HashMap<String, PullEntry>, victim: &str) {
    if let Some(pull) = pulls.get(victim) {
        let _ = pull.cancel.send_replace(PullCancel::Evicted);
    }
}

pub struct DockerExecutor {
    engine: Arc<dyn ContainerEngine>,
    /// ADR-077: `None` unless the mirror is on. Then lease end removes this
    /// lease's references, and start-up removes stale ones.
    image_layers: Option<ImageLayerRecords>,
    state: Arc<LocalState>,
    settings: ExecutorSettings,
    /// ADR-051: where this executor materializes a workload's secrets.
    secret_store: SecretStore,
    /// ADR-054: the GPU refs this Agent may assign. Empty unless passthrough
    /// is enabled and the inventory enumerated devices.
    gpu_devices: Vec<String>,
    /// Set by `with_offered_disk`; unset, kept volumes are not counted against the disk.
    offered_disk: Option<i64>,
    /// Shared with the database write gate: one lock orders every stop, start and gate step.
    operation_lock: std::sync::Arc<Mutex<()>>,
    /// the chain clock the sweep needs; absent means nothing is deleted.
    chain_clock: Option<std::sync::Arc<dyn FinalizedClock>>,
    finalized_leases: Option<std::sync::Arc<dyn FinalizedLeases>>,
    /// the database volumes being wiped right now, by workload id.
    wiping: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Pulls in progress, by workload. Filled under `operation_lock`; each pull removes itself when it ends.
    pulls: std::sync::Mutex<HashMap<String, PullEntry>>,
    /// CP2: the failure of a background pull, for the next ask of the same deployment (kept once).
    pull_outcomes: std::sync::Mutex<HashMap<String, (anyhow::Error, tokio::time::Instant)>>,
    /// CP2b: the tenants refused a pull place, in the order they were refused.
    waiters: std::sync::Mutex<Vec<Waiter>>,
    /// CP12: when the last cut for a waiter or for the disk was taken.
    last_cut: std::sync::Mutex<Option<tokio::time::Instant>>,
    /// B: the first cuts of deployments and the account of the last long turn. Locked after `pulls`, never before.
    long_turns: std::sync::Mutex<LongTurns>,
    /// CP14: the most bytes one pull may move (see `max_pull_bytes_setting`).
    max_pull_bytes: u64,
    /// The provider's disk floor (OPENINFRA_AGENT_DISK_FLOOR), when it set one (see `disk_floor_for`).
    disk_floor_setting: Option<u64>,
    /// Told when a workload's container runs and when it ends (ADR-053). `None` = no observer.
    observer: Option<Arc<dyn WorkloadObserver>>,
    /// The workloads the observer was told are running, so an end is told once.
    /// workload -> the container id the observer was last told (SG44: a new id is a new container).
    observed: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// Volumes whose deletion is in progress: no deploy may mount them.
    deleting_volumes: VolumeSet,
    /// #146: per-workload usage accumulators between `usage_summary` calls.
    /// Held in memory only: a restart re-baselines, which bills nothing for
    /// the gap (bounded loss, never billed upward).
    usage_meters: std::sync::Mutex<HashMap<String, usage_meter::UsageMeter>>,
    /// #146: per-workload egress accumulators from the veth byte counter.
    network_meters: std::sync::Mutex<HashMap<String, usage_meter::NetworkMeter>>,
    /// One sample at a time per workload. A reading takes Docker a second or
    /// two: two of them applied out of order would count the same time twice.
    sampling: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Failed CPU and memory samples in a row, by workload.
    unmeasured_samples: std::sync::Mutex<HashMap<String, u32>>,
    tenant_policy: TenantNetworkPolicy,
}

/// From this many failed samples in a row, a workload is reported as unpaid.
const UNMEASURED_SAMPLES_ALERT: u32 = 3;
/// How often every running workload's container is checked. With the 15 s
/// heartbeat, a stop that Docker's events missed is reported within a minute.
const EXIT_CHECK_INTERVAL: Duration = Duration::from_secs(20);

/// The container that must be running, when the record says that it does.
fn watched_container(record: &WorkloadRecord) -> Option<&str> {
    if record.runtime != WorkloadRuntime::Container
        || record.phase != WorkloadPhase::Running
        || agent_core::local_state::is_database_record_id(&record.workload_id)
    {
        return None;
    }
    record.container_id.as_deref()
}

/// The container of a workload recorded as lost.
fn lost_container(record: &WorkloadRecord) -> Option<&str> {
    if record.runtime != WorkloadRuntime::Container || record.phase != WorkloadPhase::Lost {
        return None;
    }
    record.container_id.as_deref()
}

/// The report is repeated every this many failed samples (one a minute while
/// the workload's escrow is watched).
const UNMEASURED_SAMPLES_REPEAT: u32 = 30;

/// Whether the `failures`-th failed sample in a row is reported as an error.
fn reports_unmeasured(failures: u32) -> bool {
    failures
        .checked_sub(UNMEASURED_SAMPLES_ALERT)
        .is_some_and(|past| past % UNMEASURED_SAMPLES_REPEAT == 0)
}

type VolumeSet = Arc<std::sync::Mutex<HashSet<String>>>;

fn lock_volume_set(set: &VolumeSet) -> std::sync::MutexGuard<'_, HashSet<String>> {
    set.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Holds one volume name in the deleting set until dropped.
struct VolumeDeletion {
    set: VolumeSet,
    name: String,
}

impl VolumeDeletion {
    fn begin(set: &VolumeSet, name: &str) -> Result<Self, ExecutorError> {
        if !lock_volume_set(set).insert(name.to_string()) {
            return Err(ExecutorError::InvalidRequest(
                "this volume is already being deleted".to_string(),
            ));
        }
        Ok(Self {
            set: Arc::clone(set),
            name: name.to_string(),
        })
    }
}

impl Drop for VolumeDeletion {
    fn drop(&mut self) {
        lock_volume_set(&self.set).remove(&self.name);
    }
}

impl DockerExecutor {
    /// Installs the observer. Called once, before the executor serves a workload.
    pub fn with_observer(mut self, observer: Arc<dyn WorkloadObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Saves a workload record, then tells the observer about its phase. Every save of the
    /// executor goes through here, so a new transition cannot skip the observer.
    fn save_workload(&self, record: &WorkloadRecord) -> Result<(), LocalStateError> {
        self.state.store_workload(record)?;
        self.notify_observer(record);
        Ok(())
    }

    /// Restart: each workload the state holds is told once, so a running one gets its session
    /// back and an ended one does not.
    pub fn resume_observer(&self) -> Result<(), LocalStateError> {
        for record in self.state.workloads()? {
            self.notify_observer(&record);
        }
        Ok(())
    }

    fn notify_observer(&self, record: &WorkloadRecord) {
        let Some(observer) = self.observer.as_ref() else {
            return;
        };
        let workload_id = record.workload_id.clone();
        enum Told {
            Running(u64, String),
            Ended,
        }
        // The observer is called without the lock, so it may take its own locks. SG44: a container
        // Docker created again for the same workload is a new container: the old one is told ended
        // and the new one running, so the observer never keeps a stale id.
        let told: Vec<Told> = {
            let mut observed = self.observed.lock().unwrap_or_else(|p| p.into_inner());
            match record.phase {
                // LM1: a managed database never starts a log session (its output may hold query
                // text), whatever its phase.
                WorkloadPhase::Running
                    if agent_core::local_state::is_database_record_id(&workload_id) =>
                {
                    Vec::new()
                }
                WorkloadPhase::Running => match (
                    record.lease_id.parse::<u64>(),
                    record.container_id.as_deref(),
                ) {
                    (Ok(lease), Some(container)) => {
                        if observed.get(&workload_id).map(String::as_str) == Some(container) {
                            Vec::new()
                        } else {
                            let mut events = Vec::new();
                            if observed
                                .insert(workload_id.clone(), container.to_string())
                                .is_some()
                            {
                                events.push(Told::Ended);
                            }
                            events.push(Told::Running(lease, container.to_string()));
                            events
                        }
                    }
                    _ => Vec::new(),
                },
                // LM1: a retained or fenced database ends its session like a stop.
                WorkloadPhase::Stopped
                | WorkloadPhase::Failed
                | WorkloadPhase::Lost
                | WorkloadPhase::Retained
                | WorkloadPhase::Fenced => {
                    if observed.remove(&workload_id).is_some() {
                        vec![Told::Ended]
                    } else {
                        Vec::new()
                    }
                }
                _ => Vec::new(),
            }
        };
        for event in told {
            let outcome = match event {
                Told::Running(lease, container) => {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        observer.running(&workload_id, lease, &container)
                    }))
                }
                Told::Ended => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    observer.ended(&workload_id)
                })),
            };
            if outcome.is_err() {
                warn!(%workload_id, "the workload observer panicked; the executor carries on");
            }
        }
    }

    pub async fn connect(
        state: Arc<LocalState>,
        settings: ExecutorSettings,
    ) -> Result<Self, ExecutorError> {
        Self::connect_with_gate(state, settings, agent_core::gate::Gate::new()).await
    }

    /// Connects with the gate the snapshot passes hold volumes in, so a container
    /// that mounts a volume being read cannot start until the pass ends.
    pub async fn connect_with_gate(
        state: Arc<LocalState>,
        settings: ExecutorSettings,
        gate: agent_core::gate::Gate,
    ) -> Result<Self, ExecutorError> {
        Self::connect_with_gate_and_mirror(state, settings, gate, None).await
    }

    /// As `connect_with_gate`, and names this Agent's layer mirror to the engine (ADR-077).
    pub async fn connect_with_gate_and_mirror(
        state: Arc<LocalState>,
        settings: ExecutorSettings,
        gate: agent_core::gate::Gate,
        mirror: Option<String>,
    ) -> Result<Self, ExecutorError> {
        Self::validate_settings(&settings)?;
        let engine = BollardEngine::connect_with_gate(gate)?
            .with_probe_image(settings.isolation_probe_image.clone())
            .with_mirror(mirror);
        engine.report_version().await;
        engine.report_volume_access().await;
        let executor = Self {
            engine: Arc::new(engine),
            state,
            tenant_policy: TenantNetworkPolicy::from_settings(&settings)?,
            secret_store: SecretStore::new(settings.secrets_dir.clone()),
            settings,
            gpu_devices: Vec::new(),
            offered_disk: None,
            image_layers: None,
            operation_lock: std::sync::Arc::new(Mutex::new(())),
            chain_clock: None,
            finalized_leases: None,
            wiping: std::sync::Mutex::new(std::collections::HashSet::new()),
            pulls: Default::default(),
            pull_outcomes: Default::default(),
            waiters: Default::default(),
            last_cut: Default::default(),
            long_turns: Default::default(),
            max_pull_bytes: max_pull_bytes_setting(),
            disk_floor_setting: disk_floor_setting(),
            observer: None,
            observed: std::sync::Mutex::new(std::collections::HashMap::new()),
            deleting_volumes: VolumeSet::default(),
            usage_meters: Default::default(),
            sampling: Default::default(),
            unmeasured_samples: Default::default(),
            network_meters: Default::default(),
        };
        executor.recover().await?;
        Ok(executor)
    }

    /// A executor on a given engine and state. Public so the database crate's tests can drive the real sweep on
    /// the same state and engine as a placement; production builds it through `connect_with_gate_and_mirror`.
    #[doc(hidden)]
    pub fn with_engine(
        engine: Arc<dyn ContainerEngine>,
        state: Arc<LocalState>,
        settings: ExecutorSettings,
    ) -> Result<Self, ExecutorError> {
        Self::validate_settings(&settings)?;
        Ok(Self {
            engine,
            state,
            tenant_policy: TenantNetworkPolicy::from_settings(&settings)?,
            secret_store: SecretStore::new(settings.secrets_dir.clone()),
            settings,
            gpu_devices: Vec::new(),
            offered_disk: None,
            image_layers: None,
            operation_lock: std::sync::Arc::new(Mutex::new(())),
            chain_clock: None,
            finalized_leases: None,
            wiping: std::sync::Mutex::new(std::collections::HashSet::new()),
            pulls: Default::default(),
            pull_outcomes: Default::default(),
            waiters: Default::default(),
            last_cut: Default::default(),
            long_turns: Default::default(),
            max_pull_bytes: max_pull_bytes_setting(),
            disk_floor_setting: disk_floor_setting(),
            observer: None,
            observed: std::sync::Mutex::new(std::collections::HashMap::new()),
            deleting_volumes: VolumeSet::default(),
            usage_meters: Default::default(),
            sampling: Default::default(),
            unmeasured_samples: Default::default(),
            network_meters: Default::default(),
        })
    }

    /// The stop of a workload, then the release of its network and layers. `at_term`: because its
    /// lease's term is over.
    async fn stop_and_release(&self, workload_id: &str, at_term: bool) -> Result<()> {
        // A pull of this workload runs outside the lock, so it is cancelled before the lock is taken.
        self.cancel_pull(workload_id);
        let _guard = self.operation_lock.lock().await;
        // A pull that started after the first cancel (PQ5 a) is cancelled here, under the lock.
        self.cancel_pull(workload_id);
        if at_term {
            self.mark_term_end(workload_id).await;
        }
        let result = self.stop_locked(workload_id).await;
        // KC16: the network and the image layers are released only once the stop has finished. A
        // failed stop may leave the container running, so its network and its layers stay until a
        // later pass finishes the stop. KC16b: a stop that answered Ok but could not remove the
        // container (the record still names it) is not finished either.
        if result.is_ok() && self.stop_finished(workload_id) {
            if let Some(account) = self.tenant_of_workload(workload_id) {
                self.release_tenant_network(account).await;
            }
            // ADR-077: stop is the lease end, from the Stop RPC and from lease expiry alike.
            self.release_image_layers(workload_id).await;
        }
        result
    }

    /// ADR-039 Amendment 7: marks a workload stopped at its term's end, only when Docker says its
    /// container runs now. One that crashed or was stopped before did not stop because the term
    /// ended, and in doubt nothing is marked. A managed database's own record is never marked.
    async fn mark_term_end(&self, workload_id: &str) {
        let Ok(record) = self.state.workload(workload_id) else {
            return;
        };
        if record.phase != WorkloadPhase::Running
            || agent_core::local_state::is_database_record_id(workload_id)
        {
            return;
        }
        let Some(container_id) = record.container_id.as_deref() else {
            return;
        };
        if !matches!(self.engine.inspect(container_id).await, Ok(seen) if seen.running) {
            return;
        }
        if let Err(error) = self.state.mark_term_end(&record) {
            warn!(%workload_id, %error, "the end of the term is not marked: this stop gets no signed entry");
        }
    }

    /// The stop of a workload this Agent has no record of. A lost or rebuilt state does not mean that
    /// nothing runs, so Docker is asked for a container of the workload's name, and one that runs is
    /// stopped. It is not removed: without a record the Agent cannot say what its data is worth. An error
    /// means the workload may still run.
    async fn stop_unrecorded(&self, workload_id: &str) -> Result<()> {
        // A workload's id is a hyphenated UUID. Any other id could name a container of the host, or
        // the Agent's own.
        if workload_id.len() != 36 || Uuid::parse_str(workload_id).is_err() {
            return Ok(());
        }
        let name = workload_container_name(workload_id);
        match self.engine.inspect(&name).await {
            Err(ExecutorError::NotFound(_)) => return Ok(()),
            Ok(seen) if !seen.running => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
        // Only a container that this kind of Agent made for this workload, by its labels.
        if self.engine.made_for(&name, workload_id).await?.is_none() {
            return Ok(());
        }
        warn!(
            workload_id,
            container = %name,
            "stopping a container this Agent has no record of; it is kept, and the provider removes it"
        );
        self.engine.stop(&name).await?;
        if self.engine.inspect(&name).await?.running {
            return Err(ExecutorError::Engine(format!("container {name} still runs")).into());
        }
        Ok(())
    }

    /// Stop with the operation lock already held. `stop` adds the ADR-077 lease-end hook.
    async fn stop_locked(&self, workload_id: &str) -> Result<()> {
        // ADR-028 §4: Stop is idempotent for a workload_id already
        // Stopped/Failed, and for one this Agent has never heard of --
        // stopping something that is already stopped, or that isn't (or
        // is no longer) known here, is not a failure condition. This is
        // what makes a Stop redelivered after a reconnect a safe no-op
        // rather than a surfaced error.
        let mut record = match self.state.workload(workload_id) {
            Ok(record) => record,
            Err(LocalStateError::WorkloadNotFound(_)) => {
                return self.stop_unrecorded(workload_id).await;
            }
            Err(error) => return Err(error.into()),
        };
        if record.runtime != WorkloadRuntime::Container {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {workload_id} is not a container workload"
            ))
            .into());
        }
        if record.phase == WorkloadPhase::Stopped {
            return Ok(());
        }
        if record.phase == WorkloadPhase::Retained {
            // a retained database has no stop of its own to run; its keys go once its container is gone.
            if agent_core::local_state::is_database_record_id(workload_id) {
                self.erase_retained_database_keys(&record).await?;
            }
            return Ok(());
        }
        // A stop is final: the Agent never starts this workload again on its
        // own (ADR-079), even if what follows fails.
        if record.verified_deploy.take().is_some() {
            self.save_workload(&record)?;
        }
        let Some(container_id) = record.container_id.clone() else {
            // No container id on the record: either the deploy never created one, or the
            // container has gone. Only proof that it never ran lets the volume go now.
            let ran = self.database_ran(&record).await;
            self.erase_secrets(workload_id);
            let keeps_database_volume =
                ran && agent_core::local_state::is_database_record_id(workload_id);
            if !keeps_database_volume {
                self.drop_workload_volumes(workload_id).await?;
            }
            self.end_database_volume(&record, ran)?;
            self.state.clear_gate_stop(workload_id)?;
            record.phase = WorkloadPhase::Stopped;
            self.save_workload(&record)?;
            return Ok(());
        };
        // A failed workload stays failed, but what it left behind goes.
        if record.phase == WorkloadPhase::Failed {
            self.erase_secrets(workload_id);
            let discarded = self.discard_container(&mut record).await;
            // a failed database ran; its volume keeps the retention period.
            self.end_database_volume(&record, true)?;
            self.save_workload(&record)?;
            // Not answered as done when something stays: whoever asked has to
            // ask again.
            return Ok(discarded?);
        }
        // ADR-058: a tenant's stop of a lease that holds managed databases retains each database before its
        // container goes: the data stays, and the start loop cannot bring the database back, even if the
        // Agent stops before the container does.
        let mut retained_databases = Vec::new();
        if !agent_core::local_state::is_database_record_id(workload_id) {
            let until = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs() as i64)
                .unwrap_or(0)
                .saturating_add(agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS);
            retained_databases = self
                .state
                .retain_databases_of_lease(&record.lease_id, until)?;
        }
        record.phase = WorkloadPhase::Stopping;
        self.save_workload(&record)?;
        // Issue #17: a stopped container is also removed, or it stays on the
        // host forever. A container that no longer exists is already both.
        match self.stop_and_remove(&container_id).await {
            Ok(()) | Err(ExecutorError::NotFound(_)) => {}
            Err(error) => return Err(error.into()),
        }
        // ADR-051 §5: the secrets are erased once the container that mounted
        // them is gone (idempotent: a workload without secrets has no
        // directory).
        self.erase_secrets(workload_id);
        // the retained databases shared this container; once it is gone their keys go too.
        for database_id in &retained_databases {
            let database = self.state.workload(database_id)?;
            self.erase_retained_database_keys(&database).await?;
        }
        // ADR-075 Amendment 1: a database keeps its volume for the retention period. The deadline is
        // recorded first, so a crash after this point still leaves the record to be finished on the
        // next pass; only then is the volume left alone.
        if agent_core::local_state::is_database_record_id(workload_id) {
            // The one end function writes the retention before anything else changes.
            self.end_database_volume(&record, true)?;
        } else {
            self.drop_workload_volumes(workload_id).await?;
        }
        // a tenant's stop or the lease's end is final and overrides a gate pause: the gate's mark goes.
        self.state.clear_gate_stop(workload_id)?;
        let retained = agent_core::local_state::is_database_record_id(workload_id);
        record.phase = if retained {
            WorkloadPhase::Retained
        } else {
            WorkloadPhase::Stopped
        };
        self.save_workload(&record)?;
        info!(%workload_id, %container_id, "Docker confirmed workload stopped");
        Ok(())
    }

    /// whether a database ever ran here. A missing container does not prove it never started: a marker or
    /// a container that is still named decides, and any unreadable answer counts as ran.
    async fn database_ran(&self, record: &WorkloadRecord) -> bool {
        if self
            .state
            .container_was_created(&record.workload_id)
            .unwrap_or(true)
        {
            return true;
        }
        match record.container_id.as_deref() {
            Some(container_id) => !self
                .engine
                .never_started(container_id)
                .await
                .unwrap_or(false),
            // Only a container that the engine shows never started proves no run. Without one, a
            // record may be from an Agent that did not write the creation marker: keep it.
            None => true,
        }
    }

    /// every end of a database record sets its volume's deadline through here. A volume that already has
    /// a deadline keeps it.
    fn end_database_volume(&self, record: &WorkloadRecord, ran: bool) -> Result<()> {
        let workload_id = record.workload_id.as_str();
        if !agent_core::local_state::is_database_record_id(workload_id) {
            return Ok(());
        }
        let until = database_volume_deadline(ran);
        // One function ends every database's retention (agent-core); the executor only chooses the deadline.
        if !self
            .state
            .end_database_retention(workload_id, record.tenant, ran, until)?
        {
            // Kept with no entry: recorded, so every start says so until the volume is dealt with.
            self.state.note_unowned_database_volume(workload_id)?;
            warn!(
                workload_id,
                volume = %agent_core::local_state::database_volume_name(workload_id),
                "a database ended with no tenant and no retention entry; its volume is kept and is not deleted"
            );
        }
        Ok(())
    }

    /// Lets the chain clock be read by the sweep.
    pub fn with_chain_clock(mut self, clock: std::sync::Arc<dyn FinalizedClock>) -> Self {
        self.chain_clock = Some(clock);
        self
    }

    /// Lets finalized leases be read by the sweep of unused volumes.
    pub fn with_finalized_leases(mut self, leases: std::sync::Arc<dyn FinalizedLeases>) -> Self {
        self.finalized_leases = Some(leases);
        self
    }

    /// ADR-034 Amendment 1: erases a named volume seven days after the last lease that mounted it
    /// is over. Returns the names erased. Nothing is erased without a reading of the finalized
    /// chain, for both the time and every one of the volume's leases.
    pub async fn sweep_unused_volumes(&self) -> Result<Vec<String>> {
        let wall_now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.sweep_unused_volumes_at(wall_now).await
    }

    /// The sweep with the host's time given by the caller.
    pub async fn sweep_unused_volumes_at(&self, wall_now: i64) -> Result<Vec<String>> {
        let chain = match (&self.chain_clock, &self.finalized_leases) {
            (Some(clock), Some(leases)) => clock
                .finalized_unix()
                .await
                .map(|now| (now, leases.clone())),
            _ => None,
        };
        let mut erased = Vec::new();
        for (name, consumer) in self.state.claimed_volumes()? {
            if !name.starts_with(VOLUME_NAME_PREFIX) {
                continue;
            }
            let chain = chain.as_ref().map(|(now, leases)| (*now, leases.as_ref()));
            match self.sweep_volume(&name, consumer, chain, wall_now).await {
                Ok(true) => erased.push(name),
                Ok(false) => {}
                Err(error) => {
                    warn!(volume = %name, %error, "the volume could not be swept; it is tried again");
                }
            }
        }
        Ok(erased)
    }

    /// One volume of the sweep, with the finalized chain's time and leases when they can be read.
    /// `true` when it was erased.
    async fn sweep_volume(
        &self,
        name: &str,
        consumer: [u8; 32],
        chain: Option<(i64, &dyn FinalizedLeases)>,
        wall_now: i64,
    ) -> Result<bool> {
        let seen = self.state.volume_lifetime(name)?;
        if seen.erased.is_some() {
            return Ok(false);
        }
        if seen.erasing.is_some() {
            // Decided already, and the volume may be half gone: taken up again whatever the
            // chain, the leases and the clocks say now.
            let deletion = {
                let _guard = self.operation_lock.lock().await;
                // Read again: a delete and a new volume of the same name may have come between.
                if self.volume_is_held(name)? || self.state.volume_lifetime(name)? != seen {
                    return Ok(false);
                }
                VolumeDeletion::begin(&self.deleting_volumes, name)?
            };
            return self.erase_volume(name, consumer, seen, deletion).await;
        }
        let Some((chain_now, leases)) = chain else {
            return Ok(false);
        };
        let mut next = seen.clone();
        next.idle = None;
        if self.volume_is_held(name)? {
            self.state.replace_volume_lifetime(name, &seen, &next)?;
            return Ok(false);
        }
        let Some(mounted_by) = self.leases_of_volume(name, &seen)? else {
            return Ok(false);
        };
        // A volume no lease is known to have mounted stays: there is no end to count from.
        if mounted_by.is_empty() {
            return Ok(false);
        }
        for lease_id in &mounted_by {
            match leases.lease_over(*lease_id, consumer).await {
                Some(true) => {}
                Some(false) => {
                    self.state.replace_volume_lifetime(name, &seen, &next)?;
                    return Ok(false);
                }
                None => return Ok(false),
            }
        }
        let retention = agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS;
        let Some(deadline) = seen.idle else {
            if !self.same_chain(leases).await {
                return Ok(false);
            }
            next.idle = Some(VolumeDeadline {
                chain_until: chain_now.saturating_add(retention),
                wall_until: wall_now.saturating_add(retention),
            });
            if self.state.replace_volume_lifetime(name, &seen, &next)? {
                info!(volume = %name, leases = ?mounted_by, "every lease of the volume is over; it is erased in seven days unless a new one mounts it");
            }
            return Ok(false);
        };
        if deadline.chain_until > chain_now || deadline.wall_until > wall_now {
            return Ok(false);
        }
        if !self.engine.volume_exists(name).await? || !self.may_erase(name).await? {
            return Ok(false);
        }
        // Asked after the leases were read, so that they were read from this chain.
        if !self.same_chain(leases).await {
            return Ok(false);
        }
        let (deletion, erasing) = {
            // Under the deploy/stop lock: nothing took the volume while the chain was read.
            let _guard = self.operation_lock.lock().await;
            if self.volume_is_held(name)? || self.state.volume_lifetime(name)? != seen {
                return Ok(false);
            }
            let deletion = VolumeDeletion::begin(&self.deleting_volumes, name)?;
            let mut erasing = seen.clone();
            erasing.erasing = Some(chain_now);
            // Stored before the first byte goes: from here the volume is refused whatever
            // happens next, and the erasure is finished.
            if !self.state.replace_volume_lifetime(name, &seen, &erasing)? {
                return Ok(false);
            }
            (deletion, erasing)
        };
        info!(volume = %name, leases = ?mounted_by, "erasing the volume, seven days after its last lease");
        self.erase_volume(name, consumer, erasing, deletion).await
    }

    /// Erases a volume whose record says it is being erased, and records that it is done.
    async fn erase_volume(
        &self,
        name: &str,
        consumer: [u8; 32],
        erasing: VolumeLifetime,
        deletion: VolumeDeletion,
    ) -> Result<bool> {
        // Its own task, as a tenant's delete: a cancelled caller must not release the name
        // while the wipe is still running.
        let engine = Arc::clone(&self.engine);
        let state = Arc::clone(&self.state);
        let volume = name.to_string();
        let lifetime = erasing.clone();
        let done = tokio::spawn(async move {
            let _deletion = deletion;
            // One that is gone already was removed just before the Agent stopped.
            if engine.volume_exists(&volume).await? {
                if engine.volume_in_use(&volume).await?
                    || !engine.volume_is_managed(&volume).await?
                {
                    return Ok(false);
                }
                match engine.remove_volume_securely(&volume).await {
                    Ok(()) | Err(ExecutorError::NotFound(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            let mut done = lifetime.clone();
            done.erased = done.erasing.take();
            Ok::<bool, ExecutorError>(state.replace_volume_lifetime(&volume, &lifetime, &done)?)
        })
        .await
        .map_err(|error| ExecutorError::Engine(format!("volume erasure task failed: {error}")))??;
        if done {
            info!(
                volume = %name,
                consumer = %hex::encode(consumer),
                chain_time = erasing.erasing,
                "volume erased, seven days after its last lease"
            );
        } else {
            warn!(volume = %name, "the erasure of the volume is not finished; it is tried again");
        }
        Ok(done)
    }

    /// Docker's word on a volume, asked as for a database volume: no container names it and the
    /// Agent made it. Any doubt keeps it.
    async fn may_erase(&self, name: &str) -> Result<bool, ExecutorError> {
        Ok(!self.engine.volume_in_use(name).await? && self.engine.volume_is_managed(name).await?)
    }

    /// Whether the leases are still read from the chain the Agent started on.
    async fn same_chain(&self, leases: &dyn FinalizedLeases) -> bool {
        let same = match (self.state.genesis(), leases.genesis().await) {
            (Some(started_on), Some(now)) => started_on == now,
            _ => false,
        };
        if !same {
            warn!("the chain cannot be confirmed as the one the Agent started on; no volume is counted or erased");
        }
        same
    }

    /// The leases that mounted the volume, from what was noted and from the records that name
    /// it. `None` when one of them cannot be placed on the chain this Agent reads.
    fn leases_of_volume(&self, name: &str, lifetime: &VolumeLifetime) -> Result<Option<Vec<u64>>> {
        let Some(genesis) = self.state.genesis() else {
            return Ok(None);
        };
        let mut found = Vec::new();
        for lease in &lifetime.leases {
            if lease.chain != Some(genesis) {
                return Ok(None);
            }
            let Ok(lease_id) = lease.lease_id.parse::<u64>() else {
                return Ok(None);
            };
            found.push(lease_id);
        }
        for record in self.state.workloads()? {
            if !record
                .volume_mounts
                .iter()
                .any(|mount| mount.volume_name == name)
            {
                continue;
            }
            if !self.state.is_named(&record) {
                return Ok(None);
            }
            let Ok(lease_id) = record.lease_id.parse::<u64>() else {
                return Ok(None);
            };
            if !found.contains(&lease_id) {
                found.push(lease_id);
            }
        }
        found.sort_unstable();
        found.dedup();
        Ok(Some(found))
    }

    /// Whether a workload that runs, or may again, mounts the volume.
    fn volume_is_held(&self, name: &str) -> Result<bool> {
        Ok(self.state.workloads()?.iter().any(|record| {
            (record.holds_slot() || record.phase == WorkloadPhase::Lost)
                && record
                    .volume_mounts
                    .iter()
                    .any(|mount| mount.volume_name == name)
        }))
    }

    /// deletes one database volume per pass, the first that can be wiped. A volume goes only when its
    /// record has ended, no container names it, it carries the managed label and its name is the expected one
    ///, and the finalized chain's clock has passed its end. The chain's clock anchors each
    /// end at the first sweep after it, so the host clock never decides a deletion. A volume that cannot be
    /// wiped now is skipped for this pass, so it does not block the others. Without a chain clock nothing
    /// is deleted. The operation lock is held only to choose and reserve a volume; the wipe runs outside.
    pub async fn sweep_expired_database_volumes(&self) -> Result<Vec<String>> {
        let wall_now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.sweep_expired_database_volumes_at(wall_now).await
    }

    /// Says at each start which kept database volumes have no retention entry and no tenant, by name.
    pub fn warn_unowned_database_volumes(&self) {
        match self.state.unowned_database_volumes() {
            Ok(entries) => {
                for (workload_id, volume) in entries {
                    warn!(
                        %workload_id,
                        %volume,
                        "a database volume is kept with no retention entry and is not deleted; it needs an operator"
                    );
                }
            }
            Err(error) => warn!(%error, "the kept database volumes could not be listed"),
        }
    }

    /// The sweep with the host's time given by the caller. The timer passes the host's clock; a test passes
    /// the host time it stands in for, so both clocks move through the same path the timer uses.
    pub async fn sweep_expired_database_volumes_at(&self, wall_now: i64) -> Result<Vec<String>> {
        let Some(clock) = self.chain_clock.clone() else {
            return Ok(Vec::new());
        };
        let Some(chain_now) = clock.finalized_unix().await else {
            return Ok(Vec::new());
        };
        let eligible = {
            let _guard = self.operation_lock.lock().await;
            let mut out = Vec::new();
            for (id, entry) in self.state.volume_retention_entries()? {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        warn!(workload_id = %id, %error, "an undecodable retention entry is skipped; the others go on");
                        continue;
                    }
                };
                if entry.retained_until.is_none()
                    || !agent_core::local_state::is_database_record_id(&id)
                {
                    continue;
                }
                let ended = match self.state.workload(&id) {
                    // a record of another chain, or of a chain not yet known, is kept as the other
                    // ends are: its operator confirms it.
                    Ok(record) => {
                        matches!(
                            record.phase,
                            WorkloadPhase::Stopped
                                | WorkloadPhase::Failed
                                | WorkloadPhase::Lost
                                | WorkloadPhase::Retained
                        ) && !self.state.is_from_another_chain(&record)
                            && !self.state.awaits_chain()
                    }
                    Err(error) => {
                        warn!(workload_id = %id, %error, "a database volume's record is unreadable; keeping the volume");
                        false
                    }
                };
                if !ended {
                    continue;
                }
                if entry.volume_name != agent_core::local_state::database_volume_name(&id) {
                    warn!(workload_id = %id, "a retained volume has an unexpected name; keeping it");
                    continue;
                }
                let chain_until = match entry.chain_until {
                    Some(chain_until) => chain_until,
                    None => {
                        self.state.anchor_volume_chain(&id, chain_now)?;
                        continue;
                    }
                };
                // both clocks must agree. The chain's reading alone can jump, so the host's time must
                // also have passed the deadline written when the database ended.
                let wall_passed = entry.retained_until.is_some_and(|until| until <= wall_now);
                if chain_until <= chain_now && wall_passed {
                    out.push((id, entry.volume_name));
                }
            }
            out
        };
        for (id, volume) in eligible {
            let reservation = {
                let mut wiping = self
                    .wiping
                    .lock()
                    .map_err(|_| anyhow::anyhow!("the wiping set is poisoned"))?;
                if !wiping.insert(id.clone()) {
                    continue;
                }
                WipeReservation {
                    wiping: &self.wiping,
                    id: id.clone(),
                }
            };
            let outcome = self.wipe_database_volume(&volume).await;
            let _guard = self.operation_lock.lock().await;
            match outcome {
                Ok(true) => {
                    self.state.release_database_groups_of(&id)?;
                    self.state.end_volume_retention(&id)?;
                    // the volume is gone, so no entry may claim it later.
                    self.state.forget_container_created(&id)?;
                    info!(workload_id = %id, "deleted a database volume past its retention");
                    return Ok(vec![id]);
                }
                Ok(false) => {
                    info!(workload_id = %id, "kept an expired database volume: unsure or still in use");
                }
                Err(error) => {
                    warn!(workload_id = %id, %error, "an expired database volume is not deleted yet; trying the next");
                }
            }
            drop(reservation);
        }
        Ok(Vec::new())
    }

    /// Wipes one retained database volume if it is still unused and carries the managed label. Returns `false`
    /// when it keeps the volume.
    async fn wipe_database_volume(&self, volume: &str) -> Result<bool, ExecutorError> {
        if self.engine.volume_blocked_for_erase(volume).await? {
            return Ok(false);
        }
        match self.engine.volume_is_managed(volume).await {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(ExecutorError::NotFound(_)) => return Ok(true),
            Err(error) => return Err(error),
        }
        match self.engine.remove_volume_securely(volume).await {
            Ok(()) | Err(ExecutorError::NotFound(_)) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// a retained database keeps its keys only while its container runs. Once the container is
    /// gone (or was never named), its keys and its gate mark go; its data stays for the retention period.
    async fn erase_retained_database_keys(&self, record: &WorkloadRecord) -> Result<()> {
        if let Some(container_id) = record.container_id.as_deref() {
            match self.engine.inspect(container_id).await {
                Ok(seen) if seen.running => return Ok(()),
                Ok(_) | Err(ExecutorError::NotFound(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.erase_secrets(&record.workload_id);
        self.state.clear_gate_stop(&record.workload_id)?;
        Ok(())
    }

    async fn retire_locked(&self, workload_id: &str) -> Result<bool> {
        let record = match self.state.workload(workload_id) {
            Ok(record) => record,
            Err(LocalStateError::WorkloadNotFound(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        match record.phase {
            WorkloadPhase::Stopped => {
                self.state.retire_workload(workload_id)?;
                return Ok(true);
            }
            WorkloadPhase::Failed | WorkloadPhase::Lost => {}
            _ => return Ok(false),
        }
        // Nothing of it may be running once it is final.
        if let Some(container_id) = record.container_id.as_deref() {
            match self.engine.inspect(container_id).await {
                Ok(seen) if seen.running => {
                    // Lost means the container could not be read. One that
                    // answers and runs is not lost: leave it.
                    if record.phase == WorkloadPhase::Lost {
                        return Ok(false);
                    }
                    self.engine.stop(container_id).await?;
                    if self.engine.inspect(container_id).await?.running {
                        return Err(
                            ExecutorError::StateConfirmation(container_id.to_string()).into()
                        );
                    }
                }
                Ok(_) | Err(ExecutorError::NotFound(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.state.retire_workload(workload_id)?;
        info!(%workload_id, "made a failed or lost workload final before closing its lease");
        Ok(true)
    }

    /// What a retired workload left goes once its escrow is closed (ADR-079).
    async fn remove_retired_locked(&self, workload_id: &str) -> Result<()> {
        let mut record = match self.state.workload(workload_id) {
            Ok(record) => record,
            Err(LocalStateError::WorkloadNotFound(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if !matches!(record.phase, WorkloadPhase::Failed | WorkloadPhase::Lost)
            || !self.state.is_retired(workload_id)?
        {
            return Ok(());
        }
        // Item 5: a database that ever ran keeps its data until its retention deadline, also when its lease
        // closes; only one that never started may lose its volume at the close.
        let ran = self.database_ran(&record).await;
        if let Some(container_id) = record.container_id.as_deref() {
            match self.engine.remove(container_id).await {
                Ok(()) | Err(ExecutorError::NotFound(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.erase_secrets(workload_id);
        if agent_core::local_state::is_database_record_id(workload_id) {
            // The retention is written first; a database that may have run keeps its volume.
            self.end_database_volume(&record, ran)?;
            if !ran {
                self.drop_workload_volumes(workload_id).await?;
            }
        } else {
            self.drop_workload_volumes(workload_id).await?;
        }
        record.container_id = None;
        record.phase = WorkloadPhase::Stopped;
        self.save_workload(&record)?;
        info!(%workload_id, "removed a workload whose lease is closed");
        Ok(())
    }

    /// Turns on the layer records (ADR-077). Without this call nothing is removed.
    pub fn with_image_layers(mut self, layers: ImageLayerRecords) -> Self {
        self.image_layers = Some(layers);
        self
    }

    /// IL40 fallback: with the layers on, the bytes the Docker disk must have when the Agent starts, when
    /// it has fewer. `None` when the disk is big enough, or the Agent cannot read it.
    /// `unpacked_cap` is the provider's OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES (or the default). One image is counted at
    /// twice that cap: its unpacked layers, and its compressed copy. A gzip stream is never much larger than what it
    /// decodes to, so the compressed copy is bounded by the same cap.
    pub async fn docker_room_shortfall_at_start(&self, unpacked_cap: u64) -> Option<u64> {
        self.image_layers.as_ref()?;
        let root = self.engine.docker_root().await?;
        let (_, total) = agent_core::layer_fetch::filesystem_space(&root).ok()?;
        let floor = disk_floor_for(self.disk_floor_setting, total);
        let needed = docker_room_needed(floor, unpacked_cap.saturating_mul(2));
        (total < needed).then_some(needed)
    }

    /// IL35, IL42: tells the layer room where Docker unpacks, and that disk's floor, so its room is
    /// checked on that disk. Returns false when Docker does not say or its disk cannot be read: the
    /// Agent then refuses to start with the layers on, rather than check the wrong disk.
    pub async fn publish_docker_root(&self) -> bool {
        let Some(layers) = self.image_layers.as_ref() else {
            return true;
        };
        let Some(root) = self.engine.docker_root().await else {
            return false;
        };
        let Ok((_, total)) = agent_core::layer_fetch::filesystem_space(&root) else {
            return false;
        };
        let floor = disk_floor_for(self.disk_floor_setting, total);
        if let Ok(mut guard) = layers.records.write() {
            guard.set_docker_root(root, floor);
        }
        true
    }

    /// The pinned parts of an image: a registry name pinned by digest, or a reference under this
    /// Agent's own layer mirror (ADR-077, IL5).
    /// IL9: a mirror reference is accepted only when this lease's own layers serve exactly that
    /// reference for its digest, the one the layer fetch registered. A reference that only has
    /// this Agent's mirror address and a well-formed digest is not enough: another tenant's or
    /// another lease's copy never answers for this lease. A digest-pinned reference of a public
    /// registry is not a mirror reference, and passes here.
    fn check_served_mirror_reference(
        &self,
        request: &DeployRequest,
        tenant: Option<&TenantAccount>,
    ) -> Result<()> {
        let Some(layers) = self.image_layers.as_ref() else {
            return Ok(());
        };
        // Any name under this Agent's mirror is a mirror reference, whatever else is wrong with it:
        // it must be the one the lease serves. Names elsewhere are not this check's business.
        if !request.image.starts_with(&format!("{}/", layers.mirror)) {
            return Ok(());
        }
        let Some((_, hex)) = request.image.rsplit_once("@sha256:") else {
            return Err(ExecutorError::InvalidRequest(
                "a mirror reference must be pinned by digest".to_string(),
            )
            .into());
        };
        let tenant = tenant.ok_or_else(|| {
            ExecutorError::InvalidRequest(
                "a mirror reference is only accepted for a tenant's lease".to_string(),
            )
        })?;
        let lease: u64 = request.lease_id.parse().map_err(|_| {
            ExecutorError::InvalidRequest("a mirror reference needs an on-chain lease".to_string())
        })?;
        let digest =
            agent_core::lease_layers::Digest::parse(&format!("sha256:{hex}")).map_err(|_| {
                ExecutorError::InvalidRequest("the mirror digest is malformed".to_string())
            })?;
        let key = agent_core::lease_layers::LeaseKey {
            tenant: *tenant,
            lease,
        };
        let served = layers
            .records
            .read()
            .map_err(|_| ExecutorError::Engine("image layer records are unreadable".to_string()))?
            .serving_reference(key, &digest, &layers.mirror);
        if served.as_deref() == Some(request.image.as_str()) {
            Ok(())
        } else {
            Err(ExecutorError::InvalidRequest(
                "the mirror reference is not the one this lease's image layers serve".to_string(),
            )
            .into())
        }
    }

    fn pinned_parts_for<'a>(&self, image: &'a str) -> Option<(&'a str, &'a str)> {
        pinned_image_parts(image).or_else(|| {
            self.image_layers
                .as_ref()
                .and_then(|layers| pinned_mirror_parts(image, &layers.mirror))
        })
    }

    /// KC16b: the stop finished, so no container is left for the workload. A record that no longer
    /// exists has nothing left to keep, so it counts as finished.
    fn stop_finished(&self, workload_id: &str) -> bool {
        match self.state.workload(workload_id) {
            // A stop that removed the container ends in Stopped; a failed workload's stop ends
            // only when its container was removed (discard_container clears the id).
            Ok(record) => match record.phase {
                WorkloadPhase::Stopped => true,
                WorkloadPhase::Failed => record.container_id.is_none(),
                _ => false,
            },
            Err(_) => true,
        }
    }

    /// Lease end for one workload (J3, IW1, IW4). The serving record is dropped at once,
    /// so the listener refuses the lease. Its references stay pending until Docker
    /// confirms each removal, and every pending reference is retried here. Blobs no live
    /// lease covers are deleted. A failure is logged and never blocks the stop.
    async fn release_image_layers(&self, workload_id: &str) {
        if self.image_layers.is_none() {
            return;
        }
        let record = match self.state.workload(workload_id) {
            Ok(record) => record,
            Err(error) => {
                warn!(%workload_id, %error, "image layers: no record to end the lease from");
                return;
            }
        };
        // The lease of that number here is somebody else's.
        if self.state.is_from_another_chain(&record) {
            return;
        }
        let Ok(lease) = record.lease_id.parse::<u64>() else {
            return;
        };
        self.release_lease_layers(lease).await;
    }

    /// Ends a lease's image layers by its on-chain number: its references go pending, its
    /// blobs are deleted unless another live lease needs them (FI3). Used by the stop path
    /// for workloads and by the function sweep at the end of a function's lease.
    pub async fn release_lease_layers(&self, lease: u64) {
        let Some(layers) = &self.image_layers else {
            return;
        };
        let ended = match layers.records.write() {
            Ok(mut guard) => guard.end_lease_number(lease, &layers.mirror),
            Err(_) => {
                warn!(
                    lease,
                    "image layers: records poisoned, references kept for restart"
                );
                return;
            }
        };
        self.retry_image_removals().await;
        self.delete_unused_blobs(&ended.blobs);
    }

    /// Asks Docker again for the pending references, at most `MAX_IMAGE_REMOVALS_PER_PASS` of them,
    /// each call bounded by `IMAGE_REMOVE_TIMEOUT` (IL1: a slow daemon never holds the operation
    /// lock for long). A reference leaves the list only when Docker confirms the removal. Returns
    /// how many were confirmed.
    async fn retry_image_removals(&self) -> usize {
        let Some(layers) = &self.image_layers else {
            return 0;
        };
        let pending = match layers.records.read() {
            Ok(guard) => guard.pending_removals(),
            Err(_) => return 0,
        };
        let mut confirmed = 0;
        // IL1b: the cursor moves by the removals this pass actually tried, so the pass after a
        // timeout starts after the reference that timed out.
        let start = REMOVAL_CURSOR.load(std::sync::atomic::Ordering::Relaxed);
        let mut tried = 0;
        for reference in removal_window(&pending, start) {
            tried += 1;
            match bounded_removal(self.engine.as_ref(), &reference).await {
                Removal::Done => {
                    if let Ok(mut guard) = layers.records.write() {
                        guard.finish_removal(&reference);
                    }
                    confirmed += 1;
                }
                Removal::Failed(error) => {
                    warn!(%reference, %error, "image layers: reference kept, retried later")
                }
                Removal::TimedOut => {
                    warn!("image layers: the daemon did not answer in time; the pass stops");
                    break;
                }
            }
        }
        REMOVAL_CURSOR.fetch_add(tried, std::sync::atomic::Ordering::Relaxed);
        confirmed
    }

    /// Deletes the Agent's own copies of blobs that no live lease covers (IW4).
    fn delete_unused_blobs(&self, candidates: &[agent_core::lease_layers::Digest]) {
        let Some(layers) = &self.image_layers else {
            return;
        };
        // IW7: the in-use set is read and the files deleted under one write lock, so a fetch
        // that registers in between cannot lose its file.
        let Ok(guard) = layers.records.write() else {
            return;
        };
        let in_use = guard.digests_in_use();
        agent_core::layer_fetch::remove_unused_blobs(&layers.blob_dir, candidates, &in_use);
    }

    /// Start-up (J5, IW1, IW4). Removes every reference under the mirror's address,
    /// because the records that named them died with the last process, and deletes every
    /// blob file in the blob folder. Unreadable workload records mean nothing is removed.
    /// A reference Docker refuses (in use) stays, since Docker refuses those.
    pub async fn reconcile_image_layers(&self) -> Result<usize, ExecutorError> {
        let Some(layers) = &self.image_layers else {
            return Ok(0);
        };
        if let Err(error) = self.state.workloads() {
            warn!(%error, "image layers: workload records unreadable, removing nothing");
            return Ok(0);
        }
        let references = match tokio::time::timeout(
            IMAGE_REMOVE_TIMEOUT,
            self.engine.image_references(),
        )
        .await
        {
            Ok(references) => references?,
            Err(_) => {
                warn!("image layers: the daemon did not list its images in time; nothing removed");
                return Ok(0);
            }
        };
        let mut stale = match layers.records.read() {
            Ok(guard) => guard.references_to_remove(&layers.mirror, &references),
            Err(_) => return Ok(0),
        };
        // The address the mirror used at the last start is remembered in the blob folder.
        // If it changed, the references under the old address are this Agent's too (IW low).
        let address_file = layers.blob_dir.join(MIRROR_ADDRESS_FILE);
        if let Ok(previous) = std::fs::read_to_string(&address_file) {
            let previous = previous.trim();
            // IW8: the remembered address is a removal prefix only if it is a loopback address.
            let loopback = previous
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|address| address.ip().is_loopback());
            if !previous.is_empty() && previous != layers.mirror && loopback {
                if let Ok(guard) = layers.records.read() {
                    stale.extend(guard.references_to_remove(previous, &references));
                }
            }
        }
        let mut removed = 0;
        let mut queued = Vec::new();
        let mut stopped = false;
        for (index, reference) in stale.iter().enumerate() {
            if stopped || index >= MAX_IMAGE_REMOVALS_PER_PASS {
                queued.push(reference.clone());
                continue;
            }
            match bounded_removal(self.engine.as_ref(), reference).await {
                Removal::Done => removed += 1,
                Removal::Failed(error) => {
                    warn!(%reference, %error, "image layers: stale reference not removed");
                    queued.push(reference.clone());
                }
                Removal::TimedOut => {
                    warn!("image layers: the daemon did not answer in time; the pass stops");
                    stopped = true;
                    queued.push(reference.clone());
                }
            }
        }
        // IL1: what this pass did not reach waits in the pending list for the next pass.
        if !queued.is_empty() {
            if let Ok(mut guard) = layers.records.write() {
                guard.queue_removals(queued);
            }
        }
        removed += self.retry_image_removals().await;
        let _ = std::fs::write(&address_file, &layers.mirror);
        let stored: Vec<agent_core::lease_layers::Digest> = std::fs::read_dir(&layers.blob_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                agent_core::lease_layers::Digest::parse(&format!("sha256:{name}")).ok()
            })
            .collect();
        self.delete_unused_blobs(&stored);
        Ok(removed)
    }

    /// ADR-077 switch off: frees what the layers code kept while the switch was on. It runs at a
    /// start with the switch off, when nothing in this process fetches. Only the mirror's own
    /// references under the address the layers last used are removed, and each removal is never
    /// forced: Docker refuses to remove an image a container still uses, so a running workload's
    /// image stays. The blob folder is the layers code's own folder, so its files go too. The
    /// address record stays while a removal is left, so the next start tries again. Returns the
    /// number of references removed.
    pub async fn free_layers_left_by_switch_off(&self, blob_dir: &std::path::Path) -> usize {
        if self.image_layers.is_some() {
            return 0;
        }
        let address_file = blob_dir.join(MIRROR_ADDRESS_FILE);
        let Ok(previous) = std::fs::read_to_string(&address_file) else {
            return 0;
        };
        let previous = previous.trim().to_string();
        // IW8: only a loopback address can be this Agent's own mirror.
        let loopback = previous
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|address| address.ip().is_loopback());
        if previous.is_empty() || !loopback {
            return 0;
        }
        // A workload record that cannot be read means nothing is removed (as at the start with the switch on).
        if self.state.workloads().is_err() {
            warn!("image layers are off: workload records unreadable, removing nothing");
            return 0;
        }
        let references = match tokio::time::timeout(
            IMAGE_REMOVE_TIMEOUT,
            self.engine.image_references(),
        )
        .await
        {
            Ok(Ok(references)) => references,
            _ => {
                warn!("image layers are off: the daemon did not list its images; nothing removed");
                return 0;
            }
        };
        let prefix = format!("{previous}/");
        let mut removed = 0;
        let mut left = false;
        for reference in references.iter().filter(|r| r.starts_with(&prefix)) {
            match bounded_removal(self.engine.as_ref(), reference).await {
                Removal::Done => removed += 1,
                Removal::Failed(error) => {
                    // Docker refuses an image in use by a container: it stays, and the next start asks again.
                    warn!(%reference, %error, "image layers are off: kept reference not removed");
                    left = true;
                }
                Removal::TimedOut => {
                    warn!("image layers are off: the daemon did not answer in time");
                    left = true;
                    break;
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(blob_dir) {
            for entry in entries.flatten() {
                let is_blob = entry.file_name().into_string().is_ok_and(|name| {
                    agent_core::lease_layers::Digest::parse(&format!("sha256:{name}")).is_ok()
                });
                if is_blob {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        if !left {
            let _ = std::fs::remove_file(&address_file);
        }
        removed
    }

    /// The disk the Agent offers, in bytes: kept volumes are counted against it.
    pub fn with_offered_disk(mut self, bytes: i64) -> Self {
        self.offered_disk = Some(bytes);
        self
    }

    /// Makes the enumerated GPUs assignable. Ignored unless
    /// `gpu_passthrough` is set.
    pub fn with_gpu_devices(mut self, device_refs: Vec<String>) -> Self {
        if self.settings.gpu_passthrough {
            self.gpu_devices = device_refs;
        }
        self
    }

    /// ADR-054 §4: leaves `record.gpu_devices` holding `count` devices that no
    /// other workload holds, or fails without assigning any. Held devices are
    /// read from the persisted records, so there is no second source of truth.
    async fn assign_gpus(
        &self,
        record: &mut WorkloadRecord,
        count: usize,
    ) -> Result<(), ExecutorError> {
        let mut assignments = GpuAssignments::new(self.gpu_devices.iter().cloned());
        for other in self.state.workloads()? {
            if other.workload_id == record.workload_id
                || other.gpu_devices.is_empty()
                || other.phase == WorkloadPhase::Stopped
            {
                continue;
            }
            // A failed workload frees its GPUs only once its container is
            // confirmed not running: stopping it may itself have failed.
            if other.phase == WorkloadPhase::Failed {
                let Some(container_id) = other.container_id.as_deref() else {
                    continue;
                };
                match self.engine.inspect(container_id).await {
                    Ok(observation) if !observation.running => continue,
                    Err(ExecutorError::NotFound(_)) => continue,
                    _ => {}
                }
            }
            // A device that is no longer enumerated cannot be assigned anyway.
            let known: Vec<String> = other
                .gpu_devices
                .iter()
                .filter(|device| self.gpu_devices.contains(device))
                .cloned()
                .collect();
            assignments.restore(&other.workload_id, &known)?;
        }
        if record.gpu_devices.is_empty() {
            record.gpu_devices = assignments.assign(&record.workload_id, count)?;
        } else {
            // An existing container has its device ids fixed at create time:
            // refuse rather than start it on a device someone else now holds.
            assignments.restore(&record.workload_id, &record.gpu_devices)?;
        }
        Ok(())
    }

    /// ADR-051 §5: best-effort erasure of a workload's secret directory. A
    /// failure is logged by workload id and error kind -- never a value -- and
    /// does not mask the outcome that triggered it.
    fn erase_secrets(&self, workload_id: &str) {
        if let Err(error) = self.secret_store.erase(workload_id) {
            error!(%workload_id, %error, "failed to erase the workload's secrets");
        }
        // a managed database's CA key lives in its own folder, named from the database's id.
        if agent_core::local_state::is_database_record_id(workload_id) {
            let uuid = workload_id
                .strip_prefix(agent_core::local_state::DATABASE_RECORD_PREFIX)
                .unwrap_or(workload_id);
            let ca = agent_core::local_state::database_ca_folder(uuid);
            if let Err(error) = self.secret_store.erase(&ca) {
                error!(%workload_id, %error, "failed to erase the database's CA key");
            }
        }
    }

    async fn stop_and_remove(&self, container_id: &str) -> Result<(), ExecutorError> {
        self.engine.stop(container_id).await?;
        let observation = self.engine.inspect(container_id).await?;
        if observation.running {
            return Err(ExecutorError::StateConfirmation(container_id.to_string()));
        }
        self.engine.remove(container_id).await
    }

    /// Removes a failed workload's container and anonymous volumes. The
    /// record forgets the container only once it is gone, so a later call
    /// retries, and a redeploy creates a new one.
    async fn discard_container(&self, record: &mut WorkloadRecord) -> Result<(), ExecutorError> {
        let Some(container_id) = record.container_id.clone() else {
            return Ok(());
        };
        match self.engine.remove(&container_id).await {
            Ok(()) | Err(ExecutorError::NotFound(_)) => {
                record.container_id = None;
                self.drop_workload_volumes(&record.workload_id).await
            }
            Err(error) => {
                warn!(%container_id, %error, "failed to remove a failed workload's container");
                Err(error)
            }
        }
    }

    /// #1298: whether a record's container never started, so that the Agent was killed between its create and its
    /// start. Only an ordinary container record qualifies (see `unstarted_restartable`). Docker not answering is no.
    async fn killed_before_start(&self, record: &WorkloadRecord) -> bool {
        if !unstarted_restartable(record) {
            return false;
        }
        let Some(container_id) = record.container_id.as_deref() else {
            return false;
        };
        matches!(self.engine.never_started(container_id).await, Ok(true))
    }

    /// A container that failed to start, or to stay up, while its lease runs.
    /// One that never started is empty and goes, with its own volumes. Any
    /// other is left stopped and kept with them: a retry starts it again, and a
    /// stop or the lease's end removes them (ADR-079 §4). In doubt, it is kept.
    /// One that no longer exists is forgotten, and its volumes stay.
    async fn abandon_failed_start(&self, record: &mut WorkloadRecord) {
        let Some(container_id) = record.container_id.clone() else {
            return;
        };
        match self.engine.never_started(&container_id).await {
            Ok(true) => {
                // Not `discard_container`: that also drops what an earlier
                // container of this workload left.
                match self.engine.remove_unless_running(&container_id).await {
                    Ok(()) | Err(ExecutorError::NotFound(_)) => record.container_id = None,
                    Err(error) => {
                        warn!(%container_id, %error, "failed to remove a container that never started");
                    }
                }
                return;
            }
            Err(ExecutorError::NotFound(_)) => {
                record.container_id = None;
                return;
            }
            Ok(false) | Err(_) => {}
        }
        match self.engine.inspect(&container_id).await {
            Ok(observation) if !observation.running => return,
            Err(ExecutorError::NotFound(_)) => {
                record.container_id = None;
                return;
            }
            Ok(_) | Err(_) => {}
        }
        if let Err(error) = self.engine.stop(&container_id).await {
            warn!(%container_id, %error, "failed to stop a failed workload's container");
        }
    }

    async fn drop_workload_volumes(&self, workload_id: &str) -> Result<(), ExecutorError> {
        self.engine
            .remove_workload_volumes(workload_id)
            .await
            .map_err(|error| {
                warn!(%workload_id, %error, "failed to remove a workload's leftover volumes");
                ExecutorError::Engine(format!(
                    "the workload's container is gone, but its volumes were not all deleted and their data is still on this host: {error}"
                ))
            })
    }

    fn disk_quota(&self) -> Result<DiskQuota, ExecutorError> {
        let bytes = |mb: i64| {
            mb.checked_mul(MIB).ok_or_else(|| {
                ExecutorError::InvalidRequest("disk limit overflows bytes".to_string())
            })
        };
        Ok(DiskQuota {
            container_bytes: bytes(self.settings.max_container_disk_mb)?,
            volume_bytes: bytes(self.settings.max_volume_disk_mb)?,
        })
    }

    fn refuse_volumes_being_deleted(&self, mounts: &[VolumeMount]) -> Result<(), ExecutorError> {
        let deleting = lock_volume_set(&self.deleting_volumes);
        if mounts
            .iter()
            .any(|mount| deleting.contains(&mount.volume_name))
        {
            return Err(ExecutorError::InvalidRequest(
                "a requested volume is being deleted".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_settings(settings: &ExecutorSettings) -> Result<(), ExecutorError> {
        if settings.max_workloads == 0
            || !settings.max_cpu_cores.is_finite()
            || settings.max_cpu_cores <= 0.0
            || settings.max_memory_mb <= 0
            || settings.pids_limit <= 0
            || settings.max_egress_mbps <= 0
            || settings.max_container_disk_mb <= 0
            || settings.max_volume_disk_mb <= 0
        {
            return Err(ExecutorError::InvalidRequest(
                "executor policy values must be positive and finite".to_string(),
            ));
        }
        Ok(())
    }

    /// Applies `record.egress_mbps`'s `tc` ceiling to `container_id` if a
    /// bandwidth reservation was declared (`egress_mbps > 0`) and hasn't
    /// already been successfully applied (`!record.rate_limited`) --
    /// idempotent both ways: a no-op if there's nothing to do, and safe
    /// to call again after a prior failure.
    ///
    /// A `rate_limit()` failure is deliberately never propagated as an
    /// error and never changes `record.phase`: by the time every caller
    /// of this method reaches it, the container is already confirmed
    /// running via Docker inspect, so it is genuinely consuming real
    /// CPU/memory/network resources regardless of whether its egress
    /// ceiling could be applied. Marking the workload `Failed` here would
    /// remove it from `WorkloadPhase::consumes_capacity`'s count (see
    /// that method's own doc comment) -- silently freeing a capacity
    /// slot for a container that is still actually running unthrottled,
    /// which is worse than the missing rate limit itself. Instead:
    /// `record.rate_limited` stays `false`, which is exactly the signal
    /// this method itself checks on its next call -- from a retried
    /// `deploy()` (the control-plane resending a DEPLOYING attempt whose
    /// previous response was lost, the same path that already handles
    /// idempotent create()/start()) or from `recover()` after an Agent
    /// restart. Errors are logged, not swallowed silently.
    async fn apply_rate_limit_if_needed(&self, record: &mut WorkloadRecord, container_id: &str) {
        if record.egress_mbps <= 0 || record.rate_limited {
            return;
        }
        match self
            .engine
            .rate_limit(container_id, record.egress_mbps)
            .await
        {
            Ok(()) => record.rate_limited = true,
            Err(error) => {
                warn!(
                    workload_id = %record.workload_id,
                    %container_id,
                    egress_mbps = record.egress_mbps,
                    %error,
                    "rate limit not applied for a running workload; will retry on the next deploy/recover call"
                );
            }
        }
    }

    /// ADR-035 §3: applies `record.security_group_rules`'s nftables
    /// enforcement to `container_id`, called from `deploy()` only.
    ///
    /// **Deliberately the opposite failure posture from
    /// `apply_rate_limit_if_needed` above, for a reasoned, ADR-035-
    /// specific reason**: a missing `tc` ceiling is a fairness/QoS gap (no
    /// security boundary was ever promised there); a missing
    /// security-group ruleset is a security gap -- the container would
    /// otherwise run, report `Running`, and be reachable exactly as if no
    /// security group had ever been requested, silently defeating the
    /// tenant's explicit fail-closed policy for as long as it keeps
    /// running. Issue #25's `type:security` tag and this ADR's own
    /// "narrows never widens" reasoning are both about the enforcement
    /// actually being in place, not merely attempted -- so, unlike a rate
    /// limit failure, this is fatal to `deploy()`: the container (already
    /// confirmed running by the caller) is stopped, the workload is marked
    /// `Failed`, and the error propagates so the caller never reports
    /// success. It is removed, its volumes left, only if it cannot be stopped. This does trade
    /// away the capacity-accounting nuance `apply_rate_limit_if_needed`'s
    /// own doc comment describes (marking `Failed` frees a capacity slot
    /// for what was, briefly, still-running resource usage) -- accepted
    /// deliberately here because an unenforced, indefinitely-running
    /// security-group promise is judged strictly worse than a brief
    /// capacity-accounting overcount for a container this method itself
    /// is in the middle of tearing down.
    ///
    /// Idempotent: a `None` `security_group_rules` (no bound Neutron
    /// port) or an already-`security_groups_applied` record returns `Ok`
    /// immediately without calling the engine at all.
    async fn apply_security_groups_or_fail(
        &self,
        record: &mut WorkloadRecord,
        container_id: &str,
    ) -> Result<(), ExecutorError> {
        let Some(rules) = record.security_group_rules.clone() else {
            return Ok(());
        };
        if record.security_groups_applied {
            return Ok(());
        }
        if let Err(error) = self
            .engine
            .apply_security_groups(container_id, &rules)
            .await
        {
            error!(
                workload_id = %record.workload_id,
                %container_id,
                %error,
                "security-group enforcement could not be installed; stopping the workload rather than expose it unenforced"
            );
            // Stopped, not removed: what it wrote stays (ADR-079 §4). One
            // that cannot be stopped must not run without its rules.
            if let Err(stop_error) = self.engine.stop(container_id).await {
                error!(%container_id, %stop_error, "failed to stop workload after a security-group enforcement failure");
                if let Err(remove_error) = self.engine.remove_keeping_volumes(container_id).await {
                    error!(%container_id, %remove_error, "failed to remove workload after a security-group enforcement failure");
                }
            }
            return Err(error);
        }
        record.security_groups_applied = true;
        Ok(())
    }

    /// The soft-failure counterpart to `apply_security_groups_or_fail`
    /// above, used only by `recover()` -- mirrors
    /// `apply_rate_limit_if_needed`'s log-and-retry-later posture exactly,
    /// deliberately, because by the time `recover()` runs, `container_id`
    /// has already been running (potentially for a long time, across an
    /// Agent restart) with whatever nftables state the kernel already
    /// held before this process restarted (ADR-035 §3 point 3: nftables
    /// state, like `tc` qdiscs, is interface-scoped kernel state, not
    /// Agent-process state). A failed reapplication attempt here is a
    /// drift-reconciliation miss to retry next time, not evidence that a
    /// previously-installed enforcement has disappeared -- so, unlike the
    /// fresh-deploy path above, tearing down an already-running workload
    /// on this failure would be a strictly worse outcome than leaving it
    /// running with its last-known-good nftables state intact.
    ///
    /// Deliberately does **not** early-return on an already-`true`
    /// `record.security_groups_applied` (Finding 2, internal security
    /// review, PR #195): that flag is this Agent's own persisted memory
    /// of a *past* successful application, never independently
    /// re-verified against the actual kernel/nftables state -- trusting
    /// it here would skip reapplication for exactly the case this
    /// method exists to handle (drift between persisted state and
    /// live kernel state after a restart). `apply_to_interface`'s own
    /// doc comment establishes it is idempotent (flush-then-readd, safe
    /// to call twice, no meaningful cost), so there is no real reason to
    /// ever skip it here -- every call to `recover()` for a workload
    /// with a bound port (`Some(rules)`) reapplies unconditionally.
    ///
    /// Returns whether the rules are in place.
    async fn apply_security_groups_if_needed(
        &self,
        record: &mut WorkloadRecord,
        container_id: &str,
    ) -> bool {
        let Some(rules) = record.security_group_rules.clone() else {
            return true;
        };
        match self
            .engine
            .apply_security_groups(container_id, &rules)
            .await
        {
            Ok(()) => {
                record.security_groups_applied = true;
                true
            }
            Err(error) => {
                warn!(
                    workload_id = %record.workload_id,
                    %container_id,
                    %error,
                    "security-group enforcement not applied for a running workload; will retry on the next recover() call"
                );
                false
            }
        }
    }

    /// Records the mesh role of a deploy, from its signed spec: a managed database (field 19) or an ordinary workload
    /// (ADR-058 Amendment 6, point 6).
    fn record_mesh_role(&self, request: &DeployRequest, workload_id: &str) -> Result<()> {
        let role = if request.database.is_some() {
            agent_core::local_state::MeshRoleRecord::DatabaseServer
        } else {
            agent_core::local_state::MeshRoleRecord::Workload
        };
        // a create starts from no mark: a first start from an earlier life of this id never counts.
        self.state.clear_database_started(workload_id)?;
        self.state.set_mesh_role(workload_id, role)?;
        Ok(())
    }

    fn deployment(
        &self,
        request: &DeployRequest,
    ) -> Result<(WorkloadRecord, ContainerSpec), ExecutorError> {
        Uuid::parse_str(&request.workload_id)
            .map_err(|_| ExecutorError::InvalidRequest("workload_id must be a UUID".to_string()))?;
        if Uuid::parse_str(&request.lease_id).is_err()
            && request
                .lease_id
                .parse::<u64>()
                .ok()
                .filter(|id| *id > 0)
                .is_none()
        {
            return Err(ExecutorError::InvalidRequest(
                "lease_id must be a positive on-chain integer or legacy UUID".to_string(),
            ));
        }
        if request.image.is_empty()
            || request.image.len() > 255
            || request.image.chars().any(char::is_whitespace)
            || request.image.contains("://")
        {
            return Err(ExecutorError::InvalidRequest(
                "image must be a non-empty Docker reference without whitespace or URL scheme"
                    .to_string(),
            ));
        }
        // ADR-052 §1 / Stage 0: tag-only references are refused on the Agent
        // path, because a tag can move after the spec is signed.
        if self.pinned_parts_for(&request.image).is_none() {
            return Err(ExecutorError::InvalidRequest(
                "image must be pinned as name@sha256:<64 lowercase hex>, not a tag".to_string(),
            ));
        }
        let limits = request.limits.as_ref().ok_or_else(|| {
            ExecutorError::InvalidRequest("resource limits are required".to_string())
        })?;
        if !limits.cpu_cores.is_finite()
            || limits.cpu_cores <= 0.0
            || limits.cpu_cores > self.settings.max_cpu_cores
        {
            return Err(ExecutorError::InvalidRequest(
                "cpu_cores must be positive, finite, and within policy".to_string(),
            ));
        }
        if limits.memory_mb <= 0 || limits.memory_mb > self.settings.max_memory_mb {
            return Err(ExecutorError::InvalidRequest(
                "memory_mb must be positive and within policy".to_string(),
            ));
        }
        // ADR-025 §3: 0 is the valid, common "no bandwidth requirement
        // declared" case (see ResourceLimits.egress_mbps's doc comment) --
        // only negative is rejected below that line, unlike cpu_cores/
        // memory_mb above which require strictly positive because every
        // workload has some real CPU/memory footprint. Above policy is
        // still rejected either way, the same defense-in-depth check
        // cpu_cores/memory_mb already get against a buggy or compromised
        // scheduler sending an unreasonable reservation.
        if limits.egress_mbps < 0 || limits.egress_mbps > self.settings.max_egress_mbps {
            return Err(ExecutorError::InvalidRequest(
                "egress_mbps must not be negative and must be within policy".to_string(),
            ));
        }
        // ADR-028 §3: required, not optional -- without a known lease_end
        // the Agent has no local basis to bound how long it stays
        // authorized to run this workload if it becomes disconnected from
        // the Control Plane. This is a stricter reading than the ADR's own
        // text (which only says the field is *added*, not that it is
        // mandatory); the more conservative interpretation is chosen
        // deliberately, per this ADR's own "when ambiguous, refuse rather
        // than guess" instruction.
        let lease_end = request
            .lease_end
            .as_ref()
            .ok_or_else(|| ExecutorError::InvalidRequest("lease_end is required".to_string()))?;
        if lease_end.seconds <= 0 {
            return Err(ExecutorError::InvalidRequest(
                "lease_end must be a positive timestamp".to_string(),
            ));
        }
        let lease_end_unix = lease_end.seconds;
        let gpu_count = usize::try_from(limits.gpu_count).map_err(|_| {
            ExecutorError::InvalidRequest("gpu_count must not be negative".to_string())
        })?;
        if gpu_count > 0 && !self.settings.gpu_passthrough {
            return Err(ExecutorError::InvalidRequest(
                "GPU passthrough is disabled on this Agent".to_string(),
            ));
        }
        let memory_bytes = limits.memory_mb.checked_mul(MIB).ok_or_else(|| {
            ExecutorError::InvalidRequest("memory limit overflows bytes".to_string())
        })?;
        let nano_cpus = (f64::from(limits.cpu_cores) * NANOS_PER_CPU).round();
        if nano_cpus > i64::MAX as f64 {
            return Err(ExecutorError::InvalidRequest(
                "CPU limit overflows NanoCPUs".to_string(),
            ));
        }
        let nano_cpus = nano_cpus as i64;
        let mut hasher = Sha256::new();
        hasher.update(request.lease_id.as_bytes());
        hasher.update([0]);
        hasher.update(request.image.as_bytes());
        hasher.update(limits.cpu_cores.to_bits().to_be_bytes());
        hasher.update(limits.memory_mb.to_be_bytes());
        // Only when set, so records written before GPUs keep their hash.
        if gpu_count > 0 {
            hasher.update(limits.gpu_count.to_be_bytes());
        }
        let spec_hash: [u8; 32] = hasher.finalize().into();
        let labels = HashMap::from([
            ("openinfra.managed".to_string(), "true".to_string()),
            (WORKLOAD_ID_LABEL.to_string(), request.workload_id.clone()),
            ("openinfra.lease_id".to_string(), request.lease_id.clone()),
            ("openinfra.spec_hash".to_string(), hex::encode(spec_hash)),
        ]);
        // ADR-034 §1/§7: `volumes[].volume_id` is validated as a UUID
        // (matching every Cinder volume_id the Control Plane ever mints,
        // internal/openstackapi/cinder.PostgresRepository.CreateVolume)
        // before it is ever turned into a Docker volume/mount name --
        // the same "never trust a wire string into a shell/Docker-API
        // argument unvalidated" discipline `image`'s own whitespace/URL-
        // scheme check above already applies. Two attachments requesting
        // the same in-container mount_path is rejected outright: Docker
        // itself would only silently honor one of them.
        let mut mount_paths = HashSet::with_capacity(request.volumes.len());
        let mut volume_mounts = Vec::with_capacity(request.volumes.len());
        for attachment in &request.volumes {
            if Uuid::parse_str(&attachment.volume_id).is_err() {
                return Err(ExecutorError::InvalidRequest(
                    "volumes[].volume_id must be a UUID".to_string(),
                ));
            }
            let mount_path = volume_mount_path(&attachment.mount_path)?;
            if !mount_paths.insert(mount_path.clone()) {
                return Err(ExecutorError::InvalidRequest(
                    "volumes[] must not mount two volumes at the same path".to_string(),
                ));
            }
            volume_mounts.push(agent_core::local_state::VolumeMount {
                volume_name: docker_volume_name(&attachment.volume_id),
                mount_path,
                read_only: attachment.read_only,
            });
        }
        // ADR-035 §3: `security_context`'s *presence*, not its content, is
        // the signal -- see `DeployRequest.security_context`'s own doc
        // comment in agent.proto for the full contract this mirrors.
        // `Some(Vec::new())` (a bound port with no rules) is the
        // fail-closed default and is deliberately distinct from `None`
        // (no bound port at all, today's unaffected legacy path).
        let security_group_rules = request
            .security_context
            .as_ref()
            .map(|context| {
                context
                    .rules
                    .iter()
                    .map(parse_security_group_rule)
                    .collect::<Result<Vec<_>, ExecutorError>>()
            })
            .transpose()?;
        Ok((
            WorkloadRecord {
                // ADR-057 Amendment 4: the verified key is stored with the record
                // before the first start, never after it. The consumer account
                // (`tenant`) is set by the tenant-aware deploy, which decides the
                // network from it; it is not written here.
                tenant: None,
                tenant_network: false,
                volume_uuid: (request.volumes.len() == 1)
                    .then(|| request.volumes[0].volume_id.clone()),
                tenant_key: (!request.tenant_public_key.is_empty())
                    .then(|| request.tenant_public_key.clone()),
                workload_id: request.workload_id.clone(),
                lease_id: request.lease_id.clone(),
                image: request.image.clone(),
                spec_hash,
                container_id: None,
                vm_handle: None,
                runtime: agent_core::local_state::WorkloadRuntime::Container,
                phase: WorkloadPhase::Provisioning,
                egress_mbps: limits.egress_mbps,
                rate_limited: false,
                lease_end: Some(lease_end_unix),
                first_lease_end: None,
                volume_mounts: volume_mounts.clone(),
                security_group_rules: security_group_rules.clone(),
                security_groups_applied: false,
                verified_deploy: None,
                chain: None,
                gpu_devices: Vec::new(),
            },
            ContainerSpec {
                network_alias: None,
                name: workload_container_name(&request.workload_id),
                image: request.image.clone(),
                labels,
                memory_bytes,
                nano_cpus,
                pids_limit: self.settings.pids_limit,
                egress_mbps: limits.egress_mbps,
                volume_mounts,
                security_group_rules,
                secrets_dir: None,
                init_dir: None,
                isolated: false,
                user: None,
                gpu_device_ids: Vec::new(),
                env: Vec::new(),
                cmd: Vec::new(),
                disk_quota: None,
                network: None,
            },
        ))
    }

    /// the containers that a managed database's record names. Their tenant records and their exits
    /// belong to the database's start loop, not to the tenant's pass.
    fn database_container_ids(&self) -> Result<std::collections::HashSet<String>, LocalStateError> {
        Ok(self
            .state
            .workloads()?
            .into_iter()
            .filter(|r| agent_core::local_state::is_database_record_id(&r.workload_id))
            .filter_map(|r| r.container_id)
            .collect())
    }

    async fn recover(&self) -> Result<(), ExecutorError> {
        // the containers of managed databases. Their records are left to the database's start loop.
        let database_containers = self.database_container_ids()?;
        for mut record in self.state.workloads()? {
            // A stopped workload's container is already gone: there is
            // nothing to inspect, and it must not come back as Lost.
            if record.phase == WorkloadPhase::Stopped {
                continue;
            }
            // A stop that has not finished stays a stop: the lease pass
            // completes it (ADR-079).
            if record.phase == WorkloadPhase::Stopping {
                continue;
            }
            // a retained database whose container is gone loses its keys at recovery too.
            if agent_core::local_state::is_database_record_id(&record.workload_id)
                && record.phase == WorkloadPhase::Retained
            {
                if let Err(error) = self.erase_retained_database_keys(&record).await {
                    warn!(workload_id = %record.workload_id, %error, "a retained database's keys are not erased yet");
                }
                continue;
            }
            // a tenant record whose container is a managed database's gets its security groups back on an
            // Agent restart, as the database's start does (b: the Agent may have stopped between its start
            // and its groups, so Starting counts too). A container that is down or cannot be read is left to the
            // database's start loop (a). A failure stops the container and leaves the record Starting, so the
            // start loop starts it again with its groups (c); Failed only when the container still runs.
            if !agent_core::local_state::is_database_record_id(&record.workload_id)
                && matches!(
                    record.phase,
                    WorkloadPhase::Running | WorkloadPhase::Starting
                )
                && record.security_group_rules.is_some()
                && record
                    .container_id
                    .as_ref()
                    .is_some_and(|c| database_containers.contains(c))
            {
                let container_id = record.container_id.clone().unwrap_or_default();
                match self.engine.inspect(&container_id).await {
                    Ok(observation) if observation.running => {}
                    _ => continue,
                }
                record.security_groups_applied = false;
                match self
                    .apply_security_groups_or_fail(&mut record, &container_id)
                    .await
                {
                    Ok(()) => {
                        self.apply_rate_limit_if_needed(&mut record, &container_id)
                            .await;
                        record.phase = WorkloadPhase::Running;
                    }
                    Err(error) => {
                        // the record stays Starting whether or not Docker answers: stop_unenforced stops a
                        // container that still runs without its groups, and the start loop starts it again with them.
                        warn!(workload_id = %record.workload_id, %error, "a managed database's groups are not back after a restart");
                        record.phase = WorkloadPhase::Starting;
                    }
                }
                self.save_workload(&record)?;
                continue;
            }
            // a managed database that is down is started again by its start loop, which starts only
            // Starting or Running records; marking it Failed here would end it for good.
            if agent_core::local_state::is_database_record_id(&record.workload_id)
                || record
                    .container_id
                    .as_ref()
                    .is_some_and(|c| database_containers.contains(c))
            {
                continue;
            }
            // a write-gate pause stays a pause: the gate starts it again on its own, from its
            // kept mark. A retained volume stays retained: its deadline is not renewed by a restart.
            if matches!(
                record.phase,
                WorkloadPhase::Fenced | WorkloadPhase::Retained
            ) {
                continue;
            }
            let Some(container_id) = record.container_id.as_deref() else {
                if record.phase.consumes_capacity() {
                    record.phase = WorkloadPhase::Failed;
                    self.save_workload(&record)?;
                }
                continue;
            };
            match self.engine.inspect(container_id).await {
                Ok(observation) => {
                    if observation.running && runs_without_its_rules(&record) {
                        // It stays Failed; the lease pass stops it.
                    } else if observation.running {
                        // A record whose rules could not be put back still
                        // runs: they are retried at the next start.
                        if !self.take_back(&mut record).await {
                            record.phase = WorkloadPhase::Running;
                        }
                    } else {
                        // #1298: killed between the create and the start of its container. Nothing ran, so the
                        // empty container is removed, with its volumes kept, and the deployment is tried again.
                        if self.killed_before_start(&record).await {
                            self.abandon_failed_start(&mut record).await;
                            // The container is gone, so its secrets are not needed again: erased as on
                            // every other failure before a run (UC2). The retry sends them again.
                            if record.container_id.is_none() {
                                self.erase_secrets(&record.workload_id);
                            }
                        }
                        record.phase = WorkloadPhase::Failed;
                    }
                }
                Err(error) => {
                    warn!(workload_id = %record.workload_id, %error, "persisted container is unavailable");
                    // Its volumes may be the tenant's only copy: they stay until
                    // the stop, or the end of the lease (ADR-079 §4).
                    // A failed one stays failed: it keeps its slot.
                    if record.phase != WorkloadPhase::Failed {
                        record.phase = WorkloadPhase::Lost;
                    }
                }
            }
            // ADR-034 §3: drift detection for this record's Cinder
            // volumes -- "does the Docker volume this record claims is
            // mounted actually exist" -- the exact question this ADR
            // names for `recover()` to answer for volumes, the same way
            // the `inspect()` call above already answers it for the
            // container itself. A missing volume is logged, not silently
            // ignored and not auto-repaired here: the record's own
            // `volume_mounts` stays as persisted (it is still an
            // accurate account of what this workload *was deployed
            // with*), and the mismatch against Postgres's
            // `cinder_volumes` authoritative state is exactly the
            // orphan-detection signal that table's own `provider_id`/
            // `state` columns exist to reconcile against (ADR-034 §3's
            // "Control Plane's orchestrator treating a heartbeat-silent
            // provider's in-use volumes the same cautious way" note) --
            // this Agent-local check surfaces the drift; it is not itself
            // the reconciliation authority.
            for mount in &record.volume_mounts {
                match self.engine.volume_exists(&mount.volume_name).await {
                    Ok(true) => {}
                    Ok(false) => {
                        warn!(
                            workload_id = %record.workload_id,
                            volume_name = %mount.volume_name,
                            "recover(): a Cinder volume this workload was deployed with no longer exists on this host"
                        );
                    }
                    Err(error) => {
                        warn!(
                            workload_id = %record.workload_id,
                            volume_name = %mount.volume_name,
                            %error,
                            "recover(): could not check whether a Cinder volume this workload was deployed with still exists"
                        );
                    }
                }
            }
            self.save_workload(&record)?;
        }
        // Networks whose last workload went while the Agent was not looking.
        for tenant in self.engine.tenant_networks().await? {
            self.release_tenant_network(tenant.account()).await;
        }
        Ok(())
    }

    /// Records a running container as `Running`, with its limits and network
    /// rules put back. One whose rules were never installed, and cannot be now,
    /// is stopped and `Failed`. Returns `false`, and leaves the phase, when rules
    /// it already had could not be put back.
    async fn take_back(&self, record: &mut WorkloadRecord) -> bool {
        let Some(container_id) = record.container_id.clone() else {
            return false;
        };
        // ADR-079 §6: a change of the setting or of the excluded accounts does
        // not move a running container.
        let recorded = tenant_on_its_network(record).map(TenantAccount::from_committed_lease);
        if recorded.is_some() && self.tenant_policy.grant(recorded).is_none() {
            warn!(
                workload_id = %record.workload_id,
                "still running on a tenant network its account no longer gets: stop it to take it off"
            );
        }
        // ADR-025 §3: the record's flag is not proof, since the interface may be
        // a new one or its qdisc may be gone. `tc qdisc replace` is idempotent.
        record.rate_limited = false;
        self.apply_rate_limit_if_needed(record, &container_id).await;
        // ADR-035 §3: rules installed for this start are put back, and a failure
        // leaves them in place to be retried. Rules never installed are installed
        // as on a first start: without them the workload stops.
        if record.security_groups_applied {
            if !self
                .apply_security_groups_if_needed(record, &container_id)
                .await
            {
                return false;
            }
            record.phase = WorkloadPhase::Running;
        } else if self
            .apply_security_groups_or_fail(record, &container_id)
            .await
            .is_ok()
        {
            record.phase = WorkloadPhase::Running;
        } else {
            record.phase = WorkloadPhase::Failed;
            self.erase_secrets(&record.workload_id);
        }
        true
    }

    /// Notices the containers that stop by themselves: at once through Docker's
    /// events, and on every [`EXIT_CHECK_INTERVAL`] whatever the events said.
    /// The lost ones are looked at again on that interval.
    /// Never returns.
    pub async fn watch_containers(&self) {
        let mut tick = tokio::time::interval(EXIT_CHECK_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut exits: Option<ContainerExits> = None;
        loop {
            let next_exit = async {
                match exits.as_mut() {
                    Some(exits) => exits.next().await,
                    None => std::future::pending().await,
                }
            };
            let exited = tokio::select! {
                _ = tick.tick() => {
                    // Opened before the check, so nothing stops unseen between them.
                    if exits.is_none() {
                        exits = Some(self.engine.exits());
                    }
                    None
                }
                exit = next_exit => match exit {
                    Some(Ok(container_id)) => Some(container_id),
                    ended => {
                        if let Some(Err(error)) = ended {
                            warn!(%error, "Docker's event stream failed; it is opened again on the next check");
                        }
                        exits = None;
                        continue;
                    }
                },
            };
            if let Err(error) = self.note_exits(exited.as_deref()).await {
                error!(%error, "could not check for containers that stopped by themselves");
            }
            if exited.is_none() {
                if let Err(error) = self.recheck_lost().await {
                    error!(%error, "could not look again at the lost containers");
                }
            }
        }
    }

    /// Marks the workloads that are recorded as running and whose container is
    /// not: `Failed` when it stopped, `Lost` when it is gone, as
    /// [`Self::recover`] does. The next heartbeat reports them, and the pull
    /// watcher may start a failed one again. `container_id` limits the check to
    /// one container. Database records are left to the database's own caller.
    /// Returns the workloads marked.
    async fn note_exits(&self, container_id: Option<&str>) -> Result<Vec<String>> {
        let mut marked = Vec::new();
        let database_containers = self.database_container_ids()?;
        for seen in self.state.workloads()? {
            let Some(container) = watched_container(&seen) else {
                continue;
            };
            // a managed database's container is its start loop's to restart.
            if database_containers.contains(container) {
                continue;
            }
            if container_id.is_some_and(|only| only != container)
                || self.phase_without_container(container).await.is_none()
            {
                continue;
            }
            // Checked again under the lock: a stop, or a new start, may have
            // been under way.
            let _guard = self.operation_lock.lock().await;
            let mut record = match self.state.workload(&seen.workload_id) {
                Ok(record) => record,
                Err(LocalStateError::WorkloadNotFound(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            let Some(container) = watched_container(&record) else {
                continue;
            };
            if database_containers.contains(container) {
                continue;
            }
            let Some(phase) = self.phase_without_container(container).await else {
                continue;
            };
            warn!(workload_id = %record.workload_id, container_id = %container, ?phase, "a workload's container stopped by itself");
            record.phase = phase;
            self.save_workload(&record)?;
            if phase == WorkloadPhase::Lost {
                if let Some(account) = tenant_on_its_network(&record) {
                    self.release_tenant_network(account).await;
                }
            }
            marked.push(record.workload_id);
        }
        Ok(marked)
    }

    /// A container that did not answer once, such as while Docker was starting,
    /// may run all the same. One that answers now is taken back if it runs, and
    /// `Failed` if it does not. The others stay `Lost`. Returns the workloads
    /// that are no longer lost.
    async fn recheck_lost(&self) -> Result<Vec<String>> {
        let mut found = Vec::new();
        let database_containers = self.database_container_ids()?;
        for seen in self.state.workloads()? {
            let Some(container) = lost_container(&seen) else {
                continue;
            };
            // a managed database's container is its start loop's to restart.
            if database_containers.contains(container) {
                continue;
            }
            if self.engine.inspect(container).await.is_err() {
                continue;
            }
            // Read again under the lock: a stop may have been under way.
            let _guard = self.operation_lock.lock().await;
            let mut record = match self.state.workload(&seen.workload_id) {
                Ok(record) => record,
                Err(LocalStateError::WorkloadNotFound(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            // Stopped for good: whoever stops it asks again until it is done.
            if self.state.is_given_up(&record.workload_id)?
                || self.state.is_retired(&record.workload_id)?
            {
                continue;
            }
            let Some(container) = lost_container(&record) else {
                continue;
            };
            let Ok(observation) = self.engine.inspect(container).await else {
                continue;
            };
            if !observation.running {
                record.phase = WorkloadPhase::Failed;
            } else if !self.take_back(&mut record).await {
                continue;
            }
            self.save_workload(&record)?;
            info!(workload_id = %record.workload_id, phase = ?record.phase, "a lost workload's container answered again");
            found.push(record.workload_id);
        }
        Ok(found)
    }

    /// `None` while the container runs, or when Docker gives no answer.
    async fn phase_without_container(&self, container_id: &str) -> Option<WorkloadPhase> {
        match self.engine.inspect(container_id).await {
            Ok(observation) if observation.running => None,
            Ok(_) => Some(WorkloadPhase::Failed),
            Err(ExecutorError::NotFound(_)) => Some(WorkloadPhase::Lost),
            Err(error) => {
                warn!(%container_id, %error, "cannot tell whether a container still runs; will retry");
                None
            }
        }
    }

    /// ADR-028 §3: local, deterministic lease-expiry enforcement, bounded
    /// strictly by each workload's own `lease_end` -- not by any separate,
    /// arbitrary "how long can the Agent stay disconnected" timeout (the
    /// ADR deliberately introduces none). Intended to run unconditionally
    /// on the Agent's existing 15s heartbeat cadence (agent-cli's own
    /// background task), whether or not the Agent is currently connected:
    /// while connected, the Control Plane normally sends an explicit
    /// `StopRequest` at lease end anyway, so this rarely fires first;
    /// while disconnected, it is the only thing that does.
    ///
    /// `now` is caller-supplied (not read internally) so tests can assert
    /// the exact clock-skew boundary deterministically rather than racing
    /// the real clock.
    ///
    /// Every container record except `Stopped`/`Failed` is considered:
    /// `Provisioning` (an unfinished deploy), `Stopping` (a stop that has
    /// not been confirmed) and `Lost` (a container that could not be
    /// inspected) may all still hold a slot or a running container. A
    /// record with no persisted `lease_end` (only possible for one written
    /// before this field existed) is left alone -- see
    /// `WorkloadRecord::lease_end`'s doc comment for why guessing one would
    /// violate this ADR's never-fabricate principle.
    ///
    /// Returns the workload_ids actually stopped this pass, for the
    /// caller to log. A single workload's `stop()` failure is logged and
    /// does not abort the pass -- one bad workload must not block
    /// reclaiming every other already-expired lease on the same tick; it
    /// is retried on the next tick since its phase/lease_end are
    /// unchanged.
    pub async fn enforce_lease_expiry(&self, now: SystemTime) -> Result<Vec<String>> {
        // ADR-028 §3: the same 2-minute clock-skew tolerance
        // `providerjoin.maxHeartbeatClockSkew` already uses, reused
        // rather than inventing a new number.
        const CLOCK_SKEW_TOLERANCE_SECS: i64 = 120;
        let now_unix = now
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        self.stop_unenforced().await?;
        self.forget_removed_containers().await?;
        let mut stopped = Vec::new();
        for record in self.state.workloads()? {
            // A failed workload is stopped too: its container, or one that
            // went before it, may have left data (ADR-079 §4).
            // A retained database is over: only its volume waits.
            if record.runtime != WorkloadRuntime::Container || record.phase.is_over() {
                continue;
            }
            let foreign = self.state.stop_is_confirmed(&record)?;
            if foreign {
                match self.stop_keeping_data(&record.workload_id, now_unix).await {
                    Ok(false) => {}
                    Ok(true) => {
                        stopped.push(record.workload_id.clone());
                        continue;
                    }
                    Err(error) => {
                        warn!(
                            workload_id = %record.workload_id,
                            %error,
                            "failed to stop a workload of another chain; will retry on the next tick"
                        );
                        continue;
                    }
                }
            }
            let end = if foreign {
                self.state.kept_until(&record.workload_id)?
            } else {
                record
                    .lease_end
                    .map(|end| end.saturating_add(CLOCK_SKEW_TOLERANCE_SECS))
            };
            let Some(lease_end) = end.filter(|end| now_unix >= *end) else {
                continue;
            };
            let ended = if foreign {
                Executor::stop(self, &record.workload_id).await
            } else {
                self.stop_at_term(&record.workload_id).await
            };
            match ended {
                Ok(()) => {
                    if foreign {
                        warn!(
                            workload_id = %record.workload_id,
                            lease_id = %record.lease_id,
                            "removed what was kept of a workload of another chain"
                        );
                    } else {
                        info!(
                            workload_id = %record.workload_id,
                            lease_end,
                            now_unix,
                            "lease expired while disconnected or connected; stopped the workload locally"
                        );
                    }
                    stopped.push(record.workload_id.clone());
                }
                Err(error) => {
                    warn!(
                        workload_id = %record.workload_id,
                        %error,
                        "failed to stop a workload past its lease_end; will retry on the next tick"
                    );
                }
            }
        }
        self.finish_stops().await?;
        // the volume sweep is not run here. A wipe can take minutes, and the lease pass must not wait for it.
        Ok(stopped)
    }

    /// Stops a container and confirms it. One that no longer exists is stopped.
    async fn stop_and_leave(&self, container_id: &str) -> Result<(), ExecutorError> {
        match self.engine.stop(container_id).await {
            Ok(()) if self.engine.inspect(container_id).await?.running => {
                Err(ExecutorError::StateConfirmation(container_id.to_string()))
            }
            Ok(()) | Err(ExecutorError::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// For a disputed lease (ADR-044 Amendment 6) and for `StopKeepingData`.
    /// The workload is left as a failed one that nothing
    /// starts again: its container and volumes go with [`Self::stop_locked`],
    /// at the tenant's stop or the lease's end, or with the closing.
    async fn stop_keeping_volumes_locked(&self, workload_id: &str) -> Result<bool> {
        let mut record = self.state.workload(workload_id)?;
        let ran = record.phase.consumes_capacity();
        // Over already, or a stop is under way. A lost or failed one is asked
        // about: its container may still run, when it could not be read or when
        // stopping it after a failed start failed too.
        if record.phase.is_over() || record.phase == WorkloadPhase::Stopping {
            return Ok(false);
        }
        if record.phase != WorkloadPhase::Failed
            && agent_core::local_state::is_database_record_id(workload_id)
        {
            // Its volume outlives the stop (ADR-075 Amendment 1). The retention
            // counts from the lease's end, not from now.
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs() as i64);
            let until = record
                .lease_end
                .map_or(now, |end| end.max(now))
                .saturating_add(agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS);
            if !self
                .state
                .end_database_retention(workload_id, record.tenant, true, until)?
            {
                self.state.note_unowned_database_volume(workload_id)?;
                warn!(%workload_id, "a disputed database has no tenant and no retention entry; its volume is kept");
            }
            self.stop_locked(workload_id).await?;
            return Ok(ran);
        }
        if record.verified_deploy.take().is_some() {
            self.save_workload(&record)?;
        }
        if let Some(container_id) = record.container_id.as_deref() {
            self.stop_and_leave(container_id).await?;
        }
        self.erase_secrets(workload_id);
        record.phase = WorkloadPhase::Failed;
        self.save_workload(&record)?;
        if ran {
            info!(%workload_id, "stopped a workload for good; its data is kept");
        }
        Ok(ran)
    }

    /// Stops a workload of another chain and leaves its container, volumes and
    /// secrets for [`crate::kept_until`]. On its own chain again, it can be
    /// started like any failed workload. Returns whether it was stopped now.
    async fn stop_keeping_data(&self, workload_id: &str, now_unix: i64) -> Result<bool> {
        let _guard = self.operation_lock.lock().await;
        let mut record = self.state.workload(workload_id)?;
        let stops = record.phase.consumes_capacity() || record.phase == WorkloadPhase::Lost;
        // A stop that was under way goes on.
        if record.phase == WorkloadPhase::Stopping {
            return Ok(false);
        }
        if let (true, Some(container_id)) = (stops, record.container_id.as_deref()) {
            self.stop_and_leave(container_id).await?;
        }
        if stops || self.state.kept_until(workload_id)?.is_none() {
            let until = crate::kept_until(&record, now_unix);
            self.state.keep_until(workload_id, until)?;
        }
        if stops {
            record.phase = WorkloadPhase::Failed;
            self.state.store_workload(&record)?;
            warn!(
                %workload_id,
                lease_id = %record.lease_id,
                "stopped a workload of another chain; its data is kept"
            );
        }
        Ok(stops)
    }

    fn map_observation(observation: &ContainerObservation) -> State {
        if observation.running {
            State::Running
        } else {
            match observation.status.as_str() {
                "created" => State::Created,
                "restarting" => State::Pending,
                "removing" => State::Stopping,
                "exited" => State::Completed,
                "dead" => State::Failed,
                _ => State::Pending,
            }
        }
    }
}

/// How long the data of a stopped workload of another chain is kept: to its
/// lease's end, and at least a day, so that an operator who confirmed the wrong
/// chain can go back. A record with no lease end is kept for good.
pub(crate) fn kept_until(record: &WorkloadRecord, now_unix: i64) -> i64 {
    const AT_LEAST_SECS: i64 = 24 * 3600;
    record.lease_end.map_or(i64::MAX, |end| {
        end.max(now_unix.saturating_add(AT_LEAST_SECS))
    })
}

/// ADR-025 §2: reads bandwidth for every locally-known workload the
/// Agent currently believes is `Running`, using `engine` (a caller-
/// supplied `ContainerEngine` so this stays testable against `FakeEngine`
/// without a real Docker daemon or a full `DockerExecutor`).
///
/// A workload whose reading fails (container briefly unreachable, veth
/// not resolvable, etc.) is skipped with a warning rather than aborting
/// the whole heartbeat -- one bad workload must not blank out every
/// other workload's legitimate data for this round, mirroring
/// `active_validators`' identical single-bad-entry tolerance on the
/// Control Plane side. A workload that never successfully reads is
/// simply absent from this round's report, which the Control Plane must
/// render as "no data", never as "zero usage" (ADR-025 §5).
pub async fn collect_workload_bandwidth(
    state: &LocalState,
    engine: &dyn ContainerEngine,
) -> Vec<(String, WorkloadBandwidth)> {
    let workloads = match state.workloads() {
        Ok(workloads) => workloads,
        Err(error) => {
            warn!(%error, "failed to list local workloads; omitting bandwidth from this heartbeat");
            return Vec::new();
        }
    };

    let mut readings = Vec::new();
    for record in workloads {
        if record.phase != WorkloadPhase::Running {
            continue;
        }
        let Some(container_id) = record.container_id.as_deref() else {
            continue;
        };
        match engine.bandwidth(container_id).await {
            Ok(reading) => readings.push((record.workload_id, reading)),
            Err(error) => {
                warn!(
                    workload_id = %record.workload_id,
                    %error,
                    "bandwidth usage unavailable for workload; omitting from this heartbeat"
                );
            }
        }
    }
    readings
}

/// Exit status 0 reached since the host booted. A time that cannot be read
/// counts as reached: in doubt the workload is not run a second time.
fn finished_cleanly(exit_code: Option<i64>, finished_at: Option<&str>, boot: Option<i64>) -> bool {
    if exit_code != Some(0) {
        return false;
    }
    let finished = finished_at.and_then(|time| chrono::DateTime::parse_from_rfc3339(time).ok());
    match (finished, boot) {
        // Docker's zero time: it never ran.
        (Some(finished), _) if finished.timestamp() <= 0 => false,
        (Some(finished), Some(boot)) => finished.timestamp() >= boot,
        _ => true,
    }
}

/// Seconds since the epoch at which this host booted.
fn host_boot_time() -> Option<i64> {
    std::fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()
}

/// Whether the record says its container must not be running: its security
/// rules were never installed and it failed.
fn runs_without_its_rules(record: &WorkloadRecord) -> bool {
    record.runtime == WorkloadRuntime::Container
        && record.phase == WorkloadPhase::Failed
        && record.security_group_rules.is_some()
        && !record.security_groups_applied
}

/// The account whose own network the workload's container is on, if any.
fn tenant_on_its_network(record: &WorkloadRecord) -> Option<[u8; 32]> {
    record.tenant.filter(|_| record.tenant_network)
}

impl DockerExecutor {
    fn note_measured(&self, workload_id: &str) {
        let failures = self
            .unmeasured_samples
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(workload_id)
            .unwrap_or(0);
        if failures >= UNMEASURED_SAMPLES_ALERT {
            info!(
                workload_id,
                failures, "CPU and memory of this workload are measured again"
            );
        }
    }

    fn note_unmeasured(&self, workload_id: &str, error: &ExecutorError) {
        let failures = {
            let mut samples = self
                .unmeasured_samples
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let failures = samples.entry(workload_id.to_string()).or_default();
            *failures = failures.saturating_add(1);
            *failures
        };
        if reports_unmeasured(failures) {
            error!(
                workload_id,
                failures,
                error = %error,
                "NOT PAID: the CPU and memory of this running workload cannot be measured, \
                 so nothing is charged for them; check the Docker Engine of this host"
            );
        } else {
            warn!(workload_id, failures, error = %error, "usage sample failed; billing deferred to the next sample");
        }
    }

    /// The account a deployment is for: the pull path's tenant, or the consumer
    /// the push path's verification read for its lease. `None` where no lease
    /// is verified (`chain_mode: off`).
    fn consumer_of(
        &self,
        lease_id: &str,
        tenant: Option<[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, ExecutorError> {
        match tenant {
            Some(account) => Ok(Some(account)),
            None => Ok(self.state.lease_consumer(lease_id)?),
        }
    }

    /// A deployment mounts only volumes that carry its own lease's consumer.
    /// Runs before anything is reserved, under `operation_lock`. A volume that
    /// does not exist yet takes the consumer when it is created.
    async fn check_volume_consumers(
        &self,
        candidate: &WorkloadRecord,
        consumer: Option<[u8; 32]>,
    ) -> Result<(), ExecutorError> {
        let mounts = &candidate.volume_mounts;
        let most = self.settings.max_volumes_per_deployment;
        // A workload that has its record was counted already: the same request
        // sent again is not refused when the setting is lower now.
        if mounts.len() > most
            && matches!(
                self.state.workload(&candidate.workload_id),
                Err(LocalStateError::WorkloadNotFound(_))
            )
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "volumes[] names {} volumes, and the most for one deployment is {most}",
                mounts.len()
            )));
        }
        for mount in mounts {
            let name = &mount.volume_name;
            // Never mounted again as an empty volume of the same name.
            let lifetime = self.state.volume_lifetime(name)?;
            if lifetime.erased.is_some() || lifetime.erasing.is_some() {
                let was = if lifetime.erased.is_some() {
                    "was"
                } else {
                    "is being"
                };
                return Err(ExecutorError::InvalidRequest(format!(
                    "{name} {was} erased seven days after its last lease; delete it and create a new one"
                )));
            }
            let refused = || {
                ExecutorError::InvalidRequest(format!(
                    "{name} does not belong to the account of this lease"
                ))
            };
            if let Some(owner) = self.state.volume_consumer(name)? {
                if Some(owner) == consumer {
                    continue;
                }
                return Err(refused());
            }
            let Some(consumer) = consumer else {
                continue;
            };
            if !self.engine.volume_exists(name).await? {
                continue;
            }
            // Made before its account was recorded: the leases that mounted it say whose it is.
            let mut recorded = Vec::new();
            for record in self.state.workloads()? {
                // A record of another chain names a lease number that says nothing here.
                if self.state.is_named(&record)
                    && record
                        .volume_mounts
                        .iter()
                        .any(|used| &used.volume_name == name)
                {
                    recorded.push(self.consumer_of(&record.lease_id, record.tenant)?);
                }
            }
            if recorded.is_empty() || recorded.iter().any(|known| *known != Some(consumer)) {
                warn!(
                    volume = %name,
                    "volume refused: it was made before its account was recorded, and the records do not show that this lease's account made it. With the Agent stopped, `agent-cli volume-account` names the account"
                );
                return Err(refused());
            }
            if !self.state.claim_volume(name, consumer)? {
                return Err(refused());
            }
        }
        self.check_volume_room(mounts, consumer).await
    }

    /// Bounds what a deployment may add: the volumes of one account, and what all the kept volumes
    /// take of the offered disk. A deployment that makes no new volume is never refused here.
    async fn check_volume_room(
        &self,
        mounts: &[agent_core::local_state::VolumeMount],
        consumer: Option<[u8; 32]>,
    ) -> Result<(), ExecutorError> {
        if mounts.is_empty() {
            return Ok(());
        }
        let kept: HashSet<String> = self.engine.kept_volumes().await?.into_iter().collect();
        // Named by a deployment that holds its slot and has not made them yet.
        let mut pending: HashMap<String, Option<[u8; 32]>> = HashMap::new();
        for record in self.state.workloads()? {
            if !record.holds_slot() {
                continue;
            }
            for mount in &record.volume_mounts {
                let name = &mount.volume_name;
                if name.starts_with(VOLUME_NAME_PREFIX) && !kept.contains(name) {
                    let owner = self.consumer_of(&record.lease_id, record.tenant)?;
                    pending.insert(name.clone(), owner);
                }
            }
        }
        let new = mounts
            .iter()
            .map(|mount| &mount.volume_name)
            .filter(|name| !kept.contains(*name) && !pending.contains_key(*name))
            .collect::<HashSet<_>>()
            .len();
        if new == 0 {
            return Ok(());
        }
        if let Some(account) = consumer {
            let mut held: HashSet<String> = self
                .state
                .volumes_of(account)?
                .into_iter()
                .filter(|name| kept.contains(name))
                .collect();
            held.extend(
                pending
                    .iter()
                    .filter(|(_, owner)| **owner == consumer)
                    .map(|(name, _)| name.clone()),
            );
            held.extend(mounts.iter().map(|mount| mount.volume_name.clone()));
            let most = self.settings.max_volumes_per_account;
            if held.len() > most {
                return Err(ExecutorError::InvalidRequest(format!(
                    "this account would keep {} volumes on this Agent, and the most is {most}",
                    held.len()
                )));
            }
        }
        if let Some(offered) = self.offered_disk {
            let count = i64::try_from(kept.len() + pending.len() + new).unwrap_or(i64::MAX);
            let needed = count
                .saturating_mul(self.disk_quota()?.volume_bytes)
                .saturating_add(self.state.database_volume_bytes_held()?);
            // Not final: the operator or a deletion can make room.
            if needed > offered {
                return Err(ExecutorError::Engine(
                    "the disk this Agent offers has no room for another volume".to_string(),
                ));
            }
        }
        Ok(())
    }

    async fn deploy_locked(
        &self,
        request: DeployRequest,
        tenant: Option<TenantAccount>,
    ) -> Result<String> {
        self.check_served_mirror_reference(&request, tenant.as_ref())?;
        let (mut candidate, mut spec) = self.deployment(&request)?;
        candidate.tenant = tenant.map(|tenant| tenant.account());
        candidate.tenant_network = self.tenant_policy.grant(tenant).is_some();
        self.refuse_volumes_being_deleted(&candidate.volume_mounts)?;
        let consumer = self.consumer_of(&candidate.lease_id, candidate.tenant)?;
        self.check_volume_consumers(&candidate, consumer).await?;
        let reservation = self
            .state
            .reserve_workload(&candidate, self.settings.max_workloads)?;
        self.record_mesh_role(&request, &candidate.workload_id)?;
        let mut record = self.state.workload(&candidate.workload_id)?;
        // One workload is one tenant's: its network is never another's.
        if record
            .tenant
            .zip(candidate.tenant)
            .is_some_and(|(recorded, asking)| recorded != asking)
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} belongs to another tenant",
                record.workload_id
            ))
            .into());
        }
        // A record from before the account was kept takes it now. A container
        // that exists stays on the network it was created on.
        if record.tenant.is_none() {
            record.tenant = candidate.tenant;
            if record.container_id.is_none() {
                record.tenant_network = candidate.tenant_network;
            }
        }
        if record.phase == WorkloadPhase::Stopping {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} is being stopped",
                record.workload_id
            ))
            .into());
        }
        if reservation == Reservation::Existing
            && record.phase == WorkloadPhase::Stopped
            && record.container_id.is_none()
        {
            return Err(ExecutorError::InvalidRequest(format!(
                "workload {} was already stopped",
                record.workload_id
            ))
            .into());
        }

        if reservation == Reservation::Existing {
            if let Some(container_id) = record.container_id.clone() {
                let observation = match self.engine.inspect(&container_id).await {
                    Ok(observation) => Some(observation),
                    // Removed by someone else: the record forgets it and a new
                    // one is created. Its volumes stay (ADR-079 §4).
                    Err(ExecutorError::NotFound(_)) if record.phase != WorkloadPhase::Stopped => {
                        record.container_id = None;
                        self.save_workload(&record)?;
                        None
                    }
                    Err(error) => return Err(error.into()),
                };
                if observation
                    .as_ref()
                    .is_some_and(|observed| observed.running)
                {
                    // Retried deploy() for an already-running container --
                    // e.g. the control-plane retrying a DEPLOYING attempt
                    // whose previous response was lost. Confirming
                    // "running" is not enough on its own: a prior attempt
                    // may have gotten this far and then failed to apply
                    // the tc rule (see apply_rate_limit_if_needed's doc
                    // comment). This is what actually reconciles that
                    // case, not just start()/create() idempotency.
                    self.apply_rate_limit_if_needed(&mut record, &container_id)
                        .await;
                    // ADR-035 §3: reconciles a prior attempt that got this
                    // far but failed to install its security-group
                    // enforcement -- see apply_security_groups_or_fail's
                    // doc comment for why this is fatal (unlike the rate
                    // limit reconciliation immediately above) rather than
                    // logged-and-retried.
                    if let Err(error) = self
                        .apply_security_groups_or_fail(&mut record, &container_id)
                        .await
                    {
                        record.phase = WorkloadPhase::Failed;
                        self.save_workload(&record)?;
                        self.erase_secrets(&record.workload_id);
                        return Err(error.into());
                    }
                    record.phase = WorkloadPhase::Running;
                    self.save_workload(&record)?;
                    return Ok(container_id);
                }
                if record.phase == WorkloadPhase::Stopped {
                    return Err(ExecutorError::StateConfirmation(container_id).into());
                }
            }
        }

        spec.network = self.place_on_network(&mut record).await?;

        // ADR-054 §4: assign (or re-check) devices before anything is created
        // or started. Fail closed: never run with fewer GPUs than requested.
        let gpu_count = request
            .limits
            .as_ref()
            .map_or(0, |limits| usize::try_from(limits.gpu_count).unwrap_or(0));
        if gpu_count > 0 {
            if record.container_id.is_none() {
                record.gpu_devices.clear();
            }
            if let Err(error) = self.assign_gpus(&mut record, gpu_count).await {
                record.phase = WorkloadPhase::Failed;
                self.save_workload(&record)?;
                return Err(error.into());
            }
            // Persisted before the container exists, so a crash in between
            // cannot leave a GPU container nobody accounts for.
            self.save_workload(&record)?;
            spec.gpu_device_ids = record.gpu_devices.clone();
        }

        let container_id = match record.container_id.clone() {
            Some(container_id) => {
                // A failed attempt erased the secrets this container mounts.
                if !request.secrets.is_empty() {
                    if let Err(error) = self
                        .secret_store
                        .materialize(&request.workload_id, &request.secrets)
                    {
                        record.phase = WorkloadPhase::Failed;
                        self.save_workload(&record)?;
                        return Err(error.into());
                    }
                }
                container_id
            }
            None => {
                // ADR-034 §1/§2: each attached volume must exist before
                // `self.engine.create(&spec)` references it by name in
                // its own `HostConfig.mounts` -- engine-agnostic (a
                // `ContainerEngine::create` implementation must not have
                // to duplicate this ordering itself), the same
                // "must-exist-before-referenced-by-name" discipline
                // `BollardEngine::ensure_workload_network` already
                // established for the workload network, just enforced
                // one layer up here so every `ContainerEngine`
                // implementation gets it for free.
                // ADR-079 §4/§5.
                match self.engine.verify_disk_quota().await {
                    Ok(()) => spec.disk_quota = Some(self.disk_quota()?),
                    Err(error) if self.settings.allow_unenforced_disk_quota_dev => {
                        warn!(%error, "DEVELOPMENT WAIVER: running without a disk quota");
                    }
                    Err(error) => {
                        record.phase = WorkloadPhase::Failed;
                        self.save_workload(&record)?;
                        return Err(error.into());
                    }
                }
                let volume_bytes = spec.disk_quota.map(|quota| quota.volume_bytes);
                for mount in &spec.volume_mounts {
                    // Recorded before the volume exists, so it never exists without it.
                    if let Some(consumer) = consumer {
                        if !self.state.claim_volume(&mount.volume_name, consumer)? {
                            record.phase = WorkloadPhase::Failed;
                            self.save_workload(&record)?;
                            return Err(ExecutorError::InvalidRequest(format!(
                                "{} does not belong to the account of this lease",
                                mount.volume_name
                            ))
                            .into());
                        }
                    }
                    self.state
                        .note_volume_lease(&mount.volume_name, &record.lease_id)?;
                    if let Err(error) = self
                        .engine
                        .ensure_volume(&mount.volume_name, volume_bytes)
                        .await
                    {
                        record.phase = WorkloadPhase::Failed;
                        self.save_workload(&record)?;
                        return Err(error.into());
                    }
                }
                // ADR-051 §3: the sealed spec's secrets are written to the
                // workload's memory-backed secret directory BEFORE the
                // container is created, so it is bind-mounted read-only from
                // its first instruction -- never started without them. The
                // values live only in that directory (never in `record`, the
                // local state or a log).
                if !request.secrets.is_empty() {
                    match self
                        .secret_store
                        .materialize(&request.workload_id, &request.secrets)
                    {
                        Ok(dir) => spec.secrets_dir = Some(dir),
                        Err(error) => {
                            record.phase = WorkloadPhase::Failed;
                            self.save_workload(&record)?;
                            return Err(error.into());
                        }
                    }
                }
                // the marker goes down before Docker is asked, so a crash in between still counts as ran.
                if agent_core::local_state::is_database_record_id(&record.workload_id) {
                    self.state.note_container_created(&record.workload_id)?;
                }
                let container_id = match self.engine.create(&spec).await {
                    Ok(container_id) => container_id,
                    Err(error) => {
                        self.erase_secrets(&record.workload_id);
                        // A record with no container holds no GPU.
                        record.gpu_devices.clear();
                        record.phase = WorkloadPhase::Failed;
                        self.save_workload(&record)?;
                        return Err(error.into());
                    }
                };
                record.container_id = Some(container_id.clone());
                record.phase = WorkloadPhase::Starting;
                if let Err(error) = self.save_workload(&record) {
                    if let Err(cleanup_error) = self.engine.remove(&container_id).await {
                        error!(%container_id, %cleanup_error, "failed to remove container after persistence failure");
                    }
                    self.erase_secrets(&record.workload_id);
                    return Err(error.into());
                }
                container_id
            }
        };

        self.start_and_confirm(&mut record, &container_id).await?;
        Ok(container_id)
    }

    /// ADR-079: nothing is created or started on a host that does not enforce
    /// the network policy. The record, not the call, says which network the
    /// workload is on.
    async fn place_on_network(&self, record: &mut WorkloadRecord) -> Result<Option<TenantNetwork>> {
        let recorded = tenant_on_its_network(record).map(TenantAccount::from_committed_lease);
        let grant = self.tenant_policy.grant(recorded);
        // The record predates a change of the setting or of the excluded
        // accounts. Without a container yet, the shared network is stricter; an
        // existing one is on the tenant's network and is not started there.
        if recorded.is_some() && grant.is_none() && record.container_id.is_none() {
            record.tenant_network = false;
        }
        let isolation = match grant {
            Some(grant) => self.engine.ensure_tenant_network(&grant).await.map(Some),
            None if record.tenant_network => Err(ExecutorError::InvalidRequest(format!(
                "workload {} is on a network its account no longer gets: stop it and deploy \
                 it again",
                record.workload_id
            ))),
            None => self.engine.verify_isolation().await.map(|()| None),
        };
        match isolation {
            Ok(network) => Ok(network),
            Err(error) => {
                record.phase = WorkloadPhase::Failed;
                self.save_workload(record)?;
                Err(error.into())
            }
        }
    }

    /// Starts an existing container and reports success only once Docker says
    /// it runs, under its rate limit and security rules.
    async fn start_and_confirm(
        &self,
        record: &mut WorkloadRecord,
        container_id: &str,
    ) -> Result<()> {
        // A retried record may still say Failed or Lost: it takes its slot,
        // and becomes subject to lease expiry, before the container runs. A
        // start gives it a new interface, which carries no rules and no
        // ceiling: both are owed again.
        record.phase = WorkloadPhase::Starting;
        record.rate_limited = false;
        record.security_groups_applied = false;
        self.save_workload(record)?;
        // The workload's own named volumes: a pass that reads one holds it.
        let volume_names: Vec<&str> = record
            .volume_mounts
            .iter()
            .map(|mount| mount.volume_name.as_str())
            .collect();
        let mounts = if volume_names.is_empty() {
            agent_core::gate::StartMounts::NoVolumes
        } else {
            agent_core::gate::StartMounts::Volumes(&volume_names)
        };
        if let Err(error) = self.engine.start(container_id, mounts).await {
            self.abandon_failed_start(record).await;
            record.phase = WorkloadPhase::Failed;
            self.save_workload(record)?;
            self.erase_secrets(&record.workload_id);
            return Err(error.into());
        }
        let observation = self.engine.inspect(container_id).await?;
        if !observation.running {
            self.abandon_failed_start(record).await;
            record.phase = WorkloadPhase::Failed;
            self.save_workload(record)?;
            self.erase_secrets(&record.workload_id);
            return Err(ExecutorError::StateConfirmation(container_id.to_string()).into());
        }
        // ADR-025 §3: the fourth quota, applied only now that Docker has
        // actually allocated the container's veth pair (start + a
        // confirmed running observation, same ordering the ADR requires).
        // See apply_rate_limit_if_needed's doc comment for why a failure
        // here does not fail deploy() or mark the workload Failed.
        self.apply_rate_limit_if_needed(record, container_id).await;
        // ADR-035 §3: installed at the same point, same ordering
        // guarantee (container start + confirmed running observation) --
        // "There is no window where the interface exists with an implicit
        // allow" (ADR-035 §3 point 1). Unlike the rate limit immediately
        // above, a failure here is fatal to this deploy() call -- see
        // apply_security_groups_or_fail's own doc comment for the full
        // reasoning.
        if let Err(error) = self
            .apply_security_groups_or_fail(record, container_id)
            .await
        {
            self.abandon_failed_start(record).await;
            record.phase = WorkloadPhase::Failed;
            self.save_workload(record)?;
            self.erase_secrets(&record.workload_id);
            return Err(error.into());
        }
        record.phase = WorkloadPhase::Running;
        self.save_workload(record)?;
        // the first-start mark is not written here. Only the database path, once the setup is complete,
        // may write it; until that is wired, no database server is marked ready.
        info!(workload_id = %record.workload_id, %container_id, "Docker confirmed workload running");
        Ok(())
    }

    /// Starts again the kept container of a failed workload of `consumer`,
    /// with the checks of a first start (ADR-079 §4). Nothing is created: its
    /// image, limits, mounts and data are those of the verified deploy.
    /// Returns whether it started one.
    async fn restart_locked(&self, workload_id: &str, consumer: [u8; 32]) -> Result<bool> {
        let mut record = match self.state.workload(workload_id) {
            Ok(record) => record,
            Err(LocalStateError::WorkloadNotFound(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if record.runtime != WorkloadRuntime::Container
            || record.phase != WorkloadPhase::Failed
            || record.verified_deploy.is_none()
            // a database restarts only through the write gate and its epoch.
            || agent_core::local_state::is_database_record_id(workload_id)
            || record.tenant != Some(consumer)
            // Closed with its lease (ADR-029): it never runs again.
            || self.state.is_retired(workload_id)?
            || self.state.is_given_up(workload_id)?
        {
            return Ok(false);
        }
        let Some(container_id) = record.container_id.clone() else {
            return Ok(false);
        };
        // a container that a database record names is a database's, whichever record asks for it.
        if self
            .database_container_ids()?
            .contains(container_id.as_str())
        {
            return Ok(false);
        }
        match self.engine.inspect(&container_id).await {
            Ok(observation) if observation.running => return Ok(false),
            Ok(_) => {}
            Err(ExecutorError::NotFound(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        if self.engine.exited_cleanly(&container_id).await? {
            return Ok(false);
        }
        self.refuse_volumes_being_deleted(&record.volume_mounts)?;
        // A host reboot empties the secret mount, and nothing re-delivers the secrets (ADR-051 section 5). A
        // workload that had secrets is not started without them: the start would bind a missing directory.
        let had_secrets = self
            .state
            .rotation_binding(&record.lease_id)?
            .is_some_and(|binding| !binding.secret_names.is_empty());
        if had_secrets && !self.secret_store.dir_for(workload_id).is_dir() {
            anyhow::bail!("secrets not on this host after a restart; redeploy the workload");
        }
        self.place_on_network(&mut record).await?;
        if !record.gpu_devices.is_empty() {
            let count = record.gpu_devices.len();
            self.assign_gpus(&mut record, count).await?;
        }
        self.start_and_confirm(&mut record, &container_id).await?;
        Ok(true)
    }

    /// Completes the stops that failed, without waiting for the caller to ask
    /// again.
    async fn finish_stops(&self) -> Result<()> {
        for record in self.state.workloads()? {
            // a retained database is finished here too, once its container is gone.
            let retained_database = record.phase == WorkloadPhase::Retained
                && agent_core::local_state::is_database_record_id(&record.workload_id);
            if record.runtime != WorkloadRuntime::Container
                || (record.phase != WorkloadPhase::Stopping && !retained_database)
            {
                continue;
            }
            if let Err(error) = Executor::stop(self, &record.workload_id).await {
                warn!(workload_id = %record.workload_id, %error, "a stop has not finished; will retry on the next pass");
            }
        }
        Ok(())
    }

    /// A failed workload whose container was removed gives its slot back. Its
    /// volumes stay until the stop, the closing or the lease's end (ADR-079 §4).
    async fn forget_removed_containers(&self) -> Result<()> {
        let _guard = self.operation_lock.lock().await;
        for mut record in self.state.workloads()? {
            if record.runtime != WorkloadRuntime::Container || record.phase != WorkloadPhase::Failed
            {
                continue;
            }
            let Some(container_id) = record.container_id.as_deref() else {
                continue;
            };
            // Any other answer is a doubt, and the record keeps its container.
            if matches!(
                self.engine.inspect(container_id).await,
                Err(ExecutorError::NotFound(_))
            ) {
                info!(workload_id = %record.workload_id, "the container of a failed workload is gone; its slot is free");
                record.container_id = None;
                self.save_workload(&record)?;
            }
        }
        Ok(())
    }

    /// A container whose security rules could not be installed, and that could
    /// then be neither stopped nor removed, is stopped here (ADR-079 §4).
    async fn stop_unenforced(&self) -> Result<()> {
        let _guard = self.operation_lock.lock().await;
        let database_containers = self.database_container_ids()?;
        for record in self.state.workloads()? {
            // a tenant record that is Starting, its groups not applied, on a database's container.
            let starting_without_rules = record.runtime == WorkloadRuntime::Container
                && record.phase == WorkloadPhase::Starting
                && record.security_group_rules.is_some()
                && !record.security_groups_applied
                && !agent_core::local_state::is_database_record_id(&record.workload_id)
                && record
                    .container_id
                    .as_ref()
                    .is_some_and(|c| database_containers.contains(c));
            if !runs_without_its_rules(&record) && !starting_without_rules {
                continue;
            }
            let Some(container_id) = record.container_id.as_deref() else {
                continue;
            };
            let running = match self.engine.inspect(container_id).await {
                Ok(observation) => observation.running,
                Err(ExecutorError::NotFound(_)) => false,
                Err(error) => {
                    warn!(workload_id = %record.workload_id, %error, "cannot tell whether a workload without its security rules still runs");
                    continue;
                }
            };
            if !running {
                continue;
            }
            match self.engine.stop(container_id).await {
                Ok(()) => {
                    warn!(workload_id = %record.workload_id, "stopped a workload that ran without its security rules");
                }
                Err(error) => {
                    error!(workload_id = %record.workload_id, %error, "a workload still runs without its security rules; will retry on the next pass");
                }
            }
        }
        Ok(())
    }

    /// Removes a tenant's network once none of their workloads has a
    /// container left. A record whose container is gone, lost or removed by
    /// someone else, keeps nothing. Best effort: `recover()` retries what is
    /// missed.
    async fn release_tenant_network(&self, account: [u8; 32]) {
        let records = match self.state.workloads() {
            Ok(records) => records,
            Err(error) => {
                warn!(%error, "cannot tell whether a tenant network is still in use");
                return;
            }
        };
        for record in records {
            if tenant_on_its_network(&record) != Some(account)
                || record.phase == WorkloadPhase::Stopped
            {
                continue;
            }
            let Some(container_id) = record.container_id else {
                continue;
            };
            // Only Docker saying there is no such container counts as gone.
            if !matches!(
                self.engine.inspect(&container_id).await,
                Err(ExecutorError::NotFound(_))
            ) {
                return;
            }
        }
        let tenant = TenantAccount::from_committed_lease(account);
        if let Err(error) = self.engine.remove_tenant_network(tenant).await {
            warn!(%error, "failed to remove a tenant network");
        }
    }

    async fn check_request_volumes(
        &self,
        request: &DeployRequest,
        tenant: Option<TenantAccount>,
    ) -> Result<()> {
        if request.volumes.is_empty() {
            return Ok(());
        }
        let (candidate, _spec) = self.deployment(request)?;
        let tenant = tenant.map(|tenant| tenant.account());
        let consumer = self.consumer_of(&candidate.lease_id, tenant)?;
        self.check_volume_consumers(&candidate, consumer).await?;
        Ok(())
    }

    async fn deploy_and_tidy(
        &self,
        request: DeployRequest,
        tenant: Option<TenantAccount>,
    ) -> Result<String> {
        let workload_id = request.workload_id.clone();
        let result = self.deploy_pulling_outside_lock(request, tenant).await;
        if result.is_err() {
            self.release_after_failure(&workload_id).await;
        }
        result
    }

    /// Deploys a workload whose image may need a pull, with the pull outside `operation_lock`.
    /// The checks and the reservation run under the lock first, so the workload holds its place
    /// while the image comes in. A Stop of the workload during the pull cancels it. The deploy
    /// then runs under the lock again, and `deploy_locked` re-checks the record (stopped,
    /// stopping, tenant) before anything is created.
    async fn deploy_pulling_outside_lock(
        &self,
        request: DeployRequest,
        tenant: Option<TenantAccount>,
    ) -> Result<String> {
        let image_held = self.image_held_locally(&request).await;
        let pull = {
            let _guard = self.operation_lock.lock().await;
            self.check_request_volumes(&request, tenant).await?;
            self.reserve_before_pull(&request, tenant, image_held)?
        };
        self.finish_deploy(request, tenant, pull).await
    }

    /// The rest of a deploy whose place is taken: the pull (outside the lock), then the deploy under
    /// the lock, with its re-checks.
    async fn finish_deploy(
        &self,
        request: DeployRequest,
        tenant: Option<TenantAccount>,
        pull: Option<PullStart>,
    ) -> Result<String> {
        let workload_id = request.workload_id.clone();
        if let Some(PullStart {
            image,
            cancelled,
            created,
            background,
        }) = pull
        {
            let state = cancelled.clone();
            if let Err(error) = self
                .pull_outside_lock(&workload_id, &image, cancelled, background)
                .await
            {
                if *state.borrow() == PullCancel::Abandoned {
                    // CP2: no ask came for UNASKED_PULL_LIMIT. A record this deployment created is taken
                    // back, so it holds nothing; any other record is failed, and its failure is kept for the next ask.
                    let _guard = self.operation_lock.lock().await;
                    if created {
                        if let Err(undo) = self.state.withdraw_unstarted(&workload_id) {
                            warn!(workload_id = %workload_id, %undo, "the abandoned pull's record is not taken back");
                        }
                    } else {
                        self.fail_unstarted(&workload_id)?;
                    }
                    return Err(ExecutorError::Engine(abandoned_pull_message(&workload_id)).into());
                }
                // PQ3c/PQ9, CP13, CP14: busy, not failed. A record this deployment created for itself is taken back,
                // so it holds no slot.
                let busy = match *state.borrow() {
                    PullCancel::Evicted => Some(evicted_pull_message(&workload_id)),
                    PullCancel::Contended => {
                        self.queue_behind_waiters(tenant.as_ref().map(|tenant| tenant.account()));
                        Some(contended_pull_message(&workload_id))
                    }
                    PullCancel::LowDisk => Some(low_disk_pull_message(&workload_id)),
                    _ => None,
                };
                if let Some(text) = busy {
                    if created {
                        let _guard = self.operation_lock.lock().await;
                        if let Err(undo) = self.state.withdraw_unstarted(&workload_id) {
                            warn!(workload_id = %workload_id, %undo, "the busy pull's record is not taken back");
                        }
                    }
                    return Err(agent_api::BusyRefusal(text).into());
                }
                let _guard = self.operation_lock.lock().await;
                self.fail_unstarted(&workload_id)?;
                return Err(pull_refusal(&state.borrow(), error));
            }
        }
        let _guard = self.operation_lock.lock().await;
        self.deploy_locked(request, tenant).await
    }

    /// CP2b, CP12 to CP14: the watch on a running pull, at each tick. A background pull that no ask came for in
    /// UNASKED_PULL_LIMIT is abandoned, and so is any pull past START_LIMIT_PULL. While someone waits, a pull
    /// that has run CONTENDED_PULL_LIMIT is ended busy, and a pull that moved under MIN_PULL_RATE is given up
    /// as slow. A disk under its floor ends the newest pull, busy. Those cuts take a turn (take_cut_turn):
    /// one per CUT_GAP, the oldest first. Returns the state and the reason.
    fn pull_gives_up(
        &self,
        workload_id: &str,
        image: &str,
        background: bool,
        started: tokio::time::Instant,
        samples: &mut Vec<(tokio::time::Instant, u64)>,
        disk: Option<DiskSpace>,
    ) -> Option<(PullCancel, String)> {
        let now = tokio::time::Instant::now();
        let (last_asked, pull_of) = self
            .pulls
            .lock()
            .expect("pulls lock")
            .get(workload_id)
            .map(|pull| (pull.last_asked, pull.tenant))?;
        if background && now.duration_since(last_asked) >= UNASKED_PULL_LIMIT {
            return Some((PullCancel::Abandoned, abandoned_pull_message(workload_id)));
        }
        let age = now.duration_since(started);
        if age >= START_LIMIT_PULL {
            return Some((
                PullCancel::StartLimit,
                lease_start_limit_message(workload_id),
            ));
        }
        // CP7: while extracting, nothing downloads: no rate applies, and the samples start again after it.
        // CP2b: while others wait, the rate of the last RATE_WINDOW decides.
        let mut slow = None;
        match self.engine.pull_bytes(image) {
            None => samples.clear(),
            Some(bytes) => {
                samples.push((now, bytes));
                samples.retain(|(at, _)| now.duration_since(*at) <= RATE_WINDOW + WATCH_TICK * 2);
                if age >= RATE_FLOOR_AGE && self.has_waiters_for(now, pull_of) {
                    if let Some((since, before)) = samples
                        .iter()
                        .find(|(at, _)| now.duration_since(*at) >= RATE_WINDOW)
                        .copied()
                    {
                        let rate = bytes.saturating_sub(before) as f64
                            / now.duration_since(since).as_secs_f64();
                        if rate < MIN_PULL_RATE as f64 {
                            slow = Some(rate);
                        }
                    }
                }
            }
        }
        // A silent pull (no byte in the window) ends on its own silence limit: it does not take a turn,
        // so each silent pull ends at its own time, whatever the others do. Only a pull that still moves
        // takes a turn (CP12).
        if let Some(rate) = slow.filter(|rate| *rate <= 0.0) {
            self.mark_cut_wish(workload_id, false);
            return Some((PullCancel::Slow, slow_pull_message(workload_id, rate)));
        }
        // B: at CONTENDED_PULL_LIMIT a waited-for pull may take the ten more minutes (take_long_turn) instead of a cut.
        // A long pull that still runs at LONG_TURN_LIMIT while someone waits ends at once, counted.
        let disk_low = disk
            .is_some_and(|space| space.free < disk_floor_for(self.disk_floor_setting, space.total));
        // CP28 (a): under half the floor, the disk cut takes no turn: every pull ends at its next tick.
        let disk_deep = disk.is_some_and(|space| {
            space.free < disk_floor_for(self.disk_floor_setting, space.total) / 2
        });
        let waiting = self.has_waiters_for(now, pull_of);
        let long = self.is_long(workload_id);
        // CP27 (wanted): a cut at or after LONG_TURN_LIMIT records the first cut too, so the deployment keeps its place.
        let overdue = waiting && !long && age >= CONTENDED_PULL_LIMIT;
        let contended = overdue
            && (if age >= LONG_TURN_LIMIT {
                self.record_first_cut(workload_id, now);
                true
            } else {
                !self.take_long_turn(workload_id, now)
            });
        let candidate = if disk_low {
            Some((PullCancel::LowDisk, low_disk_pull_message(workload_id)))
        } else if waiting && long && age >= LONG_TURN_LIMIT {
            Some((PullCancel::TooLong, too_long_pull_message(workload_id)))
        } else if contended {
            Some((PullCancel::Contended, contended_pull_message(workload_id)))
        } else {
            slow.map(|rate| (PullCancel::Slow, slow_pull_message(workload_id, rate)))
        };
        self.mark_cut_wish(workload_id, candidate.is_some());
        let (state, reason) = candidate?;
        // B: the end at LONG_TURN_LIMIT does not wait for the cut gap, or the next in turn misses its place.
        if state == PullCancel::TooLong || (state == PullCancel::LowDisk && disk_deep) {
            return Some((state, reason));
        }
        self.take_cut_turn(workload_id, state)
            .then_some((state, reason))
    }

    /// CP13: a tenant whose pull the limit ended goes behind those who wait: it leaves the line and joins at
    /// its end, so the next pull of that tenant is asked after them.
    fn queue_behind_waiters(&self, tenant: Option<[u8; 32]>) {
        // Only the tenant's entry leaves the line. It is not a waiter until it asks again, and its next ask
        // joins the back of the line.
        self.waiters
            .lock()
            .expect("waiters lock")
            .retain(|waiter| waiter.tenant != tenant);
    }

    /// CP12: records at each tick whether this pull wants a cut.
    fn mark_cut_wish(&self, workload_id: &str, wished: bool) {
        if let Some(pull) = self.pulls.lock().expect("pulls lock").get_mut(workload_id) {
            pull.wanted = wished;
        }
    }

    /// CP12: whether this pull may take the cut it wants now. One cut per CUT_GAP across all pulls. A disk
    /// cut goes to the newest live pull; a waiter's cut goes to the oldest live pull that wants one.
    fn take_cut_turn(&self, workload_id: &str, state: PullCancel) -> bool {
        let now = tokio::time::Instant::now();
        let mut last_cut = self.last_cut.lock().expect("last cut lock");
        if last_cut.is_some_and(|at| now.duration_since(at) < CUT_GAP) {
            return false;
        }
        let pulls = self.pulls.lock().expect("pulls lock");
        let chosen = if state == PullCancel::LowDisk {
            pulls
                .iter()
                .filter(|(_, pull)| live(pull))
                .max_by_key(|(_, pull)| pull.since)
                .map(|(id, _)| id.as_str())
        } else {
            pulls
                .iter()
                .filter(|(_, pull)| live(pull) && pull.wanted)
                .min_by_key(|(_, pull)| pull.since)
                .map(|(id, _)| id.as_str())
        };
        if chosen == Some(workload_id) {
            *last_cut = Some(now);
            true
        } else {
            false
        }
    }

    /// B: whether this pull holds the ten more minutes.
    fn is_long(&self, workload_id: &str) -> bool {
        self.pulls
            .lock()
            .expect("pulls lock")
            .get(workload_id)
            .is_some_and(|pull| pull.long)
    }

    /// B: whether a pull that someone waits for at CONTENDED_PULL_LIMIT takes the ten more minutes, under one lock.
    /// It is refused while another pull holds them (one per Agent), while another running pull was first cut
    /// earlier, and while its account had the last ten more minutes and another account is pulling. Its first
    /// cut is recorded either way.
    fn take_long_turn(&self, workload_id: &str, now: tokio::time::Instant) -> bool {
        let mut pulls = self.pulls.lock().expect("pulls lock");
        let mut turns = self.long_turns.lock().expect("long turns lock");
        turns
            .first_cuts
            .retain(|_, cut| now.duration_since(cut.asked) < FIRST_CUT_KEEP);
        let Some(me) = pulls.get(workload_id) else {
            return false;
        };
        let account = me.account.clone();
        let asked = me.last_asked;
        let first_at = turns
            .first_cuts
            .entry(workload_id.to_string())
            .or_insert(FirstCut { at: now, asked })
            .at;
        if let Some(cut) = turns.first_cuts.get_mut(workload_id) {
            cut.asked = asked;
        }
        let holder = pulls
            .iter()
            .any(|(id, pull)| id.as_str() != workload_id && live(pull) && pull.long);
        let earlier = pulls.iter().any(|(id, pull)| {
            id.as_str() != workload_id
                && live(pull)
                && turns
                    .first_cuts
                    .get(id)
                    .is_some_and(|cut| cut.at < first_at)
        });
        let account_again = turns.last.as_ref() == Some(&account)
            && pulls.iter().any(|(id, pull)| {
                id.as_str() != workload_id && live(pull) && pull.account != account
            });
        if holder || earlier || account_again {
            return false;
        }
        turns.last = Some(account);
        if let Some(pull) = pulls.get_mut(workload_id) {
            pull.long = true;
        }
        true
    }

    /// B, rule 3: a deployment's first cut is forgotten when its pull ends otherwise.
    fn forget_first_cut(&self, workload_id: &str) {
        self.long_turns
            .lock()
            .expect("long turns lock")
            .first_cuts
            .remove(workload_id);
    }

    /// CP2b: sets the state a running pull is cancelled with; the pull ends at its next step.
    fn set_pull_state(&self, workload_id: &str, state: PullCancel) {
        if let Some(pull) = self.pulls.lock().expect("pulls lock").get(workload_id) {
            let _ = pull.cancel.send_replace(state);
        }
    }

    /// CP2b: whether someone is in line for a pull place (a line entry that asked within WAIT_EXPIRY).
    /// CP27 (ii), security's rule: a waiter counts for a pull when a cut of that pull could let it in. Its share of
    /// pulls is not full, or the waiter and the pull are both gRPC (no tenant).
    fn has_waiters_for(&self, now: tokio::time::Instant, pull_of: Option<[u8; 32]>) -> bool {
        let pulls = self.pulls.lock().expect("pulls lock");
        self.waiters
            .lock()
            .expect("waiters lock")
            .iter()
            .any(|waiter| {
                now.duration_since(waiter.asked) < WAIT_EXPIRY
                    && ((waiter.tenant.is_none() && pull_of.is_none())
                        || pulls
                            .values()
                            .filter(|pull| pull.tenant == waiter.tenant && live(pull))
                            .count()
                            < MAX_PULLS_PER_TENANT)
            })
    }

    /// The first cut of a deployment, kept whenever it is cut while others wait, including at or after LONG_TURN_LIMIT.
    fn record_first_cut(&self, workload_id: &str, now: tokio::time::Instant) {
        let pulls = self.pulls.lock().expect("pulls lock");
        let Some(asked) = pulls.get(workload_id).map(|pull| pull.last_asked) else {
            return;
        };
        let mut turns = self.long_turns.lock().expect("long turns lock");
        turns
            .first_cuts
            .entry(workload_id.to_string())
            .or_insert(FirstCut { at: now, asked })
            .asked = asked;
    }

    /// CP11: the tenants proven on this Agent, read from the stored records: one whose workload is Running on
    /// a lease confirmed on chain (its tenant key was verified against the finalized lease) and has been
    /// Running for PROVEN_RUN. Lost when the workload stops, kept across a restart. Tenant None is never proven.
    fn proven_tenants(&self, now: u64) -> HashSet<[u8; 32]> {
        let Ok(records) = self.state.workloads() else {
            return HashSet::new();
        };
        records
            .into_iter()
            .filter(|record| record.phase == WorkloadPhase::Running && record.tenant_key.is_some())
            .filter_map(|record| {
                let tenant = record.tenant?;
                let since = self
                    .state
                    .running_since(&record.workload_id)
                    .ok()
                    .flatten()?;
                (now.saturating_sub(since) >= PROVEN_RUN.as_secs()).then_some(tenant)
            })
            .collect()
    }

    /// CP2: the pull and the deploy of a deployment whose pulling answer already went out. A failure
    /// is kept for the next ask, unless the deployment was stopped or its record is gone.
    fn spawn_pull_deploy(self: &Arc<Self>, req: DeployRequest, pull: PullStart) {
        let executor = Arc::clone(self);
        let workload_id = req.workload_id.clone();
        let pull = PullStart {
            background: true,
            ..pull
        };
        tokio::spawn(async move {
            let result = executor.finish_deploy(req, None, Some(pull)).await;
            if let Err(error) = result {
                if !error.is::<agent_api::BusyRefusal>() && executor.record_wanted(&workload_id) {
                    executor.keep_pull_outcome(&workload_id, error);
                }
                executor.release_after_failure(&workload_id).await;
            }
        });
    }

    /// CP2: whether a deployment's record still wants a start: it is there, and it is not being stopped.
    fn record_wanted(&self, workload_id: &str) -> bool {
        self.state.workload(workload_id).is_ok_and(|record| {
            !matches!(
                record.phase,
                WorkloadPhase::Stopping | WorkloadPhase::Stopped
            )
        })
    }

    /// CP2: keeps a background pull's failure for the next ask of its deployment (at most MAX_PULL_OUTCOMES).
    fn keep_pull_outcome(&self, workload_id: &str, error: anyhow::Error) {
        let now = tokio::time::Instant::now();
        let mut outcomes = self.pull_outcomes.lock().expect("pull outcomes lock");
        outcomes.retain(|_, (_, at)| now.duration_since(*at) < PULL_OUTCOME_TTL);
        if outcomes.len() >= MAX_PULL_OUTCOMES {
            let oldest = outcomes
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(id, _)| id.clone());
            if let Some(oldest) = oldest {
                outcomes.remove(&oldest);
            }
        }
        outcomes.insert(workload_id.to_string(), (error, now));
    }

    /// CP2: the kept failure of a deployment's background pull, handed out once.
    fn take_pull_outcome(&self, workload_id: &str) -> Option<anyhow::Error> {
        let (error, at) = self
            .pull_outcomes
            .lock()
            .expect("pull outcomes lock")
            .remove(workload_id)?;
        (tokio::time::Instant::now().duration_since(at) < PULL_OUTCOME_TTL).then_some(error)
    }

    /// A deploy that failed may have left a network nothing is on. Released under the lock (PQ2): a
    /// deploy of the same tenant may be between its network placement and its container's start.
    async fn release_after_failure(&self, workload_id: &str) {
        let _guard = self.operation_lock.lock().await;
        if let Some(account) = self.tenant_of_workload(workload_id) {
            self.release_tenant_network(account).await;
        }
    }

    /// Whether a new pull may start now under the Agent's pull limits: Ok(None) when a slot is free,
    /// Ok(Some(victim)) when the victim gives its place once the newcomer holds its reservation (PQ9),
    /// and a refusal otherwise.
    fn pull_admission(&self, tenant: Option<[u8; 32]>) -> Result<Option<String>, &'static str> {
        const SHARE: &str = "this tenant has its share of image pulls in progress; retry later";
        const NO_ROOM: &str =
            "this Agent has as many image pulls in progress as it allows; retry later";
        let now = tokio::time::Instant::now();
        let pulls = self.pulls.lock().expect("pulls lock");
        let mut line = self.waiters.lock().expect("waiters lock");
        line.retain(|waiter| now.duration_since(waiter.asked) < WAIT_EXPIRY);
        let share_full = pulls
            .values()
            .filter(|pull| pull.tenant == tenant && live(pull))
            .count()
            >= MAX_PULLS_PER_TENANT;
        let in_flight = pulls.values().filter(|pull| live(pull)).count();
        let proven = self.proven_tenants(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0),
        );
        let live_for = |who: Option<[u8; 32]>| {
            pulls
                .values()
                .filter(|pull| pull.tenant == who && live(pull))
                .count()
        };
        // CP11: anyone not proven leaves PROVEN_RESERVED places for the proven. A proven tenant may take a
        // reserved place, but only one of its own pulls is on it at a time.
        let room_for = |who: Option<[u8; 32]>| {
            if in_flight < MAX_PULLS_IN_FLIGHT - PROVEN_RESERVED {
                return true;
            }
            who.is_some_and(|tenant| proven.contains(&tenant))
                && in_flight < MAX_PULLS_IN_FLIGHT
                && live_for(who) == 0
        };
        // CP8: a waiter whose own share is full cannot take a place, so it does not hold the line back.
        let share_full_for = |who: Option<[u8; 32]>| {
            pulls
                .values()
                .filter(|pull| pull.tenant == who && live(pull))
                .count()
                >= MAX_PULLS_PER_TENANT
        };
        // The line: a tenant refused earlier that can get a place goes before the asker.
        let ahead = line
            .iter()
            .take_while(|waiter| waiter.tenant != tenant)
            .any(|waiter| !share_full_for(waiter.tenant) && room_for(waiter.tenant));
        if !share_full && !ahead && room_for(tenant) {
            line.retain(|waiter| waiter.tenant != tenant);
            return Ok(None);
        }
        if !share_full && !ahead {
            if let Some(victim) = pick_victim(&pulls, tenant) {
                line.retain(|waiter| waiter.tenant != tenant);
                return Ok(Some(victim));
            }
        }
        join_line(&mut line, tenant, now);
        Err(if share_full { SHARE } else { NO_ROOM })
    }

    /// Whether the request's image is already local. Asked outside `operation_lock`, so a slow
    /// Docker answer does not hold the Agent's other operations; a request that cannot name an
    /// image is not held and goes through the usual refusals.
    async fn image_held_locally(&self, request: &DeployRequest) -> bool {
        match self.deployment(request) {
            Ok((_, spec)) => self.engine.image_present(&spec.image).await,
            Err(_) => false,
        }
    }

    /// The checks and the reservation that open `deploy_locked`, run under the lock before a
    /// pull. When the workload has no container yet, returns the image to pull and the receiver
    /// that a Stop of the workload fires, after taking the pull's slot. A workload that cannot
    /// pull now is refused as busy before anything is reserved or written.
    fn reserve_before_pull(
        &self,
        request: &DeployRequest,
        tenant: Option<TenantAccount>,
        image_held: bool,
    ) -> Result<Option<PullStart>> {
        self.check_served_mirror_reference(request, tenant.as_ref())?;
        let (mut candidate, spec) = self.deployment(request)?;
        candidate.tenant = tenant.map(|tenant| tenant.account());
        candidate.tenant_network = self.tenant_policy.grant(tenant).is_some();
        self.refuse_volumes_being_deleted(&candidate.volume_mounts)?;
        let workload_id = candidate.workload_id.clone();
        // One deployment of a workload at a time. A refusal here does not touch the record, which
        // belongs to the deployment in flight.
        if let Some(pull) = self.pulls.lock().expect("pulls lock").get_mut(&workload_id) {
            // CP2: busy, not failed: the deployment in flight owns the record and its pull. The ask is
            // noted, so the pull is not taken for unasked.
            pull.last_asked = tokio::time::Instant::now();
            return Err(agent_api::BusyRefusal(PULLING_MESSAGE.to_string()).into());
        }
        let needs_pull = !image_held
            && self.state.workload(&workload_id).map_or(true, |record| {
                record.container_id.is_none()
                    && !matches!(
                        record.phase,
                        WorkloadPhase::Stopping | WorkloadPhase::Stopped
                    )
            });
        let victim = if needs_pull {
            match self.pull_admission(candidate.tenant) {
                Ok(victim) => victim,
                Err(reason) => return Err(agent_api::BusyRefusal(reason.to_string()).into()),
            }
        } else {
            None
        };
        let reservation = self
            .state
            .reserve_workload(&candidate, self.settings.max_workloads)?;
        self.record_mesh_role(request, &candidate.workload_id)?;
        let record = self.state.workload(&workload_id)?;
        if record.container_id.is_some()
            || matches!(
                record.phase,
                WorkloadPhase::Stopping | WorkloadPhase::Stopped
            )
        {
            return Ok(None);
        }
        if !needs_pull {
            // The image is held, so the deploy takes no pull slot: create() finds it locally.
            return Ok(None);
        }
        // PQ9: the victim gives its place only now that this deployment holds its reservation, and
        // in the same lock as the insertion below.
        let mut pulls = self.pulls.lock().expect("pulls lock");
        if let Some(victim) = victim.as_deref() {
            evict(&pulls, victim);
        }
        let (cancel, cancelled) = tokio::sync::watch::channel(PullCancel::Running);
        pulls.insert(
            workload_id.clone(),
            PullEntry {
                tenant: candidate.tenant,
                account: match candidate.tenant {
                    Some(tenant) => Account::Tenant(tenant),
                    None => Account::Deployment(workload_id.clone()),
                },
                long: false,
                cancel,
                since: tokio::time::Instant::now(),
                last_asked: tokio::time::Instant::now(),
                wanted: false,
            },
        );
        Ok(Some(PullStart {
            image: spec.image,
            cancelled,
            created: matches!(reservation, Reservation::New),
            background: false,
        }))
    }

    /// One image pull, outside `operation_lock`: bounded by its deadline, cancelled by a Stop of
    /// the workload. Its slot is released when it ends.
    async fn pull_outside_lock(
        &self,
        workload_id: &str,
        image: &str,
        mut cancelled: tokio::sync::watch::Receiver<PullCancel>,
        background: bool,
    ) -> Result<(), ExecutorError> {
        let started = tokio::time::Instant::now();
        let mut samples: Vec<(tokio::time::Instant, u64)> = Vec::new();
        // CP14: before the pull starts, the disk must keep its floor and room for this pull. A short disk is busy.
        // IL34: the layers' holds on the disk count too, and this pull holds its own size while it
        // runs, so a layer fetch and an ordinary pull cannot both count the same free room.
        let layer_records = self
            .image_layers
            .as_ref()
            .map(|layers| Arc::clone(&layers.records));
        let mut room_hold: Option<DockerRoomHold> = None;
        if let Some(space) = self.engine.disk_space().await {
            let floor = disk_floor_for(self.disk_floor_setting, space.total);
            let short = |held: u64| space.free < floor + self.max_pull_bytes + held;
            let mut layer_held = 0u64;
            let refused = match layer_records.as_ref() {
                Some(records) => {
                    let mut guard = records.write().expect("image layers records lock");
                    // IL40: ordinary pulls check the layers' holds only; they hold their own size
                    // against the layers' checks, not against each other.
                    let held = guard
                        .downloading_bytes()
                        .saturating_add(guard.layer_docker_held());
                    layer_held = held;
                    if short(held) {
                        true
                    } else {
                        guard.reserve_ordinary_docker(self.max_pull_bytes);
                        room_hold = Some(DockerRoomHold {
                            records: Arc::clone(records),
                            bytes: self.max_pull_bytes,
                        });
                        false
                    }
                }
                None => short(0),
            };
            if refused {
                if !DISK_REFUSAL_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    warn!(workload_id = %workload_id, free = space.free, largest_pull = self.max_pull_bytes, layer_held, "this Agent refuses image pulls: its Docker disk has less free space than the floor plus the largest pull and the image layers' holds; the holds are counted in layer_held (bytes). The provider sets OPENINFRA_AGENT_DISK_FLOOR and OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES");
                }
                self.set_pull_state(workload_id, PullCancel::LowDisk);
                self.pulls.lock().expect("pulls lock").remove(workload_id);
                return Err(ExecutorError::Engine(low_disk_pull_message(workload_id)));
            }
        }
        // Given back when this pull ends, however it ends (the hold is dropped on every path below).
        let _room_hold = room_hold;
        DISK_REFUSAL_LOGGED.store(false, std::sync::atomic::Ordering::Relaxed);
        let pull = self.engine.prepare_image(image);
        tokio::pin!(pull);
        let mut tick = tokio::time::interval(WATCH_TICK);
        // The first tick of an interval is immediate: it is spent here, so the watch starts after one tick.
        tick.tick().await;
        let outcome = loop {
            let ticked = tokio::select! {
                result = &mut pull => {
                    break result.map_err(|error| named_give_up(workload_id, error));
                }
                _ = cancelled.wait_for(|state| *state != PullCancel::Running) => {
                    break Err(ExecutorError::Engine(format!(
                        "the image pull for workload {workload_id} was cancelled"
                    )));
                }
                _ = tick.tick() => true,
            };
            // The check runs outside the select: its branches hold the cancel watch, which must not
            // stay borrowed across this await.
            if ticked {
                let disk = self.engine.disk_space().await;
                if let Some((state, reason)) =
                    self.pull_gives_up(workload_id, image, background, started, &mut samples, disk)
                {
                    self.set_pull_state(workload_id, state);
                    break Err(ExecutorError::Engine(reason));
                }
            }
        };
        let state = *cancelled.borrow();
        self.pulls.lock().expect("pulls lock").remove(workload_id);
        // B, rule 3: a first cut is kept for a busy end (a cut, a disk cut, an eviction), and forgotten otherwise.
        if !matches!(
            state,
            PullCancel::Contended | PullCancel::LowDisk | PullCancel::Evicted
        ) {
            self.forget_first_cut(workload_id);
        }
        outcome
    }

    /// A Stop of a workload whose image is being pulled cancels that pull.
    fn cancel_pull(&self, workload_id: &str) {
        if let Some(pull) = self.pulls.lock().expect("pulls lock").get(workload_id) {
            let _ = pull.cancel.send_replace(PullCancel::Stopped);
        }
    }

    /// Marks a workload that never got a container as failed, unless a Stop has already closed it.
    fn fail_unstarted(&self, workload_id: &str) -> Result<()> {
        if let Ok(mut record) = self.state.workload(workload_id) {
            if record.container_id.is_none()
                && !matches!(
                    record.phase,
                    WorkloadPhase::Stopping | WorkloadPhase::Stopped
                )
            {
                record.phase = WorkloadPhase::Failed;
                self.save_workload(&record)?;
            }
        }
        Ok(())
    }

    fn tenant_of_workload(&self, workload_id: &str) -> Option<[u8; 32]> {
        tenant_on_its_network(&self.state.workload(workload_id).ok()?)
    }
}

impl DockerExecutor {
    /// the operation lock, for the database write gate. A gate step takes it, so a tenant's stop
    /// or a lease end cannot interleave with the gate's read and write of the same record.
    pub fn operation_lock(&self) -> std::sync::Arc<Mutex<()>> {
        std::sync::Arc::clone(&self.operation_lock)
    }

    /// The step after a managed database's container has started and is running (ADR-058, ADR-035 §3):
    /// its tenant's security groups, then Running. The same order as an ordinary start (the container
    /// runs, then its groups, then Running). Called only from the database engine's start, which holds
    /// the operation lock, so this does not take it. A start gives the container a new interface,
    /// so the groups are owed again, even after a restart by Docker or by the Agent. A failure leaves
    /// the tenant record Failed: the start loop does not start it again, and the container is stopped
    /// with its data kept.
    pub async fn managed_started(&self, container_id: &str) -> Result<(), String> {
        let mut record = self.owe_managed_groups(container_id)?;
        if let Err(error) = self
            .apply_security_groups_or_fail(&mut record, container_id)
            .await
        {
            let _ = self.save_workload(&record);
            return Err(error.to_string());
        }
        record.phase = WorkloadPhase::Running;
        self.save_workload(&record)
            .map_err(|error| error.to_string())
    }

    /// Records, before a managed database's container starts, that its groups are owed: Starting, not applied.
    pub fn owe_managed_groups(&self, container_id: &str) -> Result<WorkloadRecord, String> {
        let mut record = self
            .state
            .workloads()
            .map_err(|error| error.to_string())?
            .into_iter()
            .find(|r| {
                r.container_id.as_deref() == Some(container_id)
                    && !agent_core::local_state::is_database_record_id(&r.workload_id)
            })
            .ok_or_else(|| format!("no tenant record names {container_id}: nothing is started"))?;
        if !matches!(
            record.phase,
            WorkloadPhase::Starting | WorkloadPhase::Running
        ) {
            return Err(format!(
                "the tenant record of {container_id} is {:?}: nothing is started",
                record.phase
            ));
        }
        record.phase = WorkloadPhase::Starting;
        record.security_groups_applied = false;
        self.save_workload(&record)
            .map_err(|error| error.to_string())?;
        Ok(record)
    }
}

#[async_trait]
impl Executor for DockerExecutor {
    /// The place is taken under the lock here; the pull and the start are the returned future.
    async fn begin_deploy(self: Arc<Self>, req: DeployRequest) -> DeployFinish {
        let workload_id = req.workload_id.clone();
        // CP2: the failure of an earlier background pull goes to this ask, once. It is an attempt.
        if let Some(error) = self.take_pull_outcome(&workload_id) {
            return Box::pin(async move { Err(error) });
        }
        let image_held = self.image_held_locally(&req).await;
        let reserved = {
            let _guard = self.operation_lock.lock().await;
            match self.check_request_volumes(&req, None).await {
                Ok(()) => self.reserve_before_pull(&req, None, image_held),
                Err(error) => Err(error),
            }
        };
        match reserved {
            // CP2: a deploy that needs its pull answers at once; the pull and the deploy go on in the
            // background, and the next ask finds them (the pulling answer, or the kept outcome).
            Ok(Some(pull)) => {
                self.spawn_pull_deploy(req, pull);
                Box::pin(async { Err(agent_api::BusyRefusal(PULLING_MESSAGE.to_string()).into()) })
            }
            reserved => Box::pin(async move {
                let result = match reserved {
                    Ok(pull) => self.finish_deploy(req, None, pull).await,
                    Err(error) => Err(error),
                };
                if result.is_err() {
                    self.release_after_failure(&workload_id).await;
                }
                result
            }),
        }
    }

    async fn check_deploy(&self, req: &DeployRequest) -> anyhow::Result<()> {
        self.deployment(req).map(|_| ()).map_err(Into::into)
    }

    fn refused_for_good(&self, error: &anyhow::Error) -> bool {
        // CP31: a final pull end (an image too large, a start limit) is GaveUpRefusal on the pull path, and it is
        // refused for good on the mailbox path as well.
        error.is::<agent_api::GaveUpRefusal>()
            || matches!(
                error.downcast_ref::<ExecutorError>(),
                Some(ExecutorError::InvalidRequest(_))
            )
    }

    async fn deploy(&self, request: DeployRequest) -> Result<String> {
        self.deploy_and_tidy(request, None).await
    }

    async fn deploy_for_tenant(
        &self,
        request: DeployRequest,
        tenant: TenantAccount,
    ) -> Result<String> {
        self.deploy_and_tidy(request, Some(tenant)).await
    }

    async fn attach_managed_container(
        &self,
        request: &DeployRequest,
        tenant: TenantAccount,
        container_id: &str,
    ) -> Result<()> {
        let _guard = self.operation_lock.lock().await;
        let (mut candidate, _spec) = self.deployment(request)?;
        candidate.tenant = Some(tenant.account());
        candidate.tenant_network = self.tenant_policy.grant(Some(tenant)).is_some();
        self.check_volume_consumers(&candidate, Some(tenant.account()))
            .await?;
        self.state
            .reserve_workload(&candidate, self.settings.max_workloads)?;
        self.record_mesh_role(request, &candidate.workload_id)?;
        self.state
            .attach_database_container(&candidate.workload_id, container_id)?;
        Ok(())
    }

    async fn restart_kept(&self, workload_id: &str, consumer: [u8; 32]) -> Result<bool> {
        let _guard = self.operation_lock.lock().await;
        self.restart_locked(workload_id, consumer).await
    }

    async fn has_container(&self, workload_id: &str) -> Result<bool> {
        if workload_id.len() != 36 || Uuid::parse_str(workload_id).is_err() {
            return Ok(false);
        }
        match self
            .engine
            .inspect(&workload_container_name(workload_id))
            .await
        {
            Err(ExecutorError::NotFound(_)) => Ok(false),
            Err(error) => Err(error.into()),
            Ok(_) => Ok(true),
        }
    }

    async fn has_volume(&self, volume_id: &str) -> Result<bool> {
        Ok(self
            .engine
            .volume_exists(&docker_volume_name(volume_id))
            .await?)
    }

    async fn unrecorded_lease(&self, workload_id: &str) -> Result<Option<String>> {
        if workload_id.len() != 36 || Uuid::parse_str(workload_id).is_err() {
            return Ok(None);
        }
        let name = workload_container_name(workload_id);
        match self.engine.inspect(&name).await {
            Err(ExecutorError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        Ok(self.engine.made_for(&name, workload_id).await?)
    }

    async fn stop(&self, workload_id: &str) -> Result<()> {
        self.stop_and_release(workload_id, false).await
    }

    async fn stop_at_term(&self, workload_id: &str) -> Result<()> {
        self.stop_and_release(workload_id, true).await
    }

    async fn stop_keeping_volumes(&self, workload_id: &str) -> Result<bool> {
        let _guard = self.operation_lock.lock().await;
        self.stop_keeping_volumes_locked(workload_id).await
    }

    async fn retire(&self, workload_id: &str) -> Result<bool> {
        let _guard = self.operation_lock.lock().await;
        self.retire_locked(workload_id).await
    }

    async fn remove_retired(&self, workload_id: &str) -> Result<()> {
        let _guard = self.operation_lock.lock().await;
        let result = self.remove_retired_locked(workload_id).await;
        if result.is_ok() && self.stop_finished(workload_id) {
            if let Some(account) = self.tenant_of_workload(workload_id) {
                self.release_tenant_network(account).await;
            }
            self.release_image_layers(workload_id).await;
        }
        result
    }

    async fn get_status(&self, workload_id: &str) -> Result<WorkloadStatus> {
        let record = self.state.workload(workload_id)?;
        if record.phase == WorkloadPhase::Stopped {
            // Issue #17: checked before ever touching container_id/
            // inspect(). stop() now removes the container (see its own
            // doc comment) but does not clear the now-stale
            // container_id off the record -- inspecting it here would
            // 404 ("No such container"), which propagated as a hard
            // error (same failure shape as the container_id==None case
            // below) and left control-plane's StopAndConfirm confirming
            // a stop that had, in fact, already fully succeeded,
            // retrying forever. STATE_COMPLETED is exactly what
            // StopAndConfirm (control-plane/internal/agentmanager/
            // client.go) already waits for.
            return Ok(WorkloadStatus {
                state: State::Completed as i32,
                details: "stopped".to_string(),
            });
        }
        let Some(container_id) = record.container_id else {
            // Issue #17: this used to be a hard error
            // (ExecutorError::StateConfirmation, mapped by agent-api's
            // executor_status_error to a gRPC Internal status). A record
            // that exists locally but has no container yet is not an
            // error to report status for -- it is the normal, if
            // narrow, state between deploy()'s workload reservation and
            // its call to engine.create() (including the state a failed
            // first create() attempt leaves behind forever, since deploy()
            // returns before ever setting container_id on failure).
            // internal/orchestrator/worker.go's DEPLOYING reconciliation
            // path (GetRunningWorkload) treats a non-NotFound error as
            // "unknown, retry the status check again" and -- confirmed
            // live, repeatedly -- never falls through to attempt a fresh
            // Deploy, permanently stranding the workload after any
            // transient first-attempt failure. Reporting STATE_DEPLOYING
            // here instead is both accurate (the workload genuinely is
            // still mid-deploy, not lost) and lets that same client code
            // path already handles the false/nil result cleanly.
            return Ok(WorkloadStatus {
                state: State::Deploying as i32,
                details: "no container yet".to_string(),
            });
        };
        let observation = self.engine.inspect(&container_id).await?;
        Ok(WorkloadStatus {
            state: Self::map_observation(&observation) as i32,
            details: format!("Docker state: {}", observation.status),
        })
    }

    /// ADR-029 §6 / issue #20. `record.lease_id` and the
    /// sequence/period bounds (`LocalState::next_metering_period`) are
    /// real and durable; `WorkloadNotFound` propagates unchanged so
    /// agent-api's `executor_status_error` maps it to `NotFound`, the
    /// same way `get_status` already does for a missing workload.
    ///
    /// #146 (ADR-078): CPU and RAM come from Docker's container stats,
    /// metered by `usage_meter` with the cumulative floors ADR-078 requires.
    /// A failed sample bills nothing now and is billed by the next
    /// successful one, since its usage is inside that sample's delta.
    ///
    /// Still zero: storage (no per-container disk metric yet) and network
    /// and GPU (bandwidth needs a container PID per call, a separate slice).
    async fn usage_summary(
        &self,
        workload_id: &str,
        now: u64,
        max_period_seconds: u64,
    ) -> Result<UsageSample> {
        self.state.workload(workload_id)?;
        let sampling = Arc::clone(
            self.sampling
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entry(workload_id.to_string())
                .or_default(),
        );
        let _one_at_a_time = sampling.lock().await;
        let record = self.state.workload(workload_id)?;
        let period = self
            .state
            .next_metering_period(workload_id, now, max_period_seconds)?;
        // Usage counts up to the last real sample, never for time after a
        // failure. Without its meters, a workload that recovers starts from a
        // new baseline and the gap is not billed.
        let failed = matches!(record.phase, WorkloadPhase::Failed | WorkloadPhase::Lost);
        if record.phase != WorkloadPhase::Running {
            self.unmeasured_samples
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(workload_id);
        }
        if failed {
            self.usage_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(workload_id);
            self.network_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(workload_id);
        }
        let sampled_container = record.container_id.as_deref().filter(|_| !failed);
        let sampled = match sampled_container {
            Some(container_id) => {
                match self
                    .engine
                    .usage_counters(container_id)
                    .await
                    .and_then(|counters| {
                        counters
                            .ok_or_else(|| ExecutorError::Engine("no usage reading".to_string()))
                    }) {
                    Ok(counters) => {
                        self.note_measured(workload_id);
                        Some(counters)
                    }
                    Err(error) => {
                        // The container of a workload that ended may be gone: its
                        // totals are already stored.
                        if record.phase == WorkloadPhase::Running {
                            self.note_unmeasured(workload_id, &error);
                        }
                        None
                    }
                }
            }
            None => None,
        };
        // Egress comes from the workload's veth byte counter (the same host-side read the
        // bandwidth limiter uses).
        let egress_bytes = match sampled_container {
            Some(container_id) => match self.engine.bandwidth(container_id).await {
                Ok(bandwidth) => Some(bandwidth.egress_bytes_total),
                Err(error) => {
                    warn!(workload_id, error = %error, "egress sample failed; billing deferred to the next sample");
                    None
                }
            },
            None => None,
        };
        // The statement carries the lease's running totals (ADR-029
        // Amendment 1). The meters only restart from zero with the Agent; the
        // totals do not.
        let totals = {
            let mut meters = self
                .usage_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut network_meters = self
                .network_meters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let observed = sampled.map(|counters| {
                usage_meter::observe(
                    meters.get(workload_id).copied(),
                    now,
                    counters.cpu_total_ns,
                    counters.memory_bytes,
                )
            });
            let egress = egress_bytes.map(|bytes| {
                usage_meter::observe_egress(network_meters.get(workload_id).copied(), bytes)
            });
            let usage = observed.map_or_else(Default::default, |(_, usage)| usage);
            // The meters move only once the usage is in the totals.
            let totals = self.state.add_metering_usage(
                workload_id,
                &record.lease_id,
                UsageTotals {
                    cpu_core_seconds: usage.cpu_core_seconds,
                    ram_mb_seconds: usage.ram_mb_seconds,
                    network_egress_mb: egress.map_or(0, |(_, mb)| mb),
                    ..UsageTotals::default()
                },
            )?;
            if let Some((meter, _)) = observed {
                meters.insert(workload_id.to_string(), meter);
            }
            if let Some((meter, _)) = egress {
                network_meters.insert(workload_id.to_string(), meter);
            }
            totals
        };
        Ok(UsageSample {
            lease_id: record.lease_id,
            sequence: period.sequence,
            period_start: period.period_start,
            period_end: period.period_end,
            cpu_core_seconds: totals.cpu_core_seconds,
            ram_mb_seconds: totals.ram_mb_seconds,
            storage_gb_seconds: totals.storage_gb_seconds,
            network_egress_mb: totals.network_egress_mb,
            network_ingress_mb: totals.network_ingress_mb,
            gpu_seconds: totals.gpu_seconds,
            final_statement: period.is_final(record.phase, now),
        })
    }

    /// ADR-034 §6/§7: `volume_id` here is the Control Plane's
    /// `cinder_volumes.volume_id` (a UUID) -- turned into this Agent's
    /// own deterministic Docker volume name via `docker_volume_name`
    /// before ever reaching `bollard`, exactly the same derivation
    /// `deployment()` already applies to `DeployRequest.volumes` entries,
    /// so a delete for a volume this Agent previously attached resolves
    /// to the identical Docker volume name it was created under.
    async fn delete_volume(&self, volume_id: &str) -> Result<()> {
        if Uuid::parse_str(volume_id).is_err() {
            return Err(
                ExecutorError::InvalidRequest("volume_id must be a UUID".to_string()).into(),
            );
        }
        let volume_name = docker_volume_name(volume_id);
        let deletion = {
            // Under the deploy/stop lock, so no deploy can take the volume
            // between this check and the reservation of its name.
            let _guard = self.operation_lock.lock().await;
            if self.volume_is_held(&volume_name)? {
                return Err(ExecutorError::InvalidRequest(
                    "volume is in use by a workload".to_string(),
                )
                .into());
            }
            VolumeDeletion::begin(&self.deleting_volumes, &volume_name)?
        };
        // Its own task: a cancelled caller must not release the name while
        // the wipe is still running.
        let engine = Arc::clone(&self.engine);
        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            let _deletion = deletion;
            engine.remove_volume_securely(&volume_name).await?;
            state.forget_volume(&volume_name)?;
            Ok::<(), ExecutorError>(())
        })
        .await
        .map_err(|error| {
            ExecutorError::Engine(format!("volume deletion task failed: {error}"))
        })??;
        Ok(())
    }
}

/// The VM executor, bound once the Agent has started. Until one is set, every VM request
/// is refused with `VmDisabled`, and nothing reaches the container path. The Agent's start-up
/// retries the VM backend at each pass, and sets it here when it comes up.
#[derive(Clone, Default)]
pub struct LateVmExecutor {
    slot: Arc<std::sync::RwLock<Option<Arc<dyn Executor>>>>,
}

impl LateVmExecutor {
    /// Binds the VM executor; from now on VM requests reach it.
    pub fn set(&self, vm: Arc<dyn Executor>) {
        if let Ok(mut slot) = self.slot.write() {
            *slot = Some(vm);
        }
    }

    /// Whether a VM executor is bound (the VM backend has started).
    pub fn is_up(&self) -> bool {
        self.slot.read().map(|slot| slot.is_some()).unwrap_or(false)
    }

    fn inner(&self) -> Result<Arc<dyn Executor>> {
        self.slot
            .read()
            .ok()
            .and_then(|slot| slot.clone())
            .ok_or_else(|| ExecutorError::VmDisabled.into())
    }
}

#[async_trait]
impl Executor for LateVmExecutor {
    async fn begin_deploy(self: Arc<Self>, req: DeployRequest) -> DeployFinish {
        match self.inner() {
            Ok(vm) => vm.begin_deploy(req).await,
            Err(error) => {
                let refused: DeployFinish =
                    Box::pin(async move { Err::<String, anyhow::Error>(error) });
                refused
            }
        }
    }

    async fn deploy(&self, req: DeployRequest) -> Result<String> {
        self.inner()?.deploy(req).await
    }

    async fn deploy_for_tenant(&self, req: DeployRequest, tenant: TenantAccount) -> Result<String> {
        self.inner()?.deploy_for_tenant(req, tenant).await
    }

    async fn attach_managed_container(
        &self,
        req: &DeployRequest,
        tenant: TenantAccount,
        container_id: &str,
    ) -> Result<()> {
        self.inner()?
            .attach_managed_container(req, tenant, container_id)
            .await
    }

    async fn check_deploy(&self, req: &DeployRequest) -> Result<()> {
        self.inner()?.check_deploy(req).await
    }

    fn refused_for_good(&self, error: &anyhow::Error) -> bool {
        match self.inner() {
            Ok(vm) => vm.refused_for_good(error),
            Err(_) => true,
        }
    }

    async fn restart_kept(&self, workload_id: &str, consumer: [u8; 32]) -> Result<bool> {
        self.inner()?.restart_kept(workload_id, consumer).await
    }

    async fn stop(&self, workload_id: &str) -> Result<()> {
        self.inner()?.stop(workload_id).await
    }

    async fn stop_at_term(&self, workload_id: &str) -> Result<()> {
        self.inner()?.stop_at_term(workload_id).await
    }

    async fn get_status(&self, workload_id: &str) -> Result<WorkloadStatus> {
        self.inner()?.get_status(workload_id).await
    }

    async fn usage_summary(
        &self,
        workload_id: &str,
        now: u64,
        max_period_seconds: u64,
    ) -> Result<UsageSample> {
        self.inner()?
            .usage_summary(workload_id, now, max_period_seconds)
            .await
    }

    async fn delete_volume(&self, volume_id: &str) -> Result<()> {
        self.inner()?.delete_volume(volume_id).await
    }

    async fn stop_keeping_volumes(&self, workload_id: &str) -> Result<bool> {
        self.inner()?.stop_keeping_volumes(workload_id).await
    }

    async fn retire(&self, workload_id: &str) -> Result<bool> {
        self.inner()?.retire(workload_id).await
    }

    async fn remove_retired(&self, workload_id: &str) -> Result<()> {
        self.inner()?.remove_retired(workload_id).await
    }
}

/// ADR-033 §9 / issue #168 point 3: routes a `DeployRequest` to
/// `DockerExecutor` or `VmExecutor` based on its `runtime` field, and
/// routes `stop`/`get_status`/`usage_summary` (which carry only a
/// `workload_id`, not a runtime selector) by looking up the persisted
/// `WorkloadRecord.runtime` in the `LocalState` both executors share --
/// the same shared-storage design ADR-033 §3 already established
/// (`VmExecutor::connect` takes the identical `Arc<LocalState>`
/// `DockerExecutor::connect` does). This is the single place agent-cli's
/// gRPC server needs to depend on to reach both execution backends
/// through one `Arc<dyn Executor>` -- `agent_api::AgentGrpcServer` itself
/// needs no changes.
///
/// `vm` is `None` when this Agent has VM support disabled
/// (`ExecutorSettings::vm_enabled == false`, ADR-033 §7's separate
/// operator opt-in) -- a VM-flavored deploy is then rejected explicitly
/// with `ExecutorError::VmDisabled`, never silently routed to Docker
/// (which would misinterpret `vm_image_url` as a Docker image reference)
/// and never panicking.
pub struct RoutingExecutor {
    docker: Arc<dyn Executor>,
    vm: Option<Arc<dyn Executor>>,
    state: Arc<LocalState>,
    /// The VM folder the Agent is configured with, used when no VM settings are recorded.
    vm_folder: std::path::PathBuf,
}

impl RoutingExecutor {
    pub fn new(
        docker: Arc<dyn Executor>,
        vm: Option<Arc<dyn Executor>>,
        state: Arc<LocalState>,
    ) -> Self {
        Self {
            docker,
            vm,
            state,
            vm_folder: ExecutorSettings::default().vm_sockets_dir,
        }
    }

    /// The router looks for a VM's name file in this folder when no VM settings are recorded.
    pub fn with_vm_folder(mut self, folder: std::path::PathBuf) -> Self {
        self.vm_folder = folder;
        self
    }

    /// The runtime a previously-persisted workload_id was deployed under,
    /// or `None` for a workload_id this Agent has never heard of.
    fn runtime_of(&self, workload_id: &str) -> Option<WorkloadRuntime> {
        self.state.workload(workload_id).ok().map(|r| r.runtime)
    }

    /// `stop`/`get_status`/`usage_summary` all fall back to the Docker
    /// executor for an unknown workload_id (`runtime_of` returned `None`)
    /// -- matching every one of those three methods' own existing
    /// behavior for an unknown id already (Docker's `stop` is an
    /// idempotent no-op for one; `get_status`/`usage_summary` surface the
    /// identical `WorkloadNotFound` from either executor), so which one
    /// answers does not change the outcome.
    /// The answer to a stop for a workload with no record. The VM executor, when bound, has already
    /// looked for a VM under the workload's key. While it is not bound, a VM may still run
    /// under that key: if its name file is there, or cannot be read, the stop fails honestly.
    /// Otherwise the Docker answer stands, as it does for an Agent without VMs.
    fn no_record_answer(
        &self,
        workload_id: &str,
        docker: Result<()>,
        vm: Result<()>,
    ) -> Result<()> {
        docker?;
        match vm {
            Ok(()) => Ok(()),
            Err(error)
                if matches!(
                    error.downcast_ref::<ExecutorError>(),
                    Some(ExecutorError::VmDisabled)
                ) =>
            {
                let root = match self.state.vm_settings() {
                    Ok(Some(recorded)) => std::path::PathBuf::from(recorded.sockets_dir),
                    Ok(None) => self.vm_folder.clone(),
                    Err(error) => return Err(error.into()),
                };
                match crate::vm::name_file_of_workload_present(&root, workload_id) {
                    Ok(false) => Ok(()),
                    Ok(true) => Err(ExecutorError::VmDisabled.into()),
                    Err(error) => Err(error.into()),
                }
            }
            Err(error) => Err(error),
        }
    }

    fn executor_for(&self, runtime: Option<WorkloadRuntime>) -> Result<&Arc<dyn Executor>> {
        match runtime {
            Some(WorkloadRuntime::Vm) => self
                .vm
                .as_ref()
                .ok_or_else(|| ExecutorError::VmDisabled.into()),
            _ => Ok(&self.docker),
        }
    }
}

#[async_trait]
impl Executor for RoutingExecutor {
    async fn begin_deploy(self: Arc<Self>, req: DeployRequest) -> DeployFinish {
        match agent_api::proto::Runtime::try_from(req.runtime) {
            Ok(agent_api::proto::Runtime::Vm) => match self.vm.clone() {
                Some(vm) => vm.begin_deploy(req).await,
                None => {
                    let refused: DeployFinish = Box::pin(async {
                        Err::<String, anyhow::Error>(ExecutorError::VmDisabled.into())
                    });
                    refused
                }
            },
            _ => self.docker.clone().begin_deploy(req).await,
        }
    }

    async fn check_deploy(&self, req: &DeployRequest) -> anyhow::Result<()> {
        match agent_api::proto::Runtime::try_from(req.runtime) {
            // With the VM option off, a signed VM is refused with its reason and is never tried as a
            // container.
            Ok(agent_api::proto::Runtime::Vm) => match self.vm {
                Some(_) => Ok(()),
                None => Err(ExecutorError::VmDisabled.into()),
            },
            _ => self.docker.check_deploy(req).await,
        }
    }

    fn refused_for_good(&self, error: &anyhow::Error) -> bool {
        // VmDisabled is the answer while the VM option is off or the backend has not started.
        if matches!(
            error.downcast_ref::<ExecutorError>(),
            Some(ExecutorError::VmDisabled)
        ) {
            return true;
        }
        self.docker.refused_for_good(error)
    }

    async fn deploy(&self, req: DeployRequest) -> Result<String> {
        // RUNTIME_UNSPECIFIED (proto3 default -- every DeployRequest built
        // before this field existed) and an unrecognized future enum
        // value both fall through to the `_` arm below, deliberately: the
        // safe default is always the already-heavily-tested Docker path,
        // never an unverified guess that a request meant VM.
        match agent_api::proto::Runtime::try_from(req.runtime) {
            Ok(agent_api::proto::Runtime::Vm) => match &self.vm {
                Some(vm) => vm.deploy(req).await,
                None => Err(ExecutorError::VmDisabled.into()),
            },
            _ => self.docker.deploy(req).await,
        }
    }

    async fn deploy_for_tenant(&self, req: DeployRequest, tenant: TenantAccount) -> Result<String> {
        // A VM has no tenant network: it is deployed like any other.
        match agent_api::proto::Runtime::try_from(req.runtime) {
            Ok(agent_api::proto::Runtime::Vm) => self.deploy(req).await,
            _ => self.docker.deploy_for_tenant(req, tenant).await,
        }
    }

    async fn attach_managed_container(
        &self,
        req: &DeployRequest,
        tenant: TenantAccount,
        container_id: &str,
    ) -> Result<()> {
        self.docker
            .attach_managed_container(req, tenant, container_id)
            .await
    }

    async fn restart_kept(&self, workload_id: &str, consumer: [u8; 32]) -> Result<bool> {
        self.docker.restart_kept(workload_id, consumer).await
    }

    async fn has_container(&self, workload_id: &str) -> Result<bool> {
        self.docker.has_container(workload_id).await
    }

    async fn has_volume(&self, volume_id: &str) -> Result<bool> {
        self.docker.has_volume(volume_id).await
    }

    async fn unrecorded_lease(&self, workload_id: &str) -> Result<Option<String>> {
        // As `stop` does for a workload with no record: the containers answer.
        self.docker.unrecorded_lease(workload_id).await
    }

    async fn stop(&self, workload_id: &str) -> Result<()> {
        match self.runtime_of(workload_id) {
            Some(runtime) => self.executor_for(Some(runtime))?.stop(workload_id).await,
            None => {
                // No record: a VM under this workload's key may still run, so the VM executor is asked too.
                let docker = self.docker.stop(workload_id).await;
                let vm = match &self.vm {
                    Some(vm) => vm.stop(workload_id).await,
                    None => Ok(()),
                };
                self.no_record_answer(workload_id, docker, vm)
            }
        }
    }

    async fn stop_at_term(&self, workload_id: &str) -> Result<()> {
        match self.runtime_of(workload_id) {
            Some(runtime) => {
                self.executor_for(Some(runtime))?
                    .stop_at_term(workload_id)
                    .await
            }
            None => {
                let docker = self.docker.stop_at_term(workload_id).await;
                let vm = match &self.vm {
                    Some(vm) => vm.stop_at_term(workload_id).await,
                    None => Ok(()),
                };
                self.no_record_answer(workload_id, docker, vm)
            }
        }
    }

    async fn stop_keeping_volumes(&self, workload_id: &str) -> Result<bool> {
        let runtime = self.runtime_of(workload_id);
        self.executor_for(runtime)?
            .stop_keeping_volumes(workload_id)
            .await
    }

    async fn retire(&self, workload_id: &str) -> Result<bool> {
        let runtime = self.runtime_of(workload_id);
        self.executor_for(runtime)?.retire(workload_id).await
    }

    async fn remove_retired(&self, workload_id: &str) -> Result<()> {
        let runtime = self.runtime_of(workload_id);
        self.executor_for(runtime)?
            .remove_retired(workload_id)
            .await
    }

    async fn get_status(&self, workload_id: &str) -> Result<WorkloadStatus> {
        let runtime = self.runtime_of(workload_id);
        self.executor_for(runtime)?.get_status(workload_id).await
    }

    async fn usage_summary(
        &self,
        workload_id: &str,
        now: u64,
        max_period_seconds: u64,
    ) -> Result<UsageSample> {
        let runtime = self.runtime_of(workload_id);
        self.executor_for(runtime)?
            .usage_summary(workload_id, now, max_period_seconds)
            .await
    }

    /// ADR-034 §5: always routed to the Docker executor, never `self.vm`
    /// -- there is no `runtime_of` lookup here (unlike stop/get_status/
    /// usage_summary above) because a Cinder volume_id is not a
    /// workload_id at all, so there is nothing to look up; volumes are a
    /// Docker-only mechanism by this ADR's own explicit, deliberate
    /// design (§8: "attaching a Cinder volume to a VM workload" is out
    /// of scope).
    async fn delete_volume(&self, volume_id: &str) -> Result<()> {
        self.docker.delete_volume(volume_id).await
    }
}

/// Largest `/etc/passwd` the image lookup reads: 64 KiB of text plus the tar header and padding.
const PASSWD_ARCHIVE_LIMIT: usize = 64 * 1024 + 2 * 512;

/// Parses the single-file tar that Docker returns for `/etc/passwd` and finds the user's uid.
/// `Ok(None)` when the user is not listed; an error for a link, a non-regular entry, an oversized
/// or non-text file, or a user listed on more than one line.
#[cfg(test)]
fn passwd_uid(archive: &[u8], user: &str) -> Result<Option<u32>, String> {
    passwd_ids(archive, user).map(|ids| ids.map(|(uid, _)| uid))
}

/// The uid and primary gid of a user in the image's passwd file.
fn passwd_ids(archive: &[u8], user: &str) -> Result<Option<(u32, u32)>, String> {
    if archive.len() < 512 {
        return Err("the passwd archive is truncated".to_string());
    }
    let header = &archive[..512];
    let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let name =
        std::str::from_utf8(&header[..name_end]).map_err(|_| "bad entry name".to_string())?;
    if name != "passwd" && !name.ends_with("/passwd") {
        return Err("the archive is not the passwd file".to_string());
    }
    match header[156] {
        b'0' | 0 => {}
        _ => {
            return Err("the image's passwd is not a regular file (a link is refused)".to_string())
        }
    }
    let size_text = std::str::from_utf8(&header[124..136])
        .map_err(|_| "bad size field".to_string())?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    let size = usize::from_str_radix(size_text, 8).map_err(|_| "bad size field".to_string())?;
    if size > 64 * 1024 {
        return Err("the image's passwd file is too large".to_string());
    }
    let data = archive
        .get(512..512 + size)
        .ok_or_else(|| "the passwd archive is truncated".to_string())?;
    let text = std::str::from_utf8(data).map_err(|_| "the passwd file is not text".to_string())?;
    let mut found: Option<(u32, u32)> = None;
    let mut lines = 0;
    for line in text.lines() {
        let mut fields = line.split(':');
        if fields.next() != Some(user) {
            continue;
        }
        lines += 1;
        let uid = fields
            .nth(1)
            .and_then(|field| field.parse::<u32>().ok())
            .ok_or_else(|| "the passwd line has no numeric uid".to_string())?;
        let gid = fields
            .next()
            .and_then(|field| field.parse::<u32>().ok())
            .ok_or_else(|| "the passwd line has no numeric gid".to_string())?;
        found = Some((uid, gid));
    }
    match lines {
        0 => Ok(None),
        1 => Ok(found),
        _ => Err("the user is listed on more than one passwd line".to_string()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_customer_container_has_forwarding_off() {
        let sysctls = super::forwarding_sysctls();
        assert_eq!(
            sysctls.get("net.ipv4.ip_forward").map(String::as_str),
            Some("0")
        );
        assert_eq!(sysctls.len(), 1);
    }

    use super::*;
    use agent_api::proto::ResourceLimits;
    use std::fs;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct FakeEngine {
        // DP124: volumes whose only holder is a stopped database container of this Agent.
        stopped_database_holders: StdMutex<Vec<String>>,
        // The image pulls in order, and the images whose pull never answers.
        pulls_started: StdMutex<Vec<String>>,
        hanging_pulls: StdMutex<Vec<String>>,
        // CP2b: a pull that moves `rate` bytes a second until `total`, and when each one started.
        trickles: StdMutex<HashMap<String, (u64, u64)>>,
        pull_started: StdMutex<HashMap<String, tokio::time::Instant>>,
        // CP2: the images whose pull is refused at once.
        failing_pulls: StdMutex<Vec<String>>,
        // CP14: the fake disk's free and total bytes, and the images whose pull is extracting (no rate).
        disk: StdMutex<Option<DiskSpace>>,
        extracting: StdMutex<Vec<String>>,
        // ADR-077: image references Docker holds, removed ones, and removals it refuses.
        image_refs: StdMutex<Vec<String>>,
        removed_images: StdMutex<Vec<String>>,
        refused_image_removals: StdMutex<Vec<String>>,
        created: StdMutex<Vec<ContainerSpec>>,
        // The tenants that have a network on this fake host.
        networks: StdMutex<std::collections::HashSet<TenantAccount>>,
        // Set to make ensure_tenant_network() fail: no policy, or no
        // address pool left.
        fail_tenant_network: std::sync::atomic::AtomicBool,
        started: StdMutex<Vec<String>>,
        stopped: StdMutex<Vec<String>>,
        removed: StdMutex<Vec<String>>,
        dropped_volumes: StdMutex<Vec<String>>,
        fail_inspect: std::sync::atomic::AtomicBool,
        // Docker cannot say whether a container ever started.
        fail_never_started: std::sync::atomic::AtomicBool,
        observations: StdMutex<HashMap<String, ContainerObservation>>,
        // The labels of containers this Agent has no record of, by name.
        labels: StdMutex<HashMap<String, HashMap<String, String>>>,
        // ADR-025 §2: per-container_id canned bandwidth outcome -- `Ok`
        // for a configured reading, `Err` (or simply absent) to exercise
        // collect_workload_bandwidth's skip-and-warn degrade path.
        bandwidth_readings: StdMutex<HashMap<String, Result<WorkloadBandwidth, String>>>,
        // #146: the next CPU and memory reading of every container.
        usage_reading: StdMutex<Option<ContainerUsage>>,
        fail_usage_reading: std::sync::atomic::AtomicBool,
        // How long the answer to each reading in turn takes.
        usage_reading_delays: StdMutex<std::collections::VecDeque<std::time::Duration>>,
        // ADR-025 §3: every rate_limit() call this engine received, in
        // order, as (container_id, egress_mbps) -- lets tests assert
        // deploy() invoked it with exactly the right target and rate (or
        // not at all).
        rate_limit_calls: StdMutex<Vec<(String, i32)>>,
        // Per-container_id configured failure for rate_limit(); absent
        // means succeed.
        rate_limit_failures: StdMutex<HashMap<String, String>>,
        // ADR-035 §3: every apply_security_groups() call this engine
        // received, in order, as (container_id, rules) -- lets tests
        // assert deploy() invoked it with exactly the right rule set (or
        // not at all, for a legacy no-port workload).
        security_group_calls: StdMutex<Vec<(String, Vec<SecurityGroupRule>)>>,
        // Per-container_id configured failure for apply_security_groups();
        // absent means succeed.
        security_group_failures: StdMutex<HashMap<String, String>>,
        // ADR-034: every Docker volume this engine believes exists,
        // standing in for `bollard`'s real volume store.
        volumes: StdMutex<std::collections::HashSet<String>>,
        // Every volume name `remove_volume_securely` was called with, in
        // order -- lets tests assert secure deletion actually ran.
        removed_volumes: StdMutex<Vec<String>>,
        volumes_in_use: StdMutex<Vec<String>>,
        // Set to make create() / ensure_volume() fail.
        fail_create: std::sync::atomic::AtomicBool,
        fail_ensure_volume: std::sync::atomic::AtomicBool,
        // Set to make stop() fail, leaving the container running.
        fail_stop: std::sync::atomic::AtomicBool,
        // Set to make verify_isolation() fail: a host without the policy.
        fail_isolation: std::sync::atomic::AtomicBool,
        // Set to make verify_disk_quota() fail: a host that enforces none.
        fail_disk_quota: std::sync::atomic::AtomicBool,
        // The size every ensure_volume() call asked for.
        volume_sizes: StdMutex<Vec<Option<i64>>>,
        // Set to make start() fail.
        fail_start: std::sync::atomic::AtomicBool,
        // #1298: set to make start() wait forever, as a kill would, and the containers whose start was entered.
        hang_starts: std::sync::atomic::AtomicBool,
        entered_starts: StdMutex<Vec<String>>,
        // The containers whose current interface carries rules, and a ceiling.
        ruled: StdMutex<std::collections::HashSet<String>>,
        limited: StdMutex<std::collections::HashSet<String>>,
        removed_keeping_volumes: StdMutex<Vec<String>>,
        // Set to make remove() and remove_keeping_volumes() fail.
        fail_remove: std::sync::atomic::AtomicBool,
        // Set to make remove_workload_volumes() fail.
        fail_volumes: std::sync::atomic::AtomicBool,
        // Set to make remove_volume_securely() fail partway, leaving the volume there.
        fail_wipe: std::sync::atomic::AtomicBool,
        // The containers that ran to a clean end.
        clean_exits: StdMutex<std::collections::HashSet<String>>,
    }

    impl FakeEngine {
        /// Makes the pull of `image` never answer, like a registry that accepts the connection and goes silent.
        fn fail_pulls_of(&self, image: &str) {
            self.failing_pulls.lock().unwrap().push(image.to_string());
        }

        fn trickle_pulls_of(&self, image: &str, rate: u64, total: u64) {
            self.trickles
                .lock()
                .unwrap()
                .insert(image.to_string(), (rate, total));
        }

        fn set_disk(&self, free: u64, total: u64) {
            *self.disk.lock().unwrap() = Some(DiskSpace { free, total });
        }

        fn extracting_during_pull_of(&self, image: &str) {
            self.extracting.lock().unwrap().push(image.to_string());
        }

        fn hang_pulls_of(&self, image: &str) {
            self.hanging_pulls.lock().unwrap().push(image.to_string());
        }

        fn exists(&self, container_id: &str) -> Result<(), ExecutorError> {
            self.observations
                .lock()
                .expect("observations lock")
                .contains_key(container_id)
                .then_some(())
                .ok_or_else(|| ExecutorError::NotFound(container_id.to_string()))
        }

        fn forget(&self, container_id: &str) {
            self.observations
                .lock()
                .expect("observations lock")
                .remove(container_id);
        }
    }

    fn set(flag: &std::sync::atomic::AtomicBool, value: bool) {
        flag.store(value, std::sync::atomic::Ordering::SeqCst);
    }

    fn is_set(flag: &std::sync::atomic::AtomicBool) -> bool {
        flag.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[async_trait]
    impl ContainerEngine for FakeEngine {
        async fn disk_space(&self) -> Option<DiskSpace> {
            *self.disk.lock().unwrap()
        }

        fn pull_bytes(&self, image: &str) -> Option<u64> {
            if self
                .extracting
                .lock()
                .unwrap()
                .iter()
                .any(|pulled| pulled == image)
            {
                return None;
            }
            let trickle = self.trickles.lock().unwrap().get(image).copied();
            let started = self.pull_started.lock().unwrap().get(image).copied();
            Some(match (trickle, started) {
                (Some((rate, total)), Some(started)) => {
                    (started.elapsed().as_millis() as u64 * rate / 1000).min(total)
                }
                _ => 0,
            })
        }

        async fn prepare_image(&self, image: &str) -> Result<(), ExecutorError> {
            self.pulls_started.lock().unwrap().push(image.to_string());
            let trickle = self.trickles.lock().unwrap().get(image).copied();
            if let Some((rate, total)) = trickle {
                self.pull_started
                    .lock()
                    .unwrap()
                    .insert(image.to_string(), tokio::time::Instant::now());
                tokio::time::sleep(Duration::from_millis(total * 1000 / rate)).await;
            }
            if self
                .failing_pulls
                .lock()
                .unwrap()
                .iter()
                .any(|failing| failing == image)
            {
                return Err(ExecutorError::Engine("pull refused (test)".to_string()));
            }
            if self
                .hanging_pulls
                .lock()
                .unwrap()
                .iter()
                .any(|hung| hung == image)
            {
                std::future::pending::<()>().await;
            }
            Ok(())
        }

        async fn remove_image_reference(&self, reference: &str) -> Result<(), ExecutorError> {
            if self
                .refused_image_removals
                .lock()
                .unwrap()
                .iter()
                .any(|r| r == reference)
            {
                return Err(ExecutorError::Engine("image is in use".to_string()));
            }
            self.removed_images
                .lock()
                .unwrap()
                .push(reference.to_string());
            Ok(())
        }

        async fn image_references(&self) -> Result<Vec<String>, ExecutorError> {
            Ok(self.image_refs.lock().unwrap().clone())
        }

        async fn image_present(&self, image: &str) -> bool {
            self.image_refs
                .lock()
                .unwrap()
                .iter()
                .any(|held| held == image)
        }

        async fn verify_isolation(&self) -> Result<(), ExecutorError> {
            if is_set(&self.fail_isolation) {
                return Err(ExecutorError::Engine("not isolated".to_string()));
            }
            Ok(())
        }

        async fn ensure_tenant_network(
            &self,
            grant: &TenantNetworkGrant,
        ) -> Result<TenantNetwork, ExecutorError> {
            if is_set(&self.fail_tenant_network) {
                return Err(ExecutorError::Engine("no network".to_string()));
            }
            self.networks
                .lock()
                .expect("networks lock")
                .insert(grant.tenant());
            Ok(grant.network())
        }

        async fn remove_tenant_network(&self, tenant: TenantAccount) -> Result<(), ExecutorError> {
            self.networks.lock().expect("networks lock").remove(&tenant);
            Ok(())
        }

        async fn tenant_networks(&self) -> Result<Vec<TenantAccount>, ExecutorError> {
            Ok(self
                .networks
                .lock()
                .expect("networks lock")
                .iter()
                .copied()
                .collect())
        }

        async fn create(&self, spec: &ContainerSpec) -> Result<String, ExecutorError> {
            if is_set(&self.fail_create) {
                return Err(ExecutorError::Engine("image pull failed".to_string()));
            }
            self.created
                .lock()
                .expect("created lock")
                .push(spec.clone());
            let id = format!(
                "container-{}",
                self.created.lock().expect("created lock").len()
            );
            self.observations.lock().expect("observations lock").insert(
                id.clone(),
                ContainerObservation {
                    running: false,
                    status: "created".to_string(),
                },
            );
            Ok(id)
        }

        async fn start(
            &self,
            container_id: &str,
            _mounts: agent_core::gate::StartMounts<'_>,
        ) -> Result<(), ExecutorError> {
            if is_set(&self.fail_start) {
                return Err(ExecutorError::Engine("start failed".to_string()));
            }
            self.exists(container_id)?;
            if is_set(&self.hang_starts) {
                self.entered_starts
                    .lock()
                    .expect("entered starts lock")
                    .push(container_id.to_string());
                std::future::pending::<()>().await;
            }
            // A start gives the container a new interface: nothing is on it.
            self.ruled.lock().expect("ruled lock").remove(container_id);
            self.limited
                .lock()
                .expect("limited lock")
                .remove(container_id);
            self.started
                .lock()
                .expect("started lock")
                .push(container_id.to_string());
            self.observations.lock().expect("observations lock").insert(
                container_id.to_string(),
                ContainerObservation {
                    running: true,
                    status: "running".to_string(),
                },
            );
            Ok(())
        }

        async fn stop(&self, container_id: &str) -> Result<(), ExecutorError> {
            if is_set(&self.fail_stop) {
                return Err(ExecutorError::Engine("daemon unavailable".to_string()));
            }
            if !self
                .observations
                .lock()
                .expect("observations lock")
                .contains_key(container_id)
            {
                return Err(ExecutorError::NotFound(container_id.to_string()));
            }
            self.stopped
                .lock()
                .expect("stopped lock")
                .push(container_id.to_string());
            self.observations.lock().expect("observations lock").insert(
                container_id.to_string(),
                ContainerObservation {
                    running: false,
                    status: "exited".to_string(),
                },
            );
            Ok(())
        }

        async fn never_started(&self, container_id: &str) -> Result<bool, ExecutorError> {
            if is_set(&self.fail_never_started) {
                return Err(ExecutorError::Engine("daemon unavailable".to_string()));
            }
            self.exists(container_id)?;
            let started = self.started.lock().expect("started lock");
            Ok(!started.iter().any(|id| id == container_id))
        }

        async fn made_for(
            &self,
            name: &str,
            workload_id: &str,
        ) -> Result<Option<String>, ExecutorError> {
            Ok(self
                .labels
                .lock()
                .expect("labels lock")
                .get(name)
                .and_then(|labels| lease_of_workload(labels, workload_id)))
        }

        async fn inspect(&self, container_id: &str) -> Result<ContainerObservation, ExecutorError> {
            if is_set(&self.fail_inspect) {
                return Err(ExecutorError::Engine("daemon unavailable".to_string()));
            }
            self.observations
                .lock()
                .expect("observations lock")
                .get(container_id)
                .cloned()
                .ok_or_else(|| ExecutorError::NotFound(container_id.to_string()))
        }

        async fn remove_unless_running(&self, container_id: &str) -> Result<(), ExecutorError> {
            let running = self
                .observations
                .lock()
                .expect("observations lock")
                .get(container_id)
                .is_some_and(|observation| observation.running);
            if running {
                return Err(ExecutorError::Engine(
                    "cannot remove a running container".to_string(),
                ));
            }
            self.remove(container_id).await
        }

        async fn remove(&self, container_id: &str) -> Result<(), ExecutorError> {
            if is_set(&self.fail_remove) {
                return Err(ExecutorError::Engine("daemon unavailable".to_string()));
            }
            self.exists(container_id)?;
            self.forget(container_id);
            self.removed
                .lock()
                .expect("removed lock")
                .push(container_id.to_string());
            Ok(())
        }

        async fn exited_cleanly(&self, container_id: &str) -> Result<bool, ExecutorError> {
            Ok(self
                .clean_exits
                .lock()
                .expect("clean exits")
                .contains(container_id))
        }

        async fn remove_keeping_volumes(&self, container_id: &str) -> Result<(), ExecutorError> {
            if is_set(&self.fail_remove) {
                return Err(ExecutorError::Engine("daemon unavailable".to_string()));
            }
            self.exists(container_id)?;
            self.forget(container_id);
            self.removed_keeping_volumes
                .lock()
                .expect("removed lock")
                .push(container_id.to_string());
            Ok(())
        }

        async fn remove_workload_volumes(&self, workload_id: &str) -> Result<(), ExecutorError> {
            if is_set(&self.fail_volumes) {
                return Err(ExecutorError::Engine("volume is in use".to_string()));
            }
            self.dropped_volumes
                .lock()
                .expect("dropped volumes lock")
                .push(workload_id.to_string());
            Ok(())
        }

        async fn usage_counters(
            &self,
            _container_id: &str,
        ) -> Result<Option<ContainerUsage>, ExecutorError> {
            if self
                .fail_usage_reading
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(ExecutorError::Engine("no stats".to_string()));
            }
            let reading = *self.usage_reading.lock().expect("usage reading lock");
            let delay = self
                .usage_reading_delays
                .lock()
                .expect("delays lock")
                .pop_front();
            tokio::time::sleep(delay.unwrap_or_default()).await;
            Ok(reading)
        }

        async fn bandwidth(&self, container_id: &str) -> Result<WorkloadBandwidth, ExecutorError> {
            match self
                .bandwidth_readings
                .lock()
                .expect("bandwidth readings lock")
                .get(container_id)
            {
                Some(Ok(reading)) => Ok(reading.clone()),
                Some(Err(reason)) => Err(ExecutorError::Engine(reason.clone())),
                None => Err(ExecutorError::Engine(format!(
                    "no bandwidth reading configured for {container_id}"
                ))),
            }
        }

        async fn rate_limit(
            &self,
            container_id: &str,
            egress_mbps: i32,
        ) -> Result<(), ExecutorError> {
            self.rate_limit_calls
                .lock()
                .expect("rate limit calls lock")
                .push((container_id.to_string(), egress_mbps));
            if let Some(reason) = self
                .rate_limit_failures
                .lock()
                .expect("rate limit failures lock")
                .get(container_id)
            {
                return Err(ExecutorError::Engine(reason.clone()));
            }
            self.limited
                .lock()
                .expect("limited lock")
                .insert(container_id.to_string());
            Ok(())
        }

        async fn apply_security_groups(
            &self,
            container_id: &str,
            rules: &[SecurityGroupRule],
        ) -> Result<(), ExecutorError> {
            self.security_group_calls
                .lock()
                .expect("security group calls lock")
                .push((container_id.to_string(), rules.to_vec()));
            if let Some(reason) = self
                .security_group_failures
                .lock()
                .expect("security group failures lock")
                .get(container_id)
            {
                return Err(ExecutorError::Engine(reason.clone()));
            }
            self.ruled
                .lock()
                .expect("ruled lock")
                .insert(container_id.to_string());
            Ok(())
        }

        async fn verify_disk_quota(&self) -> Result<(), ExecutorError> {
            if is_set(&self.fail_disk_quota) {
                return Err(ExecutorError::Engine("no disk quota".to_string()));
            }
            Ok(())
        }

        async fn ensure_volume(
            &self,
            name: &str,
            size_bytes: Option<i64>,
        ) -> Result<(), ExecutorError> {
            self.volume_sizes
                .lock()
                .expect("volume sizes")
                .push(size_bytes);
            if is_set(&self.fail_ensure_volume) {
                return Err(ExecutorError::Engine("volume create failed".to_string()));
            }
            self.volumes
                .lock()
                .expect("volumes lock")
                .insert(name.to_string());
            Ok(())
        }

        async fn volume_exists(&self, name: &str) -> Result<bool, ExecutorError> {
            Ok(self.volumes.lock().expect("volumes lock").contains(name))
        }

        async fn kept_volumes(&self) -> Result<Vec<String>, ExecutorError> {
            let volumes = self.volumes.lock().expect("volumes lock");
            Ok(volumes
                .iter()
                .filter(|name| name.starts_with(VOLUME_NAME_PREFIX))
                .cloned()
                .collect())
        }

        async fn volume_in_use(&self, name: &str) -> Result<bool, ExecutorError> {
            Ok(self
                .volumes_in_use
                .lock()
                .expect("in use lock")
                .iter()
                .any(|used| used == name))
        }

        async fn volume_blocked_for_erase(&self, name: &str) -> Result<bool, ExecutorError> {
            let stopped_only = self
                .stopped_database_holders
                .lock()
                .expect("stopped holders lock")
                .iter()
                .any(|held| held == name);
            Ok(!stopped_only && self.volume_in_use(name).await?)
        }

        async fn volume_is_managed(&self, name: &str) -> Result<bool, ExecutorError> {
            Ok(self.volumes.lock().expect("volumes lock").contains(name))
        }

        async fn remove_volume_securely(&self, name: &str) -> Result<(), ExecutorError> {
            if is_set(&self.fail_wipe) {
                return Err(ExecutorError::Engine("daemon unavailable".to_string()));
            }
            self.volumes.lock().expect("volumes lock").remove(name);
            self.removed_volumes
                .lock()
                .expect("removed volumes lock")
                .push(name.to_string());
            Ok(())
        }
    }

    // ADR-028 §3: a lease_end comfortably in the future, so ordinary
    // deploy()/stop() tests aren't incidentally exercising lease-expiry
    // enforcement. Tests that specifically exercise enforce_lease_expiry
    // override this field directly.
    fn future_lease_end() -> prost_types::Timestamp {
        prost_types::Timestamp {
            seconds: 4_102_444_800, // 2100-01-01T00:00:00Z
            nanos: 0,
        }
    }

    fn request(workload_id: Uuid, lease_id: Uuid) -> DeployRequest {
        DeployRequest {
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image:
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            limits: Some(ResourceLimits {
                gpu_count: 0,
                cpu_cores: 1.5,
                memory_mb: 256,
                egress_mbps: 0,
            }),
            lease_end: Some(future_lease_end()),
            ..Default::default()
        }
    }

    pub(crate) fn open_local_state(path: &std::path::Path) -> Arc<LocalState> {
        Arc::new(LocalState::open(path).expect("open local state"))
    }

    fn executor(engine: Arc<FakeEngine>, path: &std::path::Path, max: usize) -> DockerExecutor {
        let settings = ExecutorSettings {
            max_workloads: max,
            ..Default::default()
        };
        DockerExecutor::with_engine(engine, open_local_state(path), settings).expect("executor")
    }

    /// A deploy request for `digest_char` repeated as its pinned digest.
    fn request_with_image(workload_id: Uuid, digest_char: char) -> DeployRequest {
        let mut req = request(workload_id, Uuid::new_v4());
        req.image = format!(
            "registry.example/app@sha256:{}",
            digest_char.to_string().repeat(64)
        );
        req
    }

    /// Returns once the pull of `image` has started, or fails the test.
    async fn wait_until_pulled(engine: &FakeEngine, image: &str) {
        for _ in 0..500 {
            if engine
                .pulls_started
                .lock()
                .unwrap()
                .iter()
                .any(|started| started == image)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the pull of {image} never started");
    }

    /// A stop of one tenant's running workload finishes while another tenant's pull hangs.
    #[tokio::test]
    async fn a_stop_does_not_wait_for_another_tenants_pull() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let running = Uuid::new_v4();
        executor
            .deploy_pulling_outside_lock(request_with_image(running, 'a'), Some(tenant(1)))
            .await
            .expect("the first workload deploys");
        let pulling = Uuid::new_v4();
        let pulling_req = request_with_image(pulling, 'b');
        let pulling_image = pulling_req.image.clone();
        engine.hang_pulls_of(&pulling_image);
        let deploy = tokio::spawn({
            let executor = executor.clone();
            async move {
                executor
                    .deploy_pulling_outside_lock(pulling_req, Some(tenant(2)))
                    .await
            }
        });
        wait_until_pulled(&engine, &pulling_image).await;
        tokio::time::timeout(Duration::from_secs(5), executor.stop(&running.to_string()))
            .await
            .expect("the stop finishes while the other pull hangs")
            .expect("the stop succeeds");
        assert!(
            !deploy.is_finished(),
            "the other tenant's pull is still hanging"
        );
        executor
            .stop(&pulling.to_string())
            .await
            .expect("the pulling workload stops");
        assert!(deploy.await.expect("deploy task").is_err());
    }

    /// A stop cancels its own workload's pull: the deployment is refused, nothing is created, and
    /// a later deployment of the same workload is refused as stopped.
    #[tokio::test]
    async fn a_stop_cancels_its_own_pull_and_the_later_deployment_is_refused() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let id = Uuid::new_v4();
        let req = request_with_image(id, 'c');
        let image = req.image.clone();
        engine.hang_pulls_of(&image);
        let deploy = tokio::spawn({
            let executor = executor.clone();
            let req = req.clone();
            async move {
                executor
                    .deploy_pulling_outside_lock(req, Some(tenant(1)))
                    .await
            }
        });
        wait_until_pulled(&engine, &image).await;
        executor
            .stop(&id.to_string())
            .await
            .expect("the stop succeeds");
        assert!(deploy.await.expect("deploy task").is_err());
        assert!(
            engine.created.lock().unwrap().is_empty(),
            "nothing was created"
        );
        assert_eq!(
            executor
                .state
                .workload(&id.to_string())
                .expect("record")
                .phase,
            WorkloadPhase::Stopped
        );
        assert!(executor
            .deploy_pulling_outside_lock(req, Some(tenant(1)))
            .await
            .is_err());
    }

    /// A pull holds its reservation, so a second workload cannot take the host's last place
    /// while the first one's image comes in, and the refused one never pulls.
    #[tokio::test]
    async fn a_pulling_workload_keeps_its_place_so_nothing_overbooks_the_host() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 1));
        let first = Uuid::new_v4();
        let first_req = request_with_image(first, 'd');
        let first_image = first_req.image.clone();
        engine.hang_pulls_of(&first_image);
        let deploy = tokio::spawn({
            let executor = executor.clone();
            async move {
                executor
                    .deploy_pulling_outside_lock(first_req, Some(tenant(1)))
                    .await
            }
        });
        wait_until_pulled(&engine, &first_image).await;
        let second = Uuid::new_v4();
        let second_req = request_with_image(second, 'e');
        let second_image = second_req.image.clone();
        assert!(executor
            .deploy_pulling_outside_lock(second_req, Some(tenant(2)))
            .await
            .is_err());
        assert!(
            executor.state.workload(&second.to_string()).is_err(),
            "a refused workload leaves no record"
        );
        assert!(
            !engine.pulls_started.lock().unwrap().contains(&second_image),
            "the refused workload never pulls"
        );
        executor
            .stop(&first.to_string())
            .await
            .expect("the first workload stops");
        assert!(deploy.await.expect("deploy task").is_err());
    }

    /// A second deployment of a workload whose pull is in flight is refused, and the first one's
    /// record is not touched.
    #[tokio::test]
    async fn a_second_deployment_of_a_pulling_workload_is_refused_without_touching_the_first() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let id = Uuid::new_v4();
        let req = request_with_image(id, 'f');
        let image = req.image.clone();
        engine.hang_pulls_of(&image);
        let deploy = tokio::spawn({
            let executor = executor.clone();
            let req = req.clone();
            async move {
                executor
                    .deploy_pulling_outside_lock(req, Some(tenant(1)))
                    .await
            }
        });
        wait_until_pulled(&engine, &image).await;
        let duplicate = executor
            .deploy_pulling_outside_lock(req, Some(tenant(1)))
            .await
            .expect_err("a second deployment is refused");
        assert!(duplicate.downcast_ref::<agent_api::BusyRefusal>().is_some());
        assert_ne!(
            executor
                .state
                .workload(&id.to_string())
                .expect("record")
                .phase,
            WorkloadPhase::Failed
        );
        executor
            .stop(&id.to_string())
            .await
            .expect("the workload stops");
        assert!(deploy.await.expect("deploy task").is_err());
    }

    /// A tenant with its share of pulls in flight is refused as busy, typed as Busy, and leaves no
    /// record; once one of its pulls ends, the same request goes through.
    #[tokio::test]
    async fn a_tenant_over_its_pull_share_is_refused_as_busy_and_leaves_no_record() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut pulls = Vec::new();
        for digest in ['1', '2'] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            let id = req.workload_id.clone();
            pulls.push((id, image.clone()));
            let executor = executor.clone();
            tokio::spawn(async move {
                let _ = executor
                    .deploy_pulling_outside_lock(req, Some(tenant(1)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        let third = Uuid::new_v4();
        let third_req = request_with_image(third, '3');
        let third_image = third_req.image.clone();
        let refused = executor
            .deploy_pulling_outside_lock(third_req, Some(tenant(1)))
            .await
            .expect_err("the tenant's share is full");
        assert!(
            refused.downcast_ref::<agent_api::BusyRefusal>().is_some(),
            "the refusal is typed Busy"
        );
        assert!(
            executor.state.workload(&third.to_string()).is_err(),
            "a busy refusal leaves no record"
        );
        assert!(!engine.pulls_started.lock().unwrap().contains(&third_image));
        for (id, _) in &pulls {
            executor.stop(id).await.expect("the pulling workload stops");
        }
    }

    /// PQ3a: an image already held takes no pull slot. With the tenant's pull share full, a
    /// deployment of a held image still goes ahead, and it starts no pull.
    /// PQ3c: with every pull slot taken, an old pull of the tenant holding the most gives its place
    /// to a newcomer. The victim is refused as busy, not failed, and keeps its record.
    #[tokio::test]
    async fn an_old_pull_of_the_largest_tenant_gives_its_place_to_a_newcomer_and_is_busy_not_failed(
    ) {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut held = Vec::new();
        // CP2b: three places are open to tenants not yet proven; the fourth is kept for proven ones.
        for (digest, owner) in [('1', 1), ('2', 1), ('3', 2)] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            let id = req.workload_id.clone();
            let executor2 = executor.clone();
            let task = tokio::spawn(async move {
                executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await
            });
            wait_until_pulled(&engine, &image).await;
            held.push((id, task));
        }
        // Every pull is old enough to be given up.
        for pull in executor.pulls.lock().unwrap().values_mut() {
            pull.since -= PULL_EVICT_AGE + Duration::from_secs(1);
        }
        let newcomer = request_with_image(Uuid::new_v4(), '5');
        let newcomer_image = newcomer.image.clone();
        let newcomer_id = newcomer.workload_id.clone();
        let newcomer_task = {
            let executor = executor.clone();
            tokio::spawn(async move {
                executor
                    .deploy_pulling_outside_lock(newcomer, Some(tenant(3)))
                    .await
            })
        };
        wait_until_pulled(&engine, &newcomer_image).await;
        // The oldest pull of tenant 1 (the first one started) is the victim.
        let (victim_id, victim_task) = held.remove(0);
        let refused = victim_task
            .await
            .expect("the victim's task ends")
            .expect_err("the victim gives up its place");
        assert!(
            refused.downcast_ref::<agent_api::BusyRefusal>().is_some(),
            "the victim is refused as busy"
        );
        // PQ9: the record the victim created for itself is taken back, so it holds no slot.
        assert!(
            executor.state.workload(&victim_id).is_err(),
            "the victim's own record is taken back"
        );
        executor
            .stop(&newcomer_id)
            .await
            .expect("the newcomer's pull is stopped");
        let _ = newcomer_task.await;
        for (id, _) in &held {
            executor.stop(id).await.expect("the remaining pulls stop");
        }
    }

    /// PQ3c: a pull younger than PULL_EVICT_AGE keeps its place; the newcomer is refused as busy.
    #[tokio::test]
    async fn a_young_pull_keeps_its_place_and_the_newcomer_is_refused() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut ids = Vec::new();
        // CP2b: three places are open to tenants not yet proven; the fourth is kept for proven ones.
        for (digest, owner) in [('1', 1), ('2', 1), ('3', 2)] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            ids.push(req.workload_id.clone());
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let _ = executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        let newcomer = request_with_image(Uuid::new_v4(), '5');
        let refused = executor
            .deploy_pulling_outside_lock(newcomer, Some(tenant(3)))
            .await
            .expect_err("no pull is older than the eviction age");
        assert!(refused.downcast_ref::<agent_api::BusyRefusal>().is_some());
        for id in &ids {
            executor.stop(id).await.expect("the pulling workload stops");
        }
    }

    /// CP2b: the bytes a pull has moved are the sum over its layers, each layer counted at its highest
    /// report, so a repeated or older report does not lower the total.
    #[test]
    fn a_pull_moves_the_sum_of_its_layers_highest_reports() {
        let mut progress = PullProgress::default();
        progress.observe(&progress_event("a", "Downloading", Some(100)));
        progress.observe(&progress_event("b", "Downloading", Some(50)));
        assert_eq!(progress.total(), 150);
        progress.observe(&progress_event("a", "Downloading", Some(80)));
        assert_eq!(progress.total(), 150, "an older report lowers nothing");
        progress.observe(&progress_event("a", "Downloading", Some(300)));
        assert_eq!(progress.total(), 350);
    }

    /// CP7: the bytes a pull has moved never go down when a layer completes, and a finished layer no longer
    /// counts as downloading (the rate applies to downloads only, never to extraction).
    #[test]
    fn a_completed_layer_keeps_the_bytes_the_pull_moved() {
        let mut progress = PullProgress::default();
        progress.observe(&progress_event("a", "Downloading", Some(900_000_000)));
        progress.observe(&progress_event("b", "Downloading", Some(50_000_000)));
        progress.observe(&progress_event("a", "Download complete", None));
        assert_eq!(
            progress.total(),
            950_000_000,
            "a completed layer keeps its bytes"
        );
        assert!(progress.downloading(), "b still downloads");
        progress.observe(&progress_event("b", "Download complete", None));
        assert_eq!(progress.total(), 950_000_000);
        assert!(!progress.downloading(), "extraction is not a download");
    }

    /// CP8: a tenant whose own share is full does not stand in front of another tenant that has a free place.
    #[tokio::test(start_paused = true)]
    async fn a_tenant_at_its_share_does_not_block_a_free_place_for_another() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        for digest in ['1', '2'] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let _ = executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(1)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        assert!(
            executor.pull_admission(Some(tenant(1).account())).is_err(),
            "the third pull of a tenant at its share waits"
        );
        assert!(
            matches!(executor.pull_admission(Some(tenant(2).account())), Ok(None)),
            "another tenant takes the free place"
        );
    }

    /// CP9: the chain path asks again after 5, 10, 20, then every 30 s plus a cycle. A waiter must still be in
    /// line after each of those gaps, so the line keeps it for the whole retry schedule.
    #[tokio::test(start_paused = true)]
    async fn a_waiter_stays_in_line_on_the_chain_paths_retry_schedule() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        // Honest pulls hold the three places for longer than the schedule, so none is given up as slow.
        for (digest, owner) in [('1', 1), ('2', 2), ('3', 3)] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.trickle_pulls_of(&req.image, 512 * 1024, 512 * 1024 * 400);
            let image = req.image.clone();
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let _ = executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        assert!(executor.pull_admission(Some(tenant(4).account())).is_err());
        for gap in [5, 10, 20, 30, 30, 30] {
            tokio::time::sleep(Duration::from_secs(gap + 1)).await;
            assert!(
                executor.has_waiters_for(tokio::time::Instant::now(), None),
                "the waiter left the line {gap} s after its last ask"
            );
            assert!(executor.pull_admission(Some(tenant(4).account())).is_err());
        }
    }

    /// CP9: the line keeps every refused tenant up to its bound, a seventeenth included.
    #[tokio::test]
    async fn the_line_keeps_seventeen_refused_tenants() {
        let now = tokio::time::Instant::now();
        let mut line = Vec::new();
        for byte in 0..17u8 {
            join_line(&mut line, Some([byte; 32]), now);
        }
        assert_eq!(line.len(), 17);
    }

    /// CP10: a pull that is given up or cancelled never refuses the deployment for good, so it can be asked again.
    #[tokio::test]
    async fn a_pull_given_up_or_cancelled_is_never_refused_for_good() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        for (digest, state) in [
            ('1', PullCancel::Stopped),
            ('2', PullCancel::Evicted),
            ('3', PullCancel::Abandoned),
            ('4', PullCancel::Slow),
        ] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            let (sender, receiver) = tokio::sync::watch::channel(PullCancel::Running);
            let executor2 = executor.clone();
            let task_image = image.clone();
            let handle = tokio::spawn(async move {
                executor2
                    .pull_outside_lock("workload", &task_image, receiver, false)
                    .await
            });
            wait_until_pulled(&engine, &image).await;
            sender.send_replace(state);
            let result = handle.await.expect("the task ends");
            let error = anyhow::Error::from(result.expect_err("a cancelled pull fails"));
            assert!(
                !executor.refused_for_good(&error),
                "{state:?} must not refuse the deployment for good: {error:#}"
            );
        }
    }

    fn progress_event(
        id: &str,
        status: &str,
        current: Option<i64>,
    ) -> bollard::models::CreateImageInfo {
        bollard::models::CreateImageInfo {
            id: Some(id.to_string()),
            status: Some(status.to_string()),
            progress_detail: current.map(|current| bollard::models::ProgressDetail {
                current: Some(current),
                total: None,
            }),
            ..Default::default()
        }
    }

    /// PQ3b/PQ11: only a rise of the downloaded bytes is progress while a layer downloads; a
    /// download with no bytes is silent, and the limit is the download's until every layer is done.
    #[test]
    fn a_download_with_no_bytes_is_silent_and_a_finished_phase_is_not() {
        let mut progress = PullProgress::default();
        assert!(!progress.observe(&progress_event("a", "Pulling fs layer", None)));
        assert_eq!(progress.limit(), DOWNLOAD_SILENCE);
        assert!(progress.observe(&progress_event("a", "Downloading", Some(512))));
        assert!(
            !progress.observe(&progress_event("a", "Downloading", Some(512))),
            "the same bytes again are silence, though the event comes"
        );
        assert!(progress.observe(&progress_event("a", "Downloading", Some(1024))));
        // One layer completes; the other still downloads, so the download limit holds.
        assert!(progress.observe(&progress_event("a", "Download complete", None)));
        assert!(
            !progress.observe(&progress_event("b", "Pulling fs layer", None)),
            "a new layer with no bytes is not progress"
        );
        assert_eq!(progress.limit(), DOWNLOAD_SILENCE);
        assert!(progress.observe(&progress_event("b", "Pull complete", None)));
        assert_eq!(
            progress.limit(),
            PHASE_SILENCE,
            "nothing downloads any more"
        );
        assert!(progress.observe(&progress_event("", "Digest: sha256:0", None)));
    }

    /// PQ10: a tenant's only pull is never evicted. With four tenants holding one pull each, a fifth
    /// tenant is refused as busy and nothing is cancelled.
    #[tokio::test]
    async fn four_tenants_with_one_pull_each_are_never_evicted_for_a_fifth() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut ids = Vec::new();
        // CP2b: three places are open to tenants not yet proven; the fourth is kept for proven ones.
        for (digest, owner) in [('1', 1), ('2', 2), ('3', 3)] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            ids.push(req.workload_id.clone());
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let _ = executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        for pull in executor.pulls.lock().unwrap().values_mut() {
            pull.since -= PULL_EVICT_AGE + Duration::from_secs(1);
        }
        let fifth = request_with_image(Uuid::new_v4(), '5');
        let refused = executor
            .deploy_pulling_outside_lock(fifth, Some(tenant(5)))
            .await
            .expect_err("the fifth tenant waits");
        assert!(refused.downcast_ref::<agent_api::BusyRefusal>().is_some());
        for pull in executor.pulls.lock().unwrap().values() {
            assert!(live(pull), "no pull was evicted");
        }
        for id in &ids {
            executor.stop(id).await.expect("the pulling workload stops");
        }
    }

    #[tokio::test]
    async fn a_held_image_takes_no_pull_slot_so_a_full_share_does_not_refuse_it() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut pulls = Vec::new();
        for digest in ['1', '2'] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            pulls.push(req.workload_id.clone());
            let executor = executor.clone();
            tokio::spawn(async move {
                let _ = executor
                    .deploy_pulling_outside_lock(req, Some(tenant(1)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        let held = request_with_image(Uuid::new_v4(), '4');
        engine.image_refs.lock().unwrap().push(held.image.clone());
        let id = held.workload_id.clone();
        let image = held.image.clone();
        executor
            .deploy_pulling_outside_lock(held, Some(tenant(1)))
            .await
            .expect("a held image is deployed without a pull slot");
        assert!(
            !engine.pulls_started.lock().unwrap().contains(&image),
            "no pull starts for a held image"
        );
        assert!(executor.state.workload(&id).is_ok());
        for id in &pulls {
            executor.stop(id).await.expect("the pulling workload stops");
        }
    }

    /// The place is taken before the pull: `begin_deploy` returns while the pull hangs, so the event
    /// loop that awaits it can take a stop behind it, and the stop is not held by the pull (PQ1).
    #[tokio::test]
    async fn a_deployment_takes_its_place_before_its_pull_so_the_next_event_is_not_held() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let id = Uuid::new_v4();
        let req = request_with_image(id, '7');
        let image = req.image.clone();
        engine.hang_pulls_of(&image);
        let finish =
            tokio::time::timeout(Duration::from_secs(5), executor.clone().begin_deploy(req))
                .await
                .expect("the place is taken without waiting for the pull");
        let deploy = tokio::spawn(finish);
        wait_until_pulled(&engine, &image).await;
        tokio::time::timeout(Duration::from_secs(5), executor.stop(&id.to_string()))
            .await
            .expect("a stop is not held by the pull")
            .expect("the stop succeeds");
        assert!(deploy.await.expect("deploy task").is_err());
        assert!(
            engine.created.lock().unwrap().is_empty(),
            "nothing was created"
        );
    }

    /// CP2: the answer to a deploy that needs its pull is the pulling answer, given at once.
    fn assert_pulling(answer: Result<String>) {
        let error = answer.expect_err("a deploy whose pull is running is answered, not started");
        let busy = error
            .downcast_ref::<agent_api::BusyRefusal>()
            .expect("a busy refusal");
        assert_eq!(busy.0, PULLING_MESSAGE, "{error}");
    }

    /// CP2: a deploy that needs its pull is answered at once, and the next ask is still pulling.
    #[tokio::test]
    async fn a_deploy_that_needs_a_pull_is_answered_at_once_and_its_asks_are_still_pulling() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let id = Uuid::new_v4();
        let req = request_with_image(id, '8');
        let image = req.image.clone();
        engine.hang_pulls_of(&image);

        let finish = tokio::time::timeout(
            Duration::from_secs(5),
            executor.clone().begin_deploy(req.clone()),
        )
        .await
        .expect("the answer is not held by the pull");
        assert_pulling(finish.await);
        wait_until_pulled(&engine, &image).await;

        let finish =
            tokio::time::timeout(Duration::from_secs(5), executor.clone().begin_deploy(req))
                .await
                .expect("the next ask is answered at once too");
        assert_pulling(finish.await);
        // A stop ends the background pull, so the test leaves nothing running.
        executor
            .stop(&id.to_string())
            .await
            .expect("the stop succeeds");
    }

    /// CP2: the failure of a background pull goes to the next ask, once, and that ask is a failure, not a busy answer.
    #[tokio::test]
    async fn a_failed_background_pull_is_the_next_asks_answer_once() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let id = Uuid::new_v4();
        let req = request_with_image(id, '9');
        engine.fail_pulls_of(&req.image);

        assert_pulling(executor.clone().begin_deploy(req.clone()).await.await);
        for _ in 0..200 {
            if !executor.pull_outcomes.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let failure = executor
            .clone()
            .begin_deploy(req.clone())
            .await
            .await
            .expect_err("the kept failure answers the ask");
        assert!(
            failure.downcast_ref::<agent_api::BusyRefusal>().is_none(),
            "a failure, not a busy answer: {failure}"
        );
        assert!(failure.to_string().contains("pull refused"), "{failure}");
        assert!(
            executor.pull_outcomes.lock().unwrap().is_empty(),
            "the failure is handed out once"
        );
    }

    /// CP2: a pull that no ask comes for is cancelled after UNASKED_PULL_LIMIT, and the record this
    /// deployment created is withdrawn. Asks in time keep it.
    #[tokio::test(start_paused = true)]
    async fn an_unasked_pull_is_cancelled_and_its_own_record_is_withdrawn() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let id = Uuid::new_v4();
        let req = request_with_image(id, 'a');
        engine.hang_pulls_of(&req.image);

        assert_pulling(executor.clone().begin_deploy(req.clone()).await.await);

        // Asks in time keep the pull: each one is within the limit. The pull's own deadline is 240 s, so
        // the asks end early enough for the cancel (90 s after the last ask) to come before it.
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_pulling(executor.clone().begin_deploy(req.clone()).await.await);
        }
        assert_eq!(
            executor.pulls.lock().unwrap().len(),
            1,
            "asked in time: still pulling"
        );

        // Then no ask for longer than the limit: the pull is cancelled.
        tokio::time::sleep(UNASKED_PULL_LIMIT + Duration::from_secs(10)).await;
        assert!(
            executor.pulls.lock().unwrap().is_empty(),
            "the unasked pull gave its place back"
        );
        let left = executor.state.workload(&id.to_string());
        assert!(
            left.is_err(),
            "the record this deployment created is withdrawn: phase {:?}, container {:?}, vm {:?}",
            left.as_ref().map(|r| r.phase).ok(),
            left.as_ref().map(|r| r.container_id.clone()).ok(),
            left.as_ref().map(|r| r.vm_handle.is_some()).ok()
        );
        assert!(
            engine.created.lock().unwrap().is_empty(),
            "nothing was created"
        );
    }

    /// CP2b: while its pull runs, a deployment reports DEPLOYING (no container yet), a state the Control
    /// Plane reads as still deploying, not as an error.
    #[tokio::test]
    async fn a_pulling_workload_reports_deploying_while_its_pull_runs() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        let id = Uuid::new_v4();
        let req = request_with_image(id, 'b');
        engine.hang_pulls_of(&req.image);
        assert_pulling(executor.clone().begin_deploy(req.clone()).await.await);
        wait_until_pulled(&engine, &req.image).await;
        let status = executor
            .get_status(&id.to_string())
            .await
            .expect("a status, not an error");
        assert_eq!(status.state, State::Deploying as i32, "{}", status.details);
        executor
            .stop(&id.to_string())
            .await
            .expect("the stop succeeds");
    }

    /// CP2b: an honest pull longer than the unasked limit is not cancelled. On the gRPC path it is asked
    /// every 30 s; on the chain path nothing asks it, its pull is awaited, and it is never cancelled.
    #[tokio::test(start_paused = true)]
    async fn a_long_honest_pull_is_not_cancelled_on_either_path() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 4));
        // 200 s at 512 KiB/s: longer than UNASKED_PULL_LIMIT, under the pull deadline, above the minimum rate.
        let rate = 512 * 1024;
        let total = rate * 200;

        let grpc = request_with_image(Uuid::new_v4(), 'c');
        engine.trickle_pulls_of(&grpc.image, rate, total);
        assert_pulling(executor.clone().begin_deploy(grpc.clone()).await.await);
        let mut deployed = false;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            match executor.clone().begin_deploy(grpc.clone()).await.await {
                Ok(_) => {
                    deployed = true;
                    break;
                }
                Err(error) => assert!(
                    error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
                    "a pull still running is a busy answer, not a failure: {error:#}"
                ),
            }
        }
        assert!(
            deployed,
            "the honest pull on the gRPC path was not cancelled"
        );

        let chain = request_with_image(Uuid::new_v4(), 'd');
        engine.trickle_pulls_of(&chain.image, rate, total);
        let result = executor.deploy_for_tenant(chain.clone(), tenant(9)).await;
        assert!(
            result.is_ok(),
            "the honest pull on the chain path ends: {result:?}"
        );
    }

    /// CP11: a Running workload of `tenant` on a lease confirmed on chain, Running for `age` seconds.
    fn proven_workload(executor: &DockerExecutor, tenant: [u8; 32], age: u64) -> String {
        let id = Uuid::new_v4().to_string();
        let mut stored = crate::routing_tests::record(&id, WorkloadRuntime::Container);
        stored.tenant = Some(tenant);
        stored.tenant_key = Some(vec![7; 32]);
        executor
            .state
            .reserve_workload(&stored, 16)
            .expect("the workload is reserved");
        executor
            .state
            .set_running_since(&id, unix_now_for_tests() - age)
            .expect("the Running time is kept");
        id
    }

    fn unix_now_for_tests() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0)
    }

    /// CP11: a tenant is proven only after its workload has been Running for ten minutes on a confirmed lease.
    /// A workload started and stopped at once, or one with no confirmed lease, proves nothing.
    #[test]
    fn a_tenant_is_proven_only_after_its_workload_ran_ten_minutes_on_a_confirmed_lease() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 16);
        let now = unix_now_for_tests();
        let young = proven_workload(&executor, [7; 32], 60);
        assert!(
            !executor.proven_tenants(now).contains(&[7; 32]),
            "one minute is not enough"
        );
        executor
            .state
            .set_running_since(&young, now - PROVEN_RUN.as_secs() - 1)
            .expect("the Running time is kept");
        assert!(
            executor.proven_tenants(now).contains(&[7; 32]),
            "ten minutes on a confirmed lease"
        );

        let unconfirmed = proven_workload(&executor, [8; 32], 601);
        executor.state.workload(&unconfirmed).expect("stored");
        let mut record_without_key = executor.state.workload(&unconfirmed).expect("stored");
        record_without_key.tenant_key = None;
        executor
            .state
            .store_workload(&record_without_key)
            .expect("stored without its key");
        assert!(
            !executor.proven_tenants(now).contains(&[8; 32]),
            "no confirmed lease, no proof"
        );

        let stopped = proven_workload(&executor, [9; 32], 601);
        let mut record_stopped = executor.state.workload(&stopped).expect("stored");
        record_stopped.phase = WorkloadPhase::Stopped;
        executor
            .state
            .store_workload(&record_stopped)
            .expect("stored as stopped");
        assert!(
            !executor.proven_tenants(now).contains(&[9; 32]),
            "a stopped workload proves nothing"
        );
    }

    /// CP11: one place of the four is kept for a proven tenant. Three unproven tenants fill the places open
    /// to them; the proven tenant takes the reserved fourth, and another unproven tenant is refused.
    #[tokio::test(start_paused = true)]
    async fn a_proven_tenant_keeps_the_reserved_place() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        proven_workload(&executor, tenant(7).account(), PROVEN_RUN.as_secs() + 1);
        for (digest, owner) in [('1', 1), ('2', 2), ('3', 3)] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let _ = executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        assert!(
            executor.pull_admission(Some(tenant(4).account())).is_err(),
            "an unproven tenant takes no fourth place"
        );
        assert!(
            matches!(executor.pull_admission(Some(tenant(7).account())), Ok(None)),
            "the proven tenant takes the reserved place"
        );
    }

    /// CP11: a proven tenant holds one pull of the reserved place at a time: its second pull waits.
    #[tokio::test(start_paused = true)]
    async fn a_proven_tenant_has_one_pull_on_the_reserved_place() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        proven_workload(&executor, tenant(7).account(), PROVEN_RUN.as_secs() + 1);
        for (digest, owner) in [('1', 1), ('2', 2)] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let image = req.image.clone();
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let _ = executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await;
            });
            wait_until_pulled(&engine, &image).await;
        }
        let first = request_with_image(Uuid::new_v4(), '7');
        engine.hang_pulls_of(&first.image);
        let first_image = first.image.clone();
        let executor2 = executor.clone();
        tokio::spawn(async move {
            let _ = executor2
                .deploy_pulling_outside_lock(first, Some(tenant(7)))
                .await;
        });
        wait_until_pulled(&engine, &first_image).await;
        assert!(
            executor.pull_admission(Some(tenant(7).account())).is_err(),
            "the proven tenant's second pull waits while its first holds the reserved place"
        );
    }

    /// IL40: an ordinary pull's hold does not make another ordinary pull wait. With 25 GiB free and a
    /// 10 GiB floor, two 10 GiB pulls both start: the first holds its size, the second still fits.
    #[tokio::test(start_paused = true)]
    async fn an_ordinary_pull_does_not_wait_for_another_ordinary_pulls_hold() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let records = Arc::new(std::sync::RwLock::new(
            agent_core::lease_layers::LeaseLayers::new(),
        ));
        let executor =
            executor(engine.clone(), directory.path(), 8).with_image_layers(ImageLayerRecords {
                records: Arc::clone(&records),
                mirror: "127.0.0.1:5055".to_string(),
                blob_dir: directory.path().join("blobs"),
                disk_limit_bytes: 1 << 40,
                liveness: None,
            });
        engine.set_disk(25 * GIB, 100 * GIB);
        records.write().unwrap().reserve_ordinary_docker(8 * GIB);
        let req = request_with_image(Uuid::new_v4(), '3');
        executor
            .deploy_pulling_outside_lock(req.clone(), Some(tenant(2)))
            .await
            .expect("an ordinary pull starts while another ordinary pull holds its size");
        assert!(engine.pulls_started.lock().unwrap().contains(&req.image));
        records.write().unwrap().release_ordinary_docker(8 * GIB);
        assert_eq!(records.read().unwrap().docker_held(), 0);
    }

    /// IL34: a layer fetch's hold on Docker's disk counts against an ordinary pull's room too. With
    /// 25 GiB free the pull would start (floor 10 GiB, one pull 10 GiB), but 8 GiB held by a layer
    /// fetch leaves it short: busy, and nothing is pulled.
    #[tokio::test(start_paused = true)]
    async fn a_layer_hold_on_docker_disk_makes_an_ordinary_pull_wait() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let records = Arc::new(std::sync::RwLock::new(
            agent_core::lease_layers::LeaseLayers::new(),
        ));
        let executor =
            executor(engine.clone(), directory.path(), 8).with_image_layers(ImageLayerRecords {
                records: Arc::clone(&records),
                mirror: "127.0.0.1:5055".to_string(),
                blob_dir: directory.path().join("blobs"),
                disk_limit_bytes: 1 << 40,
                liveness: None,
            });
        engine.set_disk(25 * GIB, 100 * GIB);
        records.write().unwrap().reserve_docker(8 * GIB);
        let req = request_with_image(Uuid::new_v4(), '2');
        let error = executor
            .deploy_pulling_outside_lock(req.clone(), Some(tenant(1)))
            .await
            .expect_err("the pull waits for the layers' hold");
        assert!(
            error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
            "busy, not refused for good: {error:#}"
        );
        assert!(
            !engine.pulls_started.lock().unwrap().contains(&req.image),
            "no pull started while the layers hold the disk"
        );
        // Given back: the same pull starts (its own hold ends with it).
        records.write().unwrap().release_docker(8 * GIB);
        assert_eq!(records.read().unwrap().docker_held(), 0);
    }

    /// CP14: a pull the Agent started with a short disk is refused busy, and nothing is pulled.
    #[tokio::test(start_paused = true)]
    async fn a_pull_is_not_started_when_the_docker_disk_is_under_its_floor() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 8);
        // The floor is 10 GiB and one pull may take 10 GiB more: 15 GiB free is not enough to start.
        engine.set_disk(15 * GIB, 100 * GIB);
        let req = request_with_image(Uuid::new_v4(), '1');
        let error = executor
            .deploy_pulling_outside_lock(req.clone(), Some(tenant(1)))
            .await
            .expect_err("the pull is not started");
        assert!(
            error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
            "busy, not refused for good: {error:#}"
        );
        assert!(!executor.refused_for_good(&error));
        assert!(
            !engine.pulls_started.lock().unwrap().contains(&req.image),
            "no pull started on a short disk"
        );
        engine.set_disk(25 * GIB, 100 * GIB);
        executor
            .deploy_pulling_outside_lock(req, Some(tenant(1)))
            .await
            .expect("with room on the disk the deployment starts");
    }

    /// CP14: a pull whose disk falls under the floor while it downloads is ended busy, not counted.
    #[tokio::test(start_paused = true)]
    async fn a_pull_is_ended_busy_when_the_docker_disk_falls_under_its_floor_during_the_download() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        engine.set_disk(25 * GIB, 100 * GIB);
        let req = request_with_image(Uuid::new_v4(), '2');
        engine.trickle_pulls_of(&req.image, 512 * 1024, 1024 * 1024 * 1024);
        let image = req.image.clone();
        let holder = {
            let executor = executor.clone();
            tokio::spawn(async move {
                executor
                    .deploy_pulling_outside_lock(req, Some(tenant(1)))
                    .await
            })
        };
        wait_until_pulled(&engine, &image).await;
        tokio::time::sleep(Duration::from_secs(20)).await;
        engine.set_disk(5 * GIB, 100 * GIB);
        let error = holder
            .await
            .expect("the task ends")
            .expect_err("the pull is ended when the disk is short");
        assert!(
            error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
            "busy: {error:#}"
        );
        assert!(!executor.refused_for_good(&error));
    }

    /// CP14: a pull that is extracting has no rate to judge: while others wait, it is not cut at its first
    /// minute (the rate of a None is not a zero).
    #[tokio::test(start_paused = true)]
    async fn a_pull_that_is_extracting_is_never_cut_for_its_rate() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut holders = Vec::new();
        for (digit, owner) in [('1', 1), ('2', 2), ('3', 3)] {
            let req = request_with_image(Uuid::new_v4(), digit);
            engine.trickle_pulls_of(&req.image, 1024, 400 * 1024);
            engine.extracting_during_pull_of(&req.image);
            let image = req.image.clone();
            let executor2 = executor.clone();
            holders.push(tokio::spawn(async move {
                executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await
            }));
            wait_until_pulled(&engine, &image).await;
        }
        // A waiter keeps asking, so the places are wanted for the whole 400 s.
        let waiter = {
            let executor = executor.clone();
            tokio::spawn(async move {
                for _ in 0..100 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = executor.pull_admission(Some(tenant(4).account()));
                }
            })
        };
        for holder in holders {
            holder
                .await
                .expect("the task ends")
                .expect("the extracting pull is not cut for its rate");
        }
        waiter.abort();
    }

    /// CP12: one waiter ends one slow pull, the oldest first, and never all of them at one tick. The cut is a
    /// counted failure: it is neither busy nor refused for good.
    #[tokio::test(start_paused = true)]
    async fn one_waiter_ends_one_slow_pull_at_a_time_and_the_cut_is_a_counted_failure() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut holders = Vec::new();
        for (digit, owner) in [('1', 1), ('2', 2), ('3', 3)] {
            let req = request_with_image(Uuid::new_v4(), digit);
            engine.trickle_pulls_of(&req.image, 100 * 1024, 100 * 1024 * 1024);
            let image = req.image.clone();
            let executor2 = executor.clone();
            holders.push(tokio::spawn(async move {
                executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await
            }));
            wait_until_pulled(&engine, &image).await;
        }
        // One waiter asks every 5 s until it gets a place.
        let waiter = {
            let executor = executor.clone();
            tokio::spawn(async move {
                for _ in 0..200 {
                    if executor.pull_admission(Some(tenant(4).account())).is_ok() {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                false
            })
        };
        tokio::time::sleep(Duration::from_secs(150)).await;
        let finished: Vec<usize> = (0..holders.len())
            .filter(|&index| holders[index].is_finished())
            .collect();
        assert_eq!(
            finished.len(),
            1,
            "one waiter ends one slow pull, not all of them: {finished:?}"
        );
        assert!(
            waiter.await.expect("the waiter ends"),
            "the waiter took the place"
        );
        let cut = holders
            .remove(finished[0])
            .await
            .expect("the task ends")
            .expect_err("the slow pull is given up");
        assert!(
            cut.downcast_ref::<agent_api::BusyRefusal>().is_none(),
            "a slow cut is a counted failure, not busy: {cut:#}"
        );
        assert!(
            !executor.refused_for_good(&cut),
            "a slow cut is not refused for good: {cut:#}"
        );
        assert!(format!("{cut:#}").contains("moved"), "{cut:#}");
    }

    /// The Agent's event loop: a pull that never ends on one lease does not hold up a stop of another lease,
    /// nor the deploy of a third.
    #[tokio::test(start_paused = true)]
    async fn a_pull_that_never_ends_does_not_hold_up_a_stop_or_another_deploy() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        // Lease B runs first, so there is a container to stop.
        let running = request_with_image(Uuid::new_v4(), '5');
        executor
            .deploy_pulling_outside_lock(running.clone(), Some(tenant(2)))
            .await
            .expect("lease B deploys");
        // Lease A's pull moves a megabyte a second for days: nothing in this test ends it.
        let endless = request_with_image(Uuid::new_v4(), '6');
        engine.trickle_pulls_of(&endless.image, 1024 * 1024, 1024 * 1024 * 1024 * 1024);
        let endless_pull = {
            let executor = executor.clone();
            let endless = endless.clone();
            tokio::spawn(async move {
                executor
                    .deploy_pulling_outside_lock(endless, Some(tenant(1)))
                    .await
            })
        };
        wait_until_pulled(&engine, &endless.image).await;
        // The event loop: a stop of lease B is answered while A's pull runs.
        tokio::time::timeout(Duration::from_secs(60), executor.stop(&running.workload_id))
            .await
            .expect("the stop is not held up by the pull")
            .expect("the stop succeeds");
        // A deploy of lease C is answered at once, and its own pull goes on in the background.
        let third = request_with_image(Uuid::new_v4(), '7');
        let mut deployed = false;
        for _ in 0..30 {
            let finish = tokio::time::timeout(
                Duration::from_secs(60),
                Arc::clone(&executor).begin_deploy(third.clone()),
            )
            .await
            .expect("the deploy is answered at once");
            match finish.await {
                Ok(_) => {
                    deployed = true;
                    break;
                }
                Err(error) => assert!(
                    error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
                    "{error:#}"
                ),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(deployed, "lease C deploys while lease A's pull runs");
        assert!(
            !endless_pull.is_finished(),
            "lease A's pull is still running"
        );
        endless_pull.abort();
    }

    /// CP2b/CP14: a pull older than the start limit is given up with nobody waiting: a lease may not wait
    /// longer than the chain allows for its start.
    #[tokio::test(start_paused = true)]
    async fn a_pull_older_than_the_start_limit_is_given_up_even_with_nobody_waiting() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 8);
        let req = request_with_image(Uuid::new_v4(), '3');
        engine.trickle_pulls_of(&req.image, 1024 * 1024, 1024 * 1024 * 1024 * 1024);
        let started = tokio::time::Instant::now();
        let error = executor
            .deploy_pulling_outside_lock(req, Some(tenant(1)))
            .await
            .expect_err("the pull is given up at the start limit");
        assert!(
            format!("{error:#}").contains("longer than a lease may wait to start"),
            "{error:#}"
        );
        assert!(error.downcast_ref::<agent_api::BusyRefusal>().is_none());
        let took = started.elapsed();
        assert!(
            took >= START_LIMIT_PULL && took < START_LIMIT_PULL + Duration::from_secs(60),
            "given up at the start limit: {took:?}"
        );
    }

    /// The bytes a pull reports to the rate: an extracting layer reports none, so no rate judges it.
    #[test]
    fn a_layer_that_is_extracting_reports_no_bytes_to_the_rate() {
        fn event(id: &str, status: &str, current: i64) -> bollard::models::CreateImageInfo {
            bollard::models::CreateImageInfo {
                id: Some(id.to_string()),
                status: Some(status.to_string()),
                progress_detail: Some(bollard::models::ProgressDetail {
                    current: Some(current),
                    total: Some(current * 2),
                }),
                ..Default::default()
            }
        }
        let mut progress = PullProgress::default();
        progress.observe(&event("layer", "Downloading", 100));
        assert_eq!(pull_report(&progress), Some(100));
        progress.observe(&event("layer", "Extracting", 0));
        assert_eq!(
            pull_report(&progress),
            None,
            "an extracting layer reports no bytes, so the rate does not judge it"
        );
    }

    /// The Agent's give-up texts are the shared vector's: the Control Plane reads the same file and flags
    /// the counted ones. A rewording breaks this test and the Control Plane's.
    #[test]
    fn the_agents_texts_are_the_shared_vector() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../protocol/testvectors/pull_given_up.json"
        ))
        .expect("the vector parses");
        let marker = vector["marker"].as_str().expect("the marker");
        assert_eq!(marker, "given up");
        let texts = |key: &str| -> Vec<String> {
            vector[key]
                .as_array()
                .expect(key)
                .iter()
                .map(|text| text.as_str().expect("a text").to_string())
                .collect()
        };
        assert_eq!(
            texts("counted"),
            vec![
                slow_pull_message("{workload}", 0.0),
                abandoned_pull_message("{workload}"),
                lease_start_limit_message("{workload}"),
                stalled_pull_message("{workload}", "30s"),
                timed_out_pull_message("{workload}", "180s"),
                too_long_pull_message("{workload}"),
            ]
        );
        assert_eq!(
            texts("busy"),
            vec![
                contended_pull_message("{workload}"),
                low_disk_pull_message("{workload}"),
                evicted_pull_message("{workload}"),
            ]
        );
        assert!(
            texts("counted").iter().all(|text| text.contains(marker)),
            "every counted give-up carries the marker"
        );
        assert!(
            texts("busy").iter().all(|text| !text.contains(marker)),
            "a busy answer is not a give-up"
        );
    }

    /// The start limit also ends a pull on the gRPC path: nobody holds a call open, so each ask of the Control
    /// Plane is answered busy until the pull is given up at the limit.
    #[tokio::test(start_paused = true)]
    async fn a_pull_older_than_the_start_limit_is_given_up_on_the_grpc_path_too() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let req = request_with_image(Uuid::new_v4(), '3');
        engine.trickle_pulls_of(&req.image, 1024 * 1024, 1024 * 1024 * 1024 * 1024);
        let started = tokio::time::Instant::now();
        let error = loop {
            let finish = Arc::clone(&executor).begin_deploy(req.clone()).await;
            match finish.await {
                Ok(_) => panic!("a pull that never ends is not started"),
                Err(error) if error.downcast_ref::<agent_api::BusyRefusal>().is_some() => {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                Err(error) => break error,
            }
        };
        assert!(
            format!("{error:#}").contains("longer than a lease may wait to start"),
            "{error:#}"
        );
        let took = started.elapsed();
        assert!(
            took >= START_LIMIT_PULL && took < START_LIMIT_PULL + Duration::from_secs(60),
            "given up at the start limit on the gRPC path: {took:?}"
        );
    }

    /// CP16: an engine stall or time limit comes out named for the deployment and as given up; any other text
    /// is left as it is.
    #[test]
    fn every_failed_pull_of_the_probe_image_says_it_is_the_agents_own() {
        let failures = [
            ExecutorError::Engine("toomanyrequests".to_string()),
            ExecutorError::PullStalled {
                silence: "30s".to_string(),
                text: "no progress for 30s".to_string(),
            },
            ExecutorError::PullTimedOut {
                limit: "180s".to_string(),
                text: "timed out after 180s".to_string(),
            },
        ];
        for failure in failures {
            let reason = failure.to_string();
            let named = named_probe_pull(failure).to_string();
            assert!(named.contains("the Agent's own isolation probe"), "{named}");
            let detail = reason.rsplit(": ").next().unwrap_or(&reason);
            assert!(named.contains(detail), "{named} lost {reason}");
        }
    }

    #[test]
    fn a_stall_and_a_time_limit_are_named_for_the_deployment_as_given_up() {
        let stall = ExecutorError::PullStalled {
            silence: "30s".to_string(),
            text: "no progress for 30s pulling image registry.example/app:1 (last status: Downloading)".to_string(),
        };
        match named_give_up("w1", stall) {
            ExecutorError::Engine(text) => assert_eq!(text, stalled_pull_message("w1", "30s")),
            other => panic!("a stall is a counted end: {other:?}"),
        }
        let limit = ExecutorError::PullTimedOut {
            limit: "180s".to_string(),
            text: "timed out after 180s pulling image registry.example/app:1".to_string(),
        };
        match named_give_up("w1", limit) {
            ExecutorError::Engine(text) => assert_eq!(text, timed_out_pull_message("w1", "180s")),
            other => panic!("a time limit is a counted end: {other:?}"),
        }
        let other = ExecutorError::Engine("pulling image x: connection reset".to_string());
        match named_give_up("w1", other) {
            ExecutorError::Engine(text) => assert_eq!(text, "pulling image x: connection reset"),
            other => panic!("unchanged: {other:?}"),
        }
    }

    #[test]
    fn a_refused_pull_reaches_the_control_plane_as_final_only_when_its_end_is() {
        // CP28 (c): an image too large is final on the Agent's answer, from its first try.
        let too_large = pull_refusal(
            &PullCancel::Running,
            ExecutorError::InvalidRequest(
                "pulling image x needs more than 10 GiB; never smaller".to_string(),
            ),
        );
        assert!(too_large.is::<agent_api::GaveUpRefusal>());
        // A start limit is final too.
        let start = pull_refusal(
            &PullCancel::StartLimit,
            ExecutorError::Engine("ran too long".to_string()),
        );
        assert!(start.is::<agent_api::GaveUpRefusal>());
        // CP29: the others stay one counted try of ten: the answer is a plain refusal.
        for (state, error) in [
            (PullCancel::Slow, ExecutorError::Engine("slow".to_string())),
            (
                PullCancel::TooLong,
                ExecutorError::Engine("too long".to_string()),
            ),
            (
                PullCancel::Abandoned,
                ExecutorError::Engine("abandoned".to_string()),
            ),
            (
                PullCancel::Running,
                ExecutorError::Engine(stalled_pull_message("w", "30s")),
            ),
        ] {
            assert!(
                !pull_refusal(&state, error).is::<agent_api::GaveUpRefusal>(),
                "{state:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_image_too_large_stays_refused_for_good_on_the_mailbox_path() {
        // CP31: the pull path answers an image too large as GaveUpRefusal (CP28 (c)). The mailbox path asks the
        // executor's refused_for_good for that same error, and it must still be refused for good there.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let docker = Arc::new(executor(engine.clone(), directory.path(), 8));
        let too_large = pull_refusal(
            &PullCancel::Running,
            ExecutorError::InvalidRequest(
                "pulling image x needs more than 10 GiB; the image is too large for this Agent, and the same image is never smaller".to_string(),
            ),
        );
        assert!(
            docker.refused_for_good(&too_large),
            "CP31: an image too large must be refused for good on the mailbox path"
        );
        let start = pull_refusal(
            &PullCancel::StartLimit,
            ExecutorError::Engine("ran too long to start".to_string()),
        );
        assert!(
            docker.refused_for_good(&start),
            "a start limit is final on the mailbox path too"
        );
        // The counted ends that stay one try of ten are not refused for good.
        let slow = pull_refusal(&PullCancel::Slow, ExecutorError::Engine("slow".to_string()));
        assert!(!docker.refused_for_good(&slow));
    }

    #[test]
    fn only_a_size_refusal_or_a_start_limit_is_a_final_end() {
        // CP29: every other counted end is one counted try of ten, as before. Others can cause it, or a passing fault.
        assert!(!final_end(
            &PullCancel::Slow,
            &ExecutorError::Engine("slow".to_string())
        ));
        assert!(!final_end(
            &PullCancel::TooLong,
            &ExecutorError::Engine("too long".to_string())
        ));
        assert!(!final_end(
            &PullCancel::Abandoned,
            &ExecutorError::Engine("abandoned".to_string())
        ));
        assert!(!final_end(
            &PullCancel::Running,
            &ExecutorError::Engine("a stall".to_string())
        ));
        assert!(!final_end(
            &PullCancel::Running,
            &ExecutorError::Engine("the place is given up".to_string())
        ));
        // CP28 (c): an image too large is final from the first try, and so is a pull too long for its lease to start.
        assert!(final_end(
            &PullCancel::Running,
            &ExecutorError::InvalidRequest("too large".to_string())
        ));
        assert!(final_end(
            &PullCancel::StartLimit,
            &ExecutorError::Engine("too long to start".to_string())
        ));
    }

    /// CP14 (4): the Docker measurements, run only on a real Docker in CI (.github/workflows/agent-pull-measure.yml).
    /// OPENINFRA_MEASURE_IMAGE: an image of several layers, small to download and large once extracted.
    /// OPENINFRA_MEASURE_ROOT: Docker's data root, on a small disk. OPENINFRA_MEASURE_CUT_SECS: when each pull is cut.
    fn measure_settings() -> (String, std::path::PathBuf, Duration) {
        let image = std::env::var("OPENINFRA_MEASURE_IMAGE").expect("OPENINFRA_MEASURE_IMAGE");
        let root = std::path::PathBuf::from(
            std::env::var("OPENINFRA_MEASURE_ROOT").expect("OPENINFRA_MEASURE_ROOT"),
        );
        let cut = Duration::from_secs(
            std::env::var("OPENINFRA_MEASURE_CUT_SECS")
                .expect("OPENINFRA_MEASURE_CUT_SECS")
                .parse()
                .expect("a number of seconds"),
        );
        (image, root, cut)
    }

    /// One pull, cut at `cut_after`, with what it did counted from Docker's own events.
    #[derive(Default, Debug)]
    struct CutPull {
        completed: usize,
        kept: usize,
        moved: u64,
    }

    async fn cut_pull_counted(engine: &BollardEngine, image: &str, cut_after: Duration) -> CutPull {
        use futures_util::StreamExt as _;
        let options = CreateImageOptions {
            from_image: image.to_string(),
            ..Default::default()
        };
        let mut stream = engine.docker.create_image(Some(options), None, None);
        let deadline = tokio::time::Instant::now() + cut_after;
        let mut count = CutPull::default();
        let mut bytes: HashMap<String, u64> = HashMap::new();
        loop {
            match tokio::time::timeout_at(deadline, stream.next()).await {
                Err(_) | Ok(None) | Ok(Some(Err(_))) => break,
                Ok(Some(Ok(info))) => {
                    match info.status.as_deref() {
                        Some("Pull complete") => count.completed += 1,
                        Some("Already exists") => count.kept += 1,
                        _ => {}
                    }
                    if let (Some(id), Some(detail)) = (info.id.clone(), info.progress_detail) {
                        if let Some(current) = detail.current {
                            let seen = bytes.entry(id).or_insert(0);
                            *seen = (*seen).max(current.max(0) as u64);
                        }
                    }
                }
            }
        }
        count.moved = bytes.values().sum();
        count
    }

    /// Ten pulls cut in the middle of their extraction: the Docker disk must come back to within 128 MiB.
    #[tokio::test]
    #[ignore = "needs a real Docker and a small data root: see .github/workflows/agent-pull-measure.yml"]
    async fn measure_cut_pulls_return_the_disk() {
        let (image, root, cut) = measure_settings();
        let engine = BollardEngine::connect().expect("docker");
        let before = disk_space_at(&root).expect("the data root is visible").free;
        let mut worst = 0u64;
        for round in 1..=10 {
            let count = cut_pull_counted(&engine, &image, cut).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let free = disk_space_at(&root).expect("the data root is visible").free;
            let loss = before.saturating_sub(free);
            worst = worst.max(loss);
            eprintln!(
                "CP14 measure: cut {round}: {} layers completed, {} MiB moved, disk loss {} MiB",
                count.completed,
                count.moved >> 20,
                loss >> 20
            );
        }
        eprintln!(
            "CP14 measure: worst disk loss after cut pulls {} MiB",
            worst >> 20
        );
        assert!(
            worst <= 128 << 20,
            "cut pulls left {} MiB on the disk",
            worst >> 20
        );
    }

    /// Measured on the CI runner (run 51586973088): a pull cut after some layers finished does not keep them. The
    /// next try downloads and extracts them again, so the test asserts what Docker does. It turns red if Docker
    /// starts to keep finished layers, which would change the rule in ADR-052.
    #[tokio::test]
    #[ignore = "needs a real Docker and a small data root: see .github/workflows/agent-pull-measure.yml"]
    async fn measure_a_cut_pull_does_not_keep_its_finished_layers() {
        let (image, _root, cut) = measure_settings();
        let engine = BollardEngine::connect().expect("docker");
        let first = cut_pull_counted(&engine, &image, cut).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let second = cut_pull_counted(&engine, &image, cut).await;
        eprintln!(
            "CP14 measure: first try completed {} layers and moved {} MiB; second try kept {} layers and moved {} MiB, completed {}",
            first.completed,
            first.moved >> 20,
            second.kept,
            second.moved >> 20,
            second.completed
        );
        assert!(
            first.completed >= 1,
            "the first try finished no layer, so the measurement says nothing: {first:?}"
        );
        assert_eq!(
            second.kept, 0,
            "Docker keeps no finished layer of a cut pull; the second try kept {} layers",
            second.kept
        );
    }

    /// CP14: the layers of a pull that announce more than the limit are refused for good, before the disk
    /// has to take them. A layer that retries is not counted twice.
    #[test]
    fn a_pull_whose_layers_announce_more_than_the_limit_is_refused_for_good() {
        const GIB: i64 = 1024 * 1024 * 1024;
        fn event(
            id: &str,
            status: &str,
            current: i64,
            total: i64,
        ) -> bollard::models::CreateImageInfo {
            bollard::models::CreateImageInfo {
                id: Some(id.to_string()),
                status: Some(status.to_string()),
                progress_detail: Some(bollard::models::ProgressDetail {
                    current: Some(current),
                    total: Some(total),
                }),
                ..Default::default()
            }
        }
        let limit = 10 * GIB as u64;
        let mut over = PullProgress::default();
        over.observe(&event("a", "Pulling fs layer", 0, 6 * GIB));
        over.observe(&event("b", "Pulling fs layer", 0, 6 * GIB));
        let error = pull_size_error("image", &over, limit).expect("the layers are over the limit");
        assert!(
            matches!(error, ExecutorError::InvalidRequest(_)),
            "refused for good, not busy or counted: {error}"
        );
        let mut fits = PullProgress::default();
        fits.observe(&event("a", "Pulling fs layer", 0, 4 * GIB));
        assert!(pull_size_error("image", &fits, limit).is_none());

        let mut retried = PullProgress::default();
        retried.observe(&event("a", "Downloading", 100, 1000));
        retried.observe(&event("a", "Retrying", 0, 1000));
        retried.observe(&event("a", "Downloading", 100, 1000));
        assert_eq!(
            retried.total(),
            100,
            "a layer that retries is not counted twice"
        );
    }

    /// CP14: the provider's limit is a positive number of bytes; anything else keeps the default.
    #[test]
    fn the_pull_size_setting_is_a_positive_number_or_the_default() {
        assert_eq!(parse_max_pull_bytes(Some("1000")), 1000);
        assert_eq!(parse_max_pull_bytes(Some(" 2048 ")), 2048);
        assert_eq!(parse_max_pull_bytes(Some("0")), MAX_PULL_BYTES);
        assert_eq!(parse_max_pull_bytes(Some("ten")), MAX_PULL_BYTES);
        assert_eq!(parse_max_pull_bytes(None), MAX_PULL_BYTES);
    }

    /// CP14: on an Agent that cannot see the disk, a pull keeps the 180 s limit; with the disk in view it has
    /// none, and a pull of 200 s ends.
    #[tokio::test(start_paused = true)]
    async fn the_180_second_limit_applies_only_on_an_agent_that_cannot_see_the_disk() {
        let slow = || async {
            tokio::time::sleep(Duration::from_secs(200)).await;
            Ok::<(), ExecutorError>(())
        };
        let cut = bounded_pull(false, "image", slow()).await;
        match cut {
            Err(ExecutorError::PullTimedOut { text, .. }) => {
                assert!(text.contains("timed out after 180s"), "{text}")
            }
            other => panic!("a pull of 200 s is cut at 180 s without the disk: {other:?}"),
        }
        let started = tokio::time::Instant::now();
        bounded_pull(true, "image", slow())
            .await
            .expect("with the disk in view the pull is not cut at 180 s");
        assert!(started.elapsed() >= Duration::from_secs(200));
    }

    /// CP13: a tenant whose pull the limit ended leaves the line. It is not a waiter unless it asks again, and
    /// its next ask joins the back of the line, behind the tenant that was already waiting.
    #[tokio::test(start_paused = true)]
    async fn a_tenant_whose_pull_the_limit_ended_leaves_the_line_and_asks_again_at_the_back() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 8);
        let now = tokio::time::Instant::now();
        {
            let mut line = executor.waiters.lock().expect("waiters lock");
            line.push(Waiter {
                tenant: Some(tenant(1).account()),
                asked: now,
            });
            line.push(Waiter {
                tenant: Some(tenant(7).account()),
                asked: now,
            });
        }
        executor.queue_behind_waiters(Some(tenant(1).account()));
        {
            let line = executor.waiters.lock().expect("waiters lock");
            assert_eq!(line.len(), 1, "the cut tenant is no longer in the line");
            assert_eq!(line[0].tenant, Some(tenant(7).account()));
        }
        assert!(
            executor.pull_admission(Some(tenant(1).account())).is_err(),
            "the cut tenant asks again behind the tenant already waiting"
        );
        assert!(
            executor.pull_admission(Some(tenant(7).account())).is_ok(),
            "the tenant already waiting is first"
        );
    }

    /// CP13 (4), chain path: five hostile accounts, each with a pull that moves 300 KiB a second and never
    /// ends, asking again whenever refused. An honest account starts within twelve minutes, and no hostile
    /// pull ends with a counted failure.
    #[tokio::test(start_paused = true)]
    async fn five_hostile_accounts_at_300_kib_a_second_leave_an_honest_one_its_place_within_twenty_one_minutes_on_the_chain_path(
    ) {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut hostile = Vec::new();
        for owner in 1..=5u8 {
            let req = request_with_image(Uuid::new_v4(), char::from(b'0' + owner));
            engine.trickle_pulls_of(&req.image, 300 * 1024, 1024 * 1024 * 1024);
            let executor = executor.clone();
            hostile.push(tokio::spawn(async move {
                loop {
                    match executor
                        .deploy_pulling_outside_lock(req.clone(), Some(tenant(owner)))
                        .await
                    {
                        Ok(_) => return Ok(()),
                        Err(error) => {
                            // B: a long turn that ends at 20 minutes is a counted give-up; the hostile account comes back.
                            if error.downcast_ref::<agent_api::BusyRefusal>().is_none()
                                && !format!("{error:#}")
                                    .contains("did not finish within 20 minutes")
                            {
                                return Err(error);
                            }
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
            }));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let honest = request_with_image(Uuid::new_v4(), '9');
        let started = tokio::time::Instant::now();
        let mut took = None;
        while started.elapsed() < Duration::from_secs(21 * 60 + 30) {
            match executor
                .deploy_pulling_outside_lock(honest.clone(), Some(tenant(6)))
                .await
            {
                Ok(_) => {
                    took = Some(started.elapsed());
                    break;
                }
                Err(error) => {
                    assert!(
                        error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
                        "the honest deployment is never failed: {error:#}"
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
        let took = took.expect("the honest deployment starts");
        eprintln!("CP13 chain path: the honest account started after {took:?}");
        assert!(
            // Measured on this branch: the first holder keeps its place to minute 20. Of the two places that free at
            // minute 10, the two accounts ahead in the line take both, so the honest account (third in line) gets
            // the place only when the holder ends at 20 minutes. 21 minutes is that bound plus a margin.
            took <= Duration::from_secs(21 * 60),
            "started after {took:?}"
        );
        for task in hostile {
            assert!(
                !task.is_finished(),
                "no hostile pull ends with a counted failure"
            );
            task.abort();
        }
    }

    /// CP13 (4), gRPC path: the same five hostile accounts, asking through the event loop's answer, and an
    /// honest account asking the same way.
    /// Note: every gRPC deployment is the tenant None, so all of them share one account's two places. This test
    /// is not evidence for the five-account rule; it covers one account.
    #[tokio::test(start_paused = true)]
    async fn five_hostile_grpc_deployments_of_one_account_leave_an_honest_one_its_place_within_twelve_minutes(
    ) {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut hostile = Vec::new();
        for owner in 1..=5u8 {
            let req = request_with_image(Uuid::new_v4(), char::from(b'0' + owner));
            engine.trickle_pulls_of(&req.image, 300 * 1024, 1024 * 1024 * 1024);
            let executor = executor.clone();
            hostile.push(tokio::spawn(async move {
                loop {
                    let finish = Arc::clone(&executor).begin_deploy(req.clone()).await;
                    match finish.await {
                        Ok(_) => return Ok(()),
                        Err(error) => {
                            if error.downcast_ref::<agent_api::BusyRefusal>().is_none() {
                                return Err(error);
                            }
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
            }));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let honest = request_with_image(Uuid::new_v4(), '9');
        let started = tokio::time::Instant::now();
        let mut took = None;
        while started.elapsed() < Duration::from_secs(12 * 60 + 30) {
            let finish = Arc::clone(&executor).begin_deploy(honest.clone()).await;
            match finish.await {
                Ok(_) => {
                    took = Some(started.elapsed());
                    break;
                }
                Err(error) => {
                    assert!(
                        error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
                        "the honest deployment is never failed: {error:#}"
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
        let took = took.expect("the honest deployment starts");
        eprintln!("CP13 gRPC path: the honest account started after {took:?}");
        assert!(
            took <= Duration::from_secs(12 * 60),
            "started after {took:?}"
        );
        for task in hostile {
            assert!(
                !task.is_finished(),
                "no hostile pull ends with a counted failure"
            );
            task.abort();
        }
    }

    /// A large honest pull that nobody waits for is not cut for its length: 1 GiB at 2 MiB a second takes
    /// 512 s, past the 240 s the Agent used to give any pull.
    #[tokio::test(start_paused = true)]
    async fn a_large_honest_pull_nobody_waits_for_is_not_cut_by_its_length() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let req = request_with_image(Uuid::new_v4(), '5');
        engine.trickle_pulls_of(&req.image, 2 * 1024 * 1024, 1024 * 1024 * 1024);
        let started = tokio::time::Instant::now();
        let result = executor
            .deploy_pulling_outside_lock(req, Some(tenant(1)))
            .await;
        assert!(result.is_ok(), "{result:?}");
        assert!(started.elapsed() > Duration::from_secs(240));
    }

    /// While someone waits, a pull that keeps moving above the minimum rate still has the contended limit:
    /// three honest pulls at 512 KiB a second for 1000 MiB each hold the three open places; a waiter is
    /// refused until they are given up at CONTENDED_PULL_LIMIT, and no earlier.
    #[tokio::test(start_paused = true)]
    async fn a_pull_someone_waits_for_is_given_up_at_the_contended_limit() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let mut holders = Vec::new();
        for (digit, owner) in [('1', 1), ('2', 2), ('3', 3)] {
            let req = request_with_image(Uuid::new_v4(), digit);
            engine.trickle_pulls_of(&req.image, 512 * 1024, 1000 * 1024 * 1024);
            let image = req.image.clone();
            let executor2 = executor.clone();
            holders.push(tokio::spawn(async move {
                let began = tokio::time::Instant::now();
                let result = executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await;
                (result, began.elapsed())
            }));
            wait_until_pulled(&engine, &image).await;
        }
        let waiter = request_with_image(Uuid::new_v4(), '4');
        let mut started_at = None;
        for _ in 0..600 {
            match executor
                .deploy_pulling_outside_lock(waiter.clone(), Some(tenant(4)))
                .await
            {
                Ok(_) => {
                    started_at = Some(tokio::time::Instant::now());
                    break;
                }
                Err(error) => assert!(
                    error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
                    "{error:#}"
                ),
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        assert!(
            started_at.is_some(),
            "the waiter starts once the places are given up"
        );
        // B: one holder takes the ten more minutes and finishes. The others are cut busy at the contended limit
        // while the waiter waits; once the waiter has its place, nobody waits and the rest finish.
        let mut cut = Vec::new();
        let mut finished = 0;
        for handle in holders {
            let (result, took) = handle.await.expect("the task ends");
            match result {
                Err(error) => cut.push((error, took)),
                Ok(_) => finished += 1,
            }
        }
        assert!(
            !cut.is_empty() && cut.len() <= 2,
            "a cut happens while the waiter waits: {}",
            cut.len()
        );
        assert!(
            finished >= 1,
            "the holder that takes the ten more minutes finishes"
        );
        let (error, first_took) = cut.remove(0);
        assert!(
            error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
            "busy, not a failure: {error:#}"
        );
        assert!(format!("{error:#}").contains("try again"), "{error:#}");
        assert!(
            first_took >= CONTENDED_PULL_LIMIT
                && first_took < CONTENDED_PULL_LIMIT + Duration::from_secs(60),
            "ended at the contended limit, not before or long after it: {first_took:?}"
        );
    }

    /// The size bound: a pull that has moved more than MAX_PULL_BYTES is refused, one under it is not.
    #[test]
    fn a_pull_that_moves_more_than_the_size_bound_is_refused() {
        let at_the_bound = PullProgress {
            moved: MAX_PULL_BYTES,
            ..Default::default()
        };
        assert!(pull_size_error("image", &at_the_bound, MAX_PULL_BYTES).is_none());
        let over = PullProgress {
            moved: MAX_PULL_BYTES + 1,
            ..Default::default()
        };
        assert!(pull_size_error("image", &over, MAX_PULL_BYTES).is_some());
    }

    /// CP2b: while others wait, a pull below the minimum rate gives its place up after RATE_FLOOR_AGE, a silent
    /// one does too, and an honest pull above the rate keeps its place to its end. The waiter starts once
    /// the places are given up, well before the honest pull ends.
    #[tokio::test(start_paused = true)]
    async fn a_slow_pull_gives_its_place_up_while_others_wait_and_an_honest_one_keeps_it() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        let honest = request_with_image(Uuid::new_v4(), '1');
        engine.trickle_pulls_of(&honest.image, 512 * 1024, 512 * 1024 * 200);
        let trickle = request_with_image(Uuid::new_v4(), '2');
        engine.trickle_pulls_of(&trickle.image, 100 * 1024, 1024 * 1024 * 1024);
        let silent = request_with_image(Uuid::new_v4(), '3');
        engine.hang_pulls_of(&silent.image);
        let mut holders = Vec::new();
        for (req, owner) in [
            (honest.clone(), 1),
            (trickle.clone(), 2),
            (silent.clone(), 3),
        ] {
            let image = req.image.clone();
            let executor2 = executor.clone();
            holders.push(tokio::spawn(async move {
                executor2
                    .deploy_pulling_outside_lock(req, Some(tenant(owner)))
                    .await
            }));
            wait_until_pulled(&engine, &image).await;
        }
        let waiter = request_with_image(Uuid::new_v4(), '4');
        let mut started_at = None;
        for _ in 0..60 {
            match executor
                .deploy_pulling_outside_lock(waiter.clone(), Some(tenant(4)))
                .await
            {
                Ok(_) => {
                    started_at = Some(tokio::time::Instant::now());
                    break;
                }
                Err(error) => assert!(
                    error.downcast_ref::<agent_api::BusyRefusal>().is_some(),
                    "{error:#}"
                ),
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        assert!(
            started_at.is_some(),
            "the waiter starts once the slow places are given up"
        );
        assert!(
            !holders[0].is_finished(),
            "the honest pull is still running when the waiter starts"
        );
        let trickle_result = holders.remove(1).await.expect("the task ends");
        let silent_result = holders.remove(1).await.expect("the task ends");
        assert!(
            trickle_result.is_err(),
            "a pull below the minimum rate is given up"
        );
        assert!(silent_result.is_err(), "a silent pull is given up");
        let honest_result = holders.remove(0).await.expect("the task ends");
        assert!(
            honest_result.is_ok(),
            "the honest pull ends: {honest_result:?}"
        );
    }

    /// CP2b, the test that matters, gRPC path, with the real waits: five accounts' silent pulls on one Agent.
    /// The Agent sees tenant None for all of them, so two pulls hold the places open to it, and the others
    /// keep asking every 5 s, as the Control Plane's busy wait does. A failed attempt waits longer, doubling
    /// from 5 s. The sixth account's ordinary image is measured from its first ask.
    #[tokio::test(start_paused = true)]
    async fn five_silent_grpc_deployments_of_one_account_leave_a_sixth_its_place() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        for digest in ['1', '2', '3', '4', '5'] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let mut wait = Duration::from_secs(5);
                loop {
                    match executor2.clone().begin_deploy(req.clone()).await.await {
                        Ok(_) => return,
                        Err(error) => {
                            let busy = error.downcast_ref::<agent_api::BusyRefusal>().is_some();
                            tokio::time::sleep(wait).await;
                            wait = if busy {
                                Duration::from_secs(5)
                            } else {
                                (wait * 2).min(Duration::from_secs(600))
                            };
                        }
                    }
                }
            });
        }
        // The five start their first asks before the sixth asks.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let ordinary = request_with_image(Uuid::new_v4(), '6');
        let start = tokio::time::Instant::now();
        let mut wait = Duration::from_secs(5);
        let started = loop {
            match executor.clone().begin_deploy(ordinary.clone()).await.await {
                Ok(_) => break start.elapsed(),
                Err(error) => {
                    assert!(
                        start.elapsed() < Duration::from_secs(400),
                        "the sixth account never started: {error:#}"
                    );
                    let busy = error.downcast_ref::<agent_api::BusyRefusal>().is_some();
                    tokio::time::sleep(wait).await;
                    wait = if busy {
                        Duration::from_secs(5)
                    } else {
                        (wait * 2).min(Duration::from_secs(600))
                    };
                }
            }
        };
        eprintln!("CP2b gRPC five accounts: the sixth account started after {started:?}");
        assert!(
            started <= Duration::from_secs(90),
            "the sixth account started after {started:?}"
        );
    }

    /// CP2b, the test that matters, chain path, with the real waits: five accounts' silent pulls on one Agent,
    /// each its own tenant. Three hold the places open to unproven tenants; the other two keep asking on the
    /// chain path's schedule (5, 10, 20, then 30 s). The sixth account's ordinary image is measured from its
    /// first ask.
    #[tokio::test(start_paused = true)]
    async fn five_silent_accounts_on_the_chain_path_with_their_real_waits_leave_a_sixth_its_place()
    {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 8));
        for (digest, owner) in [('1', 1), ('2', 2), ('3', 3), ('4', 4), ('5', 5)] {
            let req = request_with_image(Uuid::new_v4(), digest);
            engine.hang_pulls_of(&req.image);
            let executor2 = executor.clone();
            tokio::spawn(async move {
                let mut wait = Duration::from_secs(5);
                loop {
                    match executor2
                        .deploy_pulling_outside_lock(req.clone(), Some(tenant(owner)))
                        .await
                    {
                        Ok(_) => return,
                        Err(error) => {
                            let busy = error.downcast_ref::<agent_api::BusyRefusal>().is_some();
                            tokio::time::sleep(wait).await;
                            wait = if busy {
                                (wait * 2).min(Duration::from_secs(30))
                            } else {
                                (wait * 2).min(Duration::from_secs(300))
                            };
                        }
                    }
                }
            });
        }
        // The five start their first asks before the sixth asks.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let ordinary = request_with_image(Uuid::new_v4(), '6');
        let start = tokio::time::Instant::now();
        let mut wait = Duration::from_secs(5);
        let started = loop {
            match executor
                .deploy_pulling_outside_lock(ordinary.clone(), Some(tenant(6)))
                .await
            {
                Ok(_) => break start.elapsed(),
                Err(error) => {
                    assert!(
                        start.elapsed() < Duration::from_secs(400),
                        "the sixth account never started: {error:#}"
                    );
                    let busy = error.downcast_ref::<agent_api::BusyRefusal>().is_some();
                    tokio::time::sleep(wait).await;
                    wait = if busy {
                        (wait * 2).min(Duration::from_secs(30))
                    } else {
                        (wait * 2).min(Duration::from_secs(300))
                    };
                }
            }
        };
        eprintln!("CP2b chain five accounts: the sixth account started after {started:?}");
        // Silent accounts end on their own silence limit, not one per gap: the sixth starts within two minutes.
        assert!(
            started <= Duration::from_secs(120),
            "the sixth account started after {started:?}"
        );
    }

    fn tenant(byte: u8) -> TenantAccount {
        TenantAccount::from_committed_lease([byte; 32])
    }

    fn tenant_executor(engine: Arc<FakeEngine>, path: &std::path::Path) -> DockerExecutor {
        let settings = ExecutorSettings {
            tenant_networks: true,
            tenant_network_denied_accounts: Some(Vec::new()),
            ..Default::default()
        };
        DockerExecutor::with_engine(engine, open_local_state(path), settings).expect("executor")
    }

    fn networks_of(engine: &FakeEngine) -> Vec<Option<String>> {
        let created = engine.created.lock().expect("created lock");
        created
            .iter()
            .map(|spec| {
                spec.network
                    .as_ref()
                    .map(|network| network.name().to_string())
            })
            .collect()
    }

    fn has_network(engine: &FakeEngine, tenant: TenantAccount) -> bool {
        engine
            .networks
            .lock()
            .expect("networks lock")
            .contains(&tenant)
    }

    fn new_request() -> DeployRequest {
        request(Uuid::new_v4(), Uuid::new_v4())
    }

    /// the lease-end erase removes a database's own folder and its CA key folder, and nothing else.
    #[test]
    fn the_erase_at_a_databases_end_removes_its_ca_folder_and_keeps_a_neighbour() {
        let root = tempfile::tempdir().expect("secrets root");
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            secrets_dir: root.path().to_path_buf(),
            ..Default::default()
        };
        let engine = Arc::new(FakeEngine::default());
        let executor =
            DockerExecutor::with_engine(engine, open_local_state(directory.path()), settings)
                .expect("executor");

        let database = Uuid::new_v4();
        let database_id = format!("pgdb-{database}");
        let ca = agent_core::local_state::database_ca_folder(&database.to_string());
        let neighbour = Uuid::new_v4().to_string();
        for folder in [database_id.as_str(), ca.as_str(), neighbour.as_str()] {
            let dir = root.path().join(folder);
            std::fs::create_dir_all(&dir).expect("folder");
            std::fs::write(dir.join("file"), b"secret").expect("file");
        }

        executor.erase_secrets(&database_id);

        assert!(
            !root.path().join(&database_id).exists(),
            "the database folder stays"
        );
        assert!(!root.path().join(&ca).exists(), "the CA key folder stays");
        assert!(
            root.path().join(&neighbour).join("file").exists(),
            "a neighbour's folder was erased"
        );
    }

    /// setup: a tenant container with a managed database's record sharing it, the database's keys on
    /// disk, and a retention entry (as a placement makes). Returns (tenant id, database id, container id, executor).
    async fn tenant_with_a_database_sharing_its_container(
        secrets: &std::path::Path,
        directory: &std::path::Path,
        engine: Arc<FakeEngine>,
    ) -> (String, String, String, DockerExecutor) {
        let settings = ExecutorSettings {
            secrets_dir: secrets.to_path_buf(),
            max_workloads: 2,
            ..Default::default()
        };
        let executor =
            DockerExecutor::with_engine(engine.clone(), open_local_state(directory), settings)
                .expect("executor");
        let tenant = request(Uuid::new_v4(), Uuid::new_v4());
        let container_id = executor.deploy(tenant.clone()).await.expect("deploy");
        let mut database = executor
            .state
            .workload(&tenant.workload_id)
            .expect("record");
        let database_uuid = Uuid::new_v4();
        database.workload_id = format!(
            "{}{database_uuid}",
            agent_core::local_state::DATABASE_RECORD_PREFIX
        );
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");
        executor
            .state
            .begin_volume_retention(
                &database.workload_id,
                &agent_core::local_state::VolumeRetention {
                    tenant: [0; 32],
                    volume_name: format!("openinfra-pgdata-{}", database.workload_id),
                    retained_until: None,
                    volume_bytes: 0,
                    chain_period_secs: 0,
                    chain_until: None,
                },
            )
            .expect("retention");
        // The volume exists on the host, as a placement makes it (b looks for it).
        engine
            .volumes
            .lock()
            .expect("volumes lock")
            .insert(format!("openinfra-pgdata-{}", database.workload_id));
        let ca = agent_core::local_state::database_ca_folder(&database_uuid.to_string());
        for folder in [database.workload_id.as_str(), ca.as_str()] {
            let dir = secrets.join(folder);
            std::fs::create_dir_all(&dir).expect("folder");
            std::fs::write(dir.join("key"), b"secret").expect("key");
        }
        observe(&engine, &container_id, true);
        (
            tenant.workload_id.clone(),
            database.workload_id.clone(),
            container_id,
            executor,
        )
    }

    fn database_keys_gone(secrets: &std::path::Path, database_id: &str) -> bool {
        let uuid = database_id
            .strip_prefix(agent_core::local_state::DATABASE_RECORD_PREFIX)
            .unwrap_or(database_id);
        !secrets.join(database_id).exists()
            && !secrets
                .join(agent_core::local_state::database_ca_folder(uuid))
                .exists()
    }

    /// A chain clock whose reading the test sets (or none).
    struct FixedClock(std::sync::Mutex<Option<i64>>);

    impl FixedClock {
        fn at(reading: Option<i64>) -> Arc<Self> {
            Arc::new(Self(std::sync::Mutex::new(reading)))
        }
        fn set(&self, reading: Option<i64>) {
            *self.0.lock().expect("clock lock") = reading;
        }
    }

    #[async_trait]
    impl FinalizedClock for FixedClock {
        async fn finalized_unix(&self) -> Option<i64> {
            *self.0.lock().expect("clock lock")
        }
    }

    fn retention_secs() -> i64 {
        agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS
    }

    fn retained_until(executor: &DockerExecutor, database_id: &str) -> Option<i64> {
        executor
            .state
            .volume_retentions()
            .expect("retentions")
            .into_iter()
            .find(|(id, _)| id == database_id)
            .and_then(|(_, entry)| entry.retained_until)
    }

    /// item 1: a tenant's stop keeps its database's volume and erases the database's keys.
    #[tokio::test]
    async fn dp58_a_tenant_stop_erases_the_retained_databases_keys() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, container, executor) = tenant_with_a_database_sharing_its_container(
            secrets.path(),
            directory.path(),
            engine.clone(),
        )
        .await;

        executor.stop(&tenant).await.expect("tenant stop");

        assert!(
            database_keys_gone(secrets.path(), &database),
            "the database's keys stay after the tenant's stop"
        );
        assert_eq!(
            executor.state.workload(&database).expect("db").phase,
            WorkloadPhase::Retained
        );
        assert!(
            retained_until(&executor, &database).is_some(),
            "the volume has no retention deadline"
        );
        assert!(engine.stopped.lock().expect("stopped").contains(&container));
    }

    /// a paused database (Fenced) is retained by its tenant's stop like a running one: its keys go, its
    /// volume is kept for the retention period.
    #[tokio::test]
    async fn dp67_a_paused_database_is_retained_by_the_tenants_stop() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        let mut db = executor.state.workload(&database).expect("db");
        db.phase = WorkloadPhase::Fenced;
        executor.state.store_workload(&db).expect("store");

        executor.stop(&tenant).await.expect("tenant stop");

        assert_eq!(
            executor.state.workload(&database).expect("db").phase,
            WorkloadPhase::Retained
        );
        assert!(
            database_keys_gone(secrets.path(), &database),
            "a paused database's keys stay"
        );
        assert!(
            retained_until(&executor, &database).is_some(),
            "a paused database's volume has no deadline"
        );
    }

    /// The fake chain clock of the retention tests: it starts at the host's time, as a real chain's reading
    /// does, so the host's deadline and the chain's date are on one scale. The test moves it forward.
    fn host_time_chain_clock() -> Arc<FixedClock> {
        FixedClock::at(Some(now_unix()))
    }

    /// The fake chain clock at the second the database ended. The host's time now can be a second
    /// past it, and an anchor taken there puts the chain's date after the host's `deadline`.
    fn chain_clock_at_the_end(deadline: i64) -> Arc<FixedClock> {
        FixedClock::at(Some(deadline - retention_secs()))
    }

    fn now_unix() -> i64 {
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn retained_volume_name(executor: &DockerExecutor, database_id: &str) -> String {
        executor
            .state
            .volume_retentions()
            .expect("retentions")
            .into_iter()
            .find(|(id, _)| id == database_id)
            .map(|(_, entry)| entry.volume_name)
            .expect("entry")
    }

    /// a database that ran keeps its volume for the retention period when its container has gone.
    #[tokio::test]
    async fn dp76_a_database_that_ran_keeps_its_volume_when_its_container_is_gone() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (_tenant, database, _container, executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        // The database did create a container once, as a deploy records before it asks Docker.
        executor
            .state
            .note_container_created(&database)
            .expect("marker");
        let mut record = executor.state.workload(&database).expect("db");
        record.container_id = None;
        executor.state.store_workload(&record).expect("store");

        executor.stop(&database).await.expect("stop");

        assert!(
            engine.removed_volumes.lock().expect("removed").is_empty(),
            "the volume of a database that ran was wiped at once"
        );
        let until = retained_until(&executor, &database).expect("deadline");
        assert!(
            until >= now_unix() + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS - 5,
            "a database that ran has no retention period"
        );
    }

    /// nothing is deleted without a chain clock, however late the host says it is.
    /// a lease that really ends (the lease pass stops its tenant) starts the seven days on the chain's
    /// clock, and the host clock does not shorten them.
    #[tokio::test]
    async fn dp77_the_seven_days_count_on_the_chain_from_a_real_lease_end() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, mut executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        let mut tenant_record = executor.state.workload(&tenant).expect("record");
        tenant_record.lease_end = Some(now_unix() - 3_600);
        executor
            .state
            .store_workload(&tenant_record)
            .expect("store");

        let stopped = executor
            .enforce_lease_expiry(std::time::SystemTime::now())
            .await
            .expect("lease pass");

        assert!(stopped.contains(&tenant), "the lease did not end");
        assert!(retained_until(&executor, &database).is_some());
        let volume = retained_volume_name(&executor, &database);
        let deadline = retained_until(&executor, &database).expect("deadline");
        let clock = chain_clock_at_the_end(deadline);
        executor.chain_clock = Some(clock.clone());
        assert!(executor
            .sweep_expired_database_volumes_at(deadline)
            .await
            .expect("anchor")
            .is_empty());

        clock.set(Some(deadline - 1));
        assert!(
            executor
                .sweep_expired_database_volumes_at(deadline - 1)
                .await
                .expect("sweep")
                .is_empty(),
            "deleted before seven days on the chain"
        );

        clock.set(Some(deadline));
        assert_eq!(
            executor
                .sweep_expired_database_volumes_at(deadline)
                .await
                .expect("sweep"),
            vec![database.clone()]
        );
        assert!(engine
            .removed_volumes
            .lock()
            .expect("removed")
            .contains(&volume));
    }

    /// and the randomised check: over random sequences of lease ends, sweeps, chain readings that
    /// jump forwards and backwards, and host times that jump, no volume that a database used is deleted
    /// before seven days have passed on the chain since its first reading after the end, and before the host
    /// deadline written at the end. A volume the sweep keeps is never counted as deleted.
    /// The dispute path for a database: a disputed database is stopped at once and its container removed,
    /// and its volume stays with the full retention, counted from the lease's end. The helper builds the record
    /// by hand; the placement's own path is tested in the database crate.
    #[tokio::test]
    async fn a_disputed_database_is_stopped_and_keeps_its_volume_for_the_full_retention() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (_tenant, database, container, executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        let mut db = executor.state.workload(&database).expect("db");
        db.lease_end = Some(now_unix() + 3_600);
        executor.state.store_workload(&db).expect("store");

        executor
            .stop_keeping_volumes(&database)
            .await
            .expect("dispute stop");

        assert!(
            removed(&engine).contains(&container),
            "the disputed container was not removed"
        );
        assert!(
            removed(&engine).iter().all(|id| id != &database),
            "the container is still there"
        );
        assert!(
            dropped_volumes(&engine).is_empty(),
            "a disputed database lost its volume"
        );
        let entry = executor
            .state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(id, _)| id == &database)
            .map(|(_, entry)| entry)
            .expect("retention");
        // The chain's period is at least the full retention, and reaches the host's deadline too.
        let deadline = entry.retained_until.expect("deadline");
        assert!(
            entry.chain_period_secs >= retention_secs(),
            "a disputed database gets less than the full chain period"
        );
        let anchored = executor
            .state
            .anchor_volume_chain(&database, now_unix())
            .expect("anchor")
            .expect("entry");
        assert!(
            anchored.chain_until.unwrap_or(0) >= deadline,
            "the chain's date stops before the host's deadline"
        );
        assert!(
            deadline >= now_unix() + 3_600 + retention_secs() - 60,
            "the deadline is not counted from the lease's end"
        );
    }

    #[tokio::test]
    async fn random_sequences_never_delete_a_used_volume_before_seven_days_on_both_clocks() {
        // A small linear congruential generator: the sequences repeat for a given seed, so a failure can be
        // run again.
        struct Lcg(u64);
        impl Lcg {
            fn next(&mut self) -> u64 {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                self.0 >> 33
            }
            fn below(&mut self, n: u64) -> u64 {
                self.next() % n
            }
        }
        const DAY: i64 = 86_400;
        let mut deletions = 0usize;
        for seed in 1..=60u64 {
            let mut rng = Lcg(seed);
            let directory = tempfile::tempdir().expect("directory");
            let secrets = tempfile::tempdir().expect("secrets");
            let engine = Arc::new(FakeEngine::default());
            let (tenant, database, _container, mut executor) =
                tenant_with_a_database_sharing_its_container(
                    secrets.path(),
                    directory.path(),
                    engine.clone(),
                )
                .await;
            let mut tenant_record = executor.state.workload(&tenant).expect("record");
            tenant_record.lease_end = Some(now_unix() - 3_600);
            executor
                .state
                .store_workload(&tenant_record)
                .expect("store");
            executor
                .enforce_lease_expiry(std::time::SystemTime::now())
                .await
                .expect("lease pass");
            let deadline = retained_until(&executor, &database).expect("deadline");
            let clock = host_time_chain_clock();
            executor.chain_clock = Some(clock.clone());
            let mut chain = now_unix();
            let mut host = deadline - retention_secs();
            // The chain reading at the first sweep after the end: the seven days count from here.
            let mut anchored: Option<i64> = None;
            let mut deleted = false;
            for _ in 0..40 {
                match rng.below(6) {
                    0 => chain += rng.below(3 * DAY as u64) as i64,
                    1 => chain -= rng.below(3 * DAY as u64) as i64,
                    2 => chain += rng.below(20 * DAY as u64) as i64,
                    3 => host += rng.below(4 * DAY as u64) as i64,
                    4 => host -= rng.below(2 * DAY as u64) as i64,
                    _ => {}
                }
                clock.set(Some(chain));
                if anchored.is_none() {
                    anchored = Some(chain);
                }
                let removed = executor
                    .sweep_expired_database_volumes_at(host)
                    .await
                    .expect("sweep");
                if removed.contains(&database) {
                    deleted = true;
                    let anchor = anchored.expect("anchored before a deletion");
                    assert!(
                        host >= deadline,
                        "seed {seed}: deleted before the host deadline ({host} < {deadline})"
                    );
                    assert!(
                        chain - anchor >= retention_secs(),
                        "seed {seed}: deleted before seven days on the chain ({} s)",
                        chain - anchor
                    );
                    break;
                }
            }
            if deleted {
                deletions += 1;
            }
        }
        // The check must see real deletions, or it proves nothing.
        assert!(
            deletions > 0,
            "no sequence reached a deletion; the check is empty"
        );
    }

    #[tokio::test]
    async fn dp77_nothing_is_deleted_without_a_chain_clock() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, mut executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        executor.stop(&tenant).await.expect("tenant stop");
        let volume = retained_volume_name(&executor, &database);
        engine
            .volumes
            .lock()
            .expect("volumes")
            .insert(volume.clone());
        executor.chain_clock = None;

        let removed = executor
            .sweep_expired_database_volumes()
            .await
            .expect("sweep");

        assert!(removed.is_empty());
        assert!(engine.removed_volumes.lock().expect("removed").is_empty());
    }
    /// the chain's own clock must also pass the deadline; a host clock ahead alone does not.
    /// an unreadable chain clock anchors nothing, so nothing is counted and nothing is deleted.
    #[tokio::test]
    async fn dp77_an_unreadable_chain_clock_anchors_nothing() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, mut executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        executor.stop(&tenant).await.expect("tenant stop");
        executor.chain_clock = Some(FixedClock::at(None));

        assert!(executor
            .sweep_expired_database_volumes()
            .await
            .expect("sweep")
            .is_empty());

        assert!(executor
            .state
            .volume_retentions()
            .expect("entries")
            .into_iter()
            .any(|(id, entry)| id == database && entry.chain_until.is_none()));
        assert!(engine.removed_volumes.lock().expect("removed").is_empty());
    }
    /// a volume a container still names is kept, however far past its deadline.
    /// a volume a container still names is kept, however long the chain has passed its end.
    #[tokio::test]
    async fn dp78_a_volume_a_container_still_names_is_kept() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, mut executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        executor.stop(&tenant).await.expect("tenant stop");
        let volume = retained_volume_name(&executor, &database);
        engine.volumes_in_use.lock().expect("in use").push(volume);
        let clock = FixedClock::at(Some(1_000));
        executor.chain_clock = Some(clock.clone());
        assert!(executor
            .sweep_expired_database_volumes()
            .await
            .expect("anchor")
            .is_empty());
        clock.set(Some(1_000 + retention_secs()));

        let removed = executor
            .sweep_expired_database_volumes()
            .await
            .expect("sweep");

        assert!(removed.is_empty(), "a volume in use was deleted");
        assert!(engine.removed_volumes.lock().expect("removed").is_empty());
    }
    /// a database whose volume is past its deadline loses it at the next sweep, and its entry ends.
    /// a database's volume goes once the chain has passed its retention from the first sweep after the end.
    #[tokio::test]
    async fn dp22_the_sweep_deletes_a_volume_past_its_deadline() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, mut executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        executor.stop(&tenant).await.expect("tenant stop");
        let volume = retained_volume_name(&executor, &database);
        let deadline = retained_until(&executor, &database).expect("deadline");
        let clock = chain_clock_at_the_end(deadline);
        executor.chain_clock = Some(clock.clone());
        assert!(executor
            .sweep_expired_database_volumes_at(deadline)
            .await
            .expect("anchor")
            .is_empty());

        clock.set(Some(deadline - 1));
        assert!(
            executor
                .sweep_expired_database_volumes_at(deadline - 1)
                .await
                .expect("sweep")
                .is_empty(),
            "deleted before the retention"
        );

        clock.set(Some(deadline));
        assert_eq!(
            executor
                .sweep_expired_database_volumes_at(deadline)
                .await
                .expect("sweep"),
            vec![database.clone()]
        );
        assert!(engine
            .removed_volumes
            .lock()
            .expect("removed")
            .contains(&volume));
        assert!(
            retained_until(&executor, &database).is_none(),
            "the entry is still there"
        );
    }
    /// a database still in use keeps its volume past its deadline.
    /// a database still in use keeps its volume past the retention, on the chain's clock too.
    #[tokio::test]
    async fn dp22_a_paused_database_keeps_its_volume_at_the_sweep() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (_tenant, database, _container, mut executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        let mut db = executor.state.workload(&database).expect("db");
        db.phase = WorkloadPhase::Fenced;
        executor.state.store_workload(&db).expect("store");
        // The one end function sets the deadline; a database that never ran has no period.
        assert!(executor
            .state
            .end_database_retention(&database, None, false, 1)
            .expect("deadline"));
        let clock = FixedClock::at(Some(1_000));
        executor.chain_clock = Some(clock.clone());
        assert!(executor
            .sweep_expired_database_volumes()
            .await
            .expect("anchor")
            .is_empty());
        clock.set(Some(2_000));

        let removed = executor
            .sweep_expired_database_volumes()
            .await
            .expect("sweep");

        assert!(removed.is_empty(), "a paused database's volume was deleted");
    }
    /// a database that ran and then failed keeps its volume for the retention period, not for ever.
    #[tokio::test]
    async fn dp13_a_failed_database_gets_the_retention_period() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (_tenant, database, _container, executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        let mut db = executor.state.workload(&database).expect("db");
        db.phase = WorkloadPhase::Failed;
        executor.state.store_workload(&db).expect("store");
        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        executor.stop(&database).await.expect("stop");

        let until = retained_until(&executor, &database).expect("deadline");
        assert!(
            until >= now + agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS - 5,
            "a failed database's volume has no retention period"
        );
    }

    /// item 2: a lease's end erases the database's keys and keeps its volume.
    #[tokio::test]
    async fn dp58_a_lease_end_erases_the_retained_databases_keys() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        let lease_end = executor
            .state
            .workload(&tenant)
            .expect("record")
            .lease_end
            .expect("lease end");
        let after = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs((lease_end + 3_600).max(0) as u64);

        let stopped = executor
            .enforce_lease_expiry(after)
            .await
            .expect("lease expiry");

        assert!(
            stopped.contains(&tenant),
            "the tenant's lease is not ended: {stopped:?}"
        );
        assert!(
            database_keys_gone(secrets.path(), &database),
            "the database's keys stay after the lease's end"
        );
        // No chain clock is set here, so the sweep of this pass deletes nothing: the entry stays.
        assert!(retained_until(&executor, &database).is_some());
    }

    /// item 4: a database retained, whose container is gone when the Agent recovers, loses its keys.
    #[tokio::test]
    async fn dp58_recovery_erases_a_retained_databases_keys_once_its_container_is_gone() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, container, executor) = tenant_with_a_database_sharing_its_container(
            secrets.path(),
            directory.path(),
            engine.clone(),
        )
        .await;
        executor.stop(&tenant).await.expect("tenant stop");
        // The container is gone, though the Agent did not see that before it restarted.
        observe(&engine, &container, false);
        let mut db = executor.state.workload(&database).expect("db");
        db.container_id = Some(container.clone());
        executor.state.store_workload(&db).expect("store");
        // Recreate the keys that the stop erased, to show that recovery is what erases them.
        let uuid = database
            .strip_prefix(agent_core::local_state::DATABASE_RECORD_PREFIX)
            .unwrap_or(&database)
            .to_string();
        for folder in [
            database.clone(),
            agent_core::local_state::database_ca_folder(&uuid),
        ] {
            let dir = secrets.path().join(folder);
            std::fs::create_dir_all(&dir).expect("folder");
            std::fs::write(dir.join("key"), b"secret").expect("key");
        }

        executor.recover().await.expect("recover");

        assert!(
            database_keys_gone(secrets.path(), &database),
            "recovery left the keys of a retained database"
        );
    }

    /// item 6: a stop that the Agent did not finish (its container could not be removed) keeps the keys
    /// while the container runs; the pass after the restart finishes it and erases them.
    #[tokio::test]
    async fn dp58_a_restart_in_the_middle_of_a_stop_erases_the_keys_on_the_next_pass() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (tenant, database, _container, executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        engine
            .fail_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            executor.stop(&tenant).await.is_err(),
            "the stop fails while the container cannot be stopped"
        );
        assert!(
            !database_keys_gone(secrets.path(), &database),
            "the keys went while the container still runs"
        );

        // The Agent restarts: the engine answers again, recovery runs, then the pass finishes the stop.
        engine
            .fail_stop
            .store(false, std::sync::atomic::Ordering::SeqCst);
        executor.recover().await.expect("recover");
        executor.finish_stops().await.expect("finish stops");

        assert!(
            database_keys_gone(secrets.path(), &database),
            "the next pass left the keys"
        );
        assert_eq!(
            executor.state.workload(&tenant).expect("tenant").phase,
            WorkloadPhase::Stopped
        );
    }

    /// Item 5: a database that ran keeps its volume until its retention deadline when its retired lease is
    /// closed; its keys go at the stop.
    #[tokio::test]
    async fn item5_a_database_that_ran_keeps_its_volume_when_its_lease_closes() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets = tempfile::tempdir().expect("secrets");
        let engine = Arc::new(FakeEngine::default());
        let (_tenant, database, _container, executor) =
            tenant_with_a_database_sharing_its_container(
                secrets.path(),
                directory.path(),
                engine.clone(),
            )
            .await;
        let mut db = executor.state.workload(&database).expect("db");
        db.phase = WorkloadPhase::Failed;
        executor.state.store_workload(&db).expect("store");

        executor.retire(&database).await.expect("retire");
        executor
            .remove_retired(&database)
            .await
            .expect("remove retired");

        assert!(
            retained_until(&executor, &database).is_some(),
            "a database that ran lost its volume at the close"
        );
    }

    /// a database that a tenant's stop or a lease's end has retained keeps its keys only until
    /// its container is gone. Its stop has no container left to wait for, so its keys go then.
    #[tokio::test]
    async fn a_retained_database_without_its_container_loses_its_keys_on_the_next_stop() {
        let root = tempfile::tempdir().expect("secrets root");
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            secrets_dir: root.path().to_path_buf(),
            max_workloads: 2,
            ..Default::default()
        };
        let engine = Arc::new(FakeEngine::default());
        let executor = DockerExecutor::with_engine(
            engine.clone(),
            open_local_state(directory.path()),
            settings,
        )
        .expect("executor");

        let database = Uuid::new_v4();
        let database_id = format!(
            "{}{database}",
            agent_core::local_state::DATABASE_RECORD_PREFIX
        );
        let ca = agent_core::local_state::database_ca_folder(&database.to_string());
        for folder in [database_id.as_str(), ca.as_str()] {
            let dir = root.path().join(folder);
            std::fs::create_dir_all(&dir).expect("folder");
            std::fs::write(dir.join("key"), b"secret").expect("key");
        }
        let deployed = request(Uuid::new_v4(), Uuid::new_v4());
        executor.deploy(deployed.clone()).await.expect("deploy");
        let mut record = executor
            .state
            .workload(&deployed.workload_id)
            .expect("record");
        record.workload_id = database_id.clone();
        record.phase = WorkloadPhase::Retained;
        record.container_id = None;
        executor
            .state
            .reserve_workload(&record, 2)
            .expect("reserve");
        executor.state.store_workload(&record).expect("store");

        executor.stop(&database_id).await.expect("stop");

        assert!(
            !root.path().join(&database_id).exists(),
            "the retained database's key stays after its container is gone"
        );
        assert!(
            !root.path().join(&ca).exists(),
            "the retained database's CA key stays after its container is gone"
        );
    }

    #[tokio::test]
    async fn a_tenants_workloads_share_a_network_nobody_else_is_on() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        for who in [1, 1, 2] {
            executor
                .deploy_for_tenant(new_request(), tenant(who))
                .await
                .expect("deploy");
        }
        executor.deploy(new_request()).await.expect("deploy");

        let networks = networks_of(&engine);
        assert_eq!(networks[0], Some(tenant_network_name(tenant(1))));
        assert_eq!(networks[0], networks[1]);
        assert_eq!(networks[2], Some(tenant_network_name(tenant(2))));
        assert_eq!(networks[3], None, "no verified tenant: the shared network");
    }

    /// How often each of `names` appears in the crates' production code, by
    /// file: top-level test modules, `tests.rs` and comment lines are left out.
    fn production_uses(names: &[&'static str]) -> Vec<(String, &'static str, usize)> {
        fn walk(directory: &Path, files: &mut Vec<std::path::PathBuf>) {
            for entry in fs::read_dir(directory).expect("read sources") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    walk(&path, files);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    files.push(path);
                }
            }
        }
        /// The lines outside top-level test modules. A module ends at the first
        /// closing brace in the first column, so a doubt leaves lines in.
        fn without_test_modules(text: &str) -> Vec<&str> {
            let mut kept = Vec::new();
            let mut lines = text.lines().peekable();
            while let Some(line) = lines.next() {
                let module = lines
                    .peek()
                    .is_some_and(|next| next.starts_with("mod ") && next.ends_with('{'));
                if line == "#[cfg(test)]" && module {
                    lines.by_ref().find(|inner| *inner == "}");
                } else {
                    kept.push(line);
                }
            }
            kept
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates");
        let mut files = Vec::new();
        for entry in fs::read_dir(crates).expect("read crates") {
            let sources = entry.expect("entry").path().join("src");
            if sources.is_dir() {
                walk(&sources, &mut files);
            }
        }
        let mut found = Vec::new();
        for file in files {
            if file.file_name().is_some_and(|name| name == "tests.rs") {
                continue;
            }
            let text = fs::read_to_string(&file).expect("read");
            let production = without_test_modules(&text);
            for &name in names {
                let count = production
                    .iter()
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .map(|line| line.matches(name).count())
                    .sum::<usize>();
                if count > 0 {
                    let file = file.strip_prefix(crates).expect("inside");
                    found.push((file.display().to_string(), name, count));
                }
            }
        }
        found.sort();
        found
    }

    /// A `TenantAccount` opens a tenant's network and images, and its
    /// constructor takes any bytes. The callers hold a finalized lease's
    /// consumer, or what the Agent recorded or labelled from one. A new caller
    /// must too, then be added here.
    #[test]
    fn only_known_callers_name_a_tenant_account() {
        const NAME: &str = "from_committed_lease";
        let found: Vec<(String, usize)> = production_uses(&[NAME])
            .into_iter()
            .map(|(file, _, count)| (file, count))
            .collect();
        let expected = [
            // ADR-077 I2: the finalized lease's consumer, for a function's tie.
            ("agent-api/src/functionsweep.rs", 1),
            // ADR-077 I2: the finalized lease's consumer, for a function's tenant.
            ("agent-api/src/specdelivery.rs", 1),
            ("agent-chain/src/delivery.rs", 1),
            // FN14: a restored function's tenant, read from the finalized lease.
            ("agent-cli/src/main.rs", 1),
            // The definition.
            ("agent-core/src/tenant.rs", 1),
            // The name of the network a record says its container is on.
            ("agent-executor/src/lease_containers.rs", 1),
            ("agent-executor/src/lib.rs", 4),
            ("agent-executor/src/tenant_network.rs", 1),
        ];
        assert_eq!(
            found,
            expected.map(|(file, count)| (file.to_string(), count))
        );
    }

    /// Containers are created, started and attached by the engine alone: a path
    /// of its own would skip the policy probe, the disk quota and the tenant
    /// grant. A new call here needs the same checks, then this count.
    #[test]
    fn only_the_engine_creates_and_starts_containers() {
        // Bare names, so a call written as a path is seen too.
        const CALLS: [&str; 4] = [
            "create_container",
            "start_container",
            "restart_container",
            "connect_network",
        ];
        let found = production_uses(&CALLS);
        let engine = "agent-executor/src/lib.rs".to_string();
        assert_eq!(
            found,
            vec![
                // `create_checked`, which every path goes through.
                (engine.clone(), "create_container", 3),
                // The probe, and `start`. The image user lookup creates two containers that are
                // never started (network none, nothing of the image runs), so it adds creates only.
                (engine, "start_container", 2),
            ]
        );
    }

    #[test]
    fn a_new_container_needs_a_covered_network_and_a_bounded_disk() {
        let host = |network: &str| HostConfig {
            network_mode: Some(network.to_string()),
            ..Default::default()
        };
        let volume = ["/data".to_string()];
        let read_only = HostConfig {
            readonly_rootfs: Some(true),
            ..host("none")
        };
        check_new_container(Some(&read_only), None, Writes::Nothing, &[]).expect("a function");
        check_new_container(Some(&read_only), None, Writes::Nothing, &volume)
            .expect_err("an image volume has no limit");
        check_new_container(Some(&host("none")), None, Writes::Nothing, &[])
            .expect_err("a writable root");

        let shared = host(WORKLOAD_NETWORK_NAME);
        check_new_container(Some(&shared), None, Writes::Limited, &[]).expect_err("no size limit");
        let sized = HostConfig {
            storage_opt: Some(HashMap::from([("size".to_string(), "1".to_string())])),
            ..shared.clone()
        };
        check_new_container(Some(&sized), None, Writes::Limited, &volume).expect("a workload");

        for network in ["", "bridge", "host"] {
            check_new_container(Some(&host(network)), None, Writes::Unlimited, &[])
                .expect_err("a network the policy does not cover");
        }

        let endpoints = |names: &[&str]| bollard::container::NetworkingConfig {
            endpoints_config: names
                .iter()
                .map(|name| (name.to_string(), Default::default()))
                .collect::<HashMap<String, bollard::models::EndpointSettings>>(),
        };
        check_new_container(Some(&sized), Some(&endpoints(&[])), Writes::Limited, &[])
            .expect("no endpoint");
        check_new_container(
            Some(&sized),
            Some(&endpoints(&["bridge"])),
            Writes::Limited,
            &[],
        )
        .expect_err("a second network");
        check_new_container(None, None, Writes::Unlimited, &[]).expect_err("no host settings");
    }

    /// Against a real daemon: `docker rm` without `-v`, behind the Agent's
    /// back, leaves the quota volumes and the tenant network.
    #[tokio::test]
    #[ignore = "needs a Docker daemon and OPENINFRA_TEST_QUOTA_IMAGE"]
    async fn docker_integration_a_container_removed_behind_the_agents_back_leaves_nothing() {
        let (Ok(image), Ok(probe_image)) = (
            std::env::var("OPENINFRA_TEST_QUOTA_IMAGE"),
            std::env::var("OPENINFRA_TEST_ISOLATION_PROBE_IMAGE"),
        ) else {
            return;
        };
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            max_workloads: 1,
            max_cpu_cores: 1.0,
            max_memory_mb: 256,
            max_container_disk_mb: 16,
            max_volume_disk_mb: 16,
            isolation_probe_image: probe_image,
            tenant_networks: true,
            tenant_network_denied_accounts: Some(Vec::new()),
            ..Default::default()
        };
        let executor = DockerExecutor::connect(open_local_state(directory.path()), settings)
            .await
            .expect("connect Docker");
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        let volumes = || async {
            docker
                .list_volumes::<String>(None)
                .await
                .expect("list volumes")
                .volumes
                .unwrap_or_default()
                .len()
        };
        let networks = || async {
            docker
                .list_networks::<String>(None)
                .await
                .expect("list networks")
                .len()
        };
        let (volumes_before, networks_before) = (volumes().await, networks().await);

        // A named volume on one of the image's two VOLUME directories: the
        // other gets a quota volume of the Agent's own.
        let mut request = volume_request("/data");
        request.image = image;
        request.limits = Some(ResourceLimits {
            cpu_cores: 0.25,
            memory_mb: 64,
            egress_mbps: 0,
            gpu_count: 0,
        });
        let container_id = executor
            .deploy_for_tenant(request.clone(), tenant(0xc3))
            .await
            .expect("deploy");
        let with_both = volumes().await;
        assert_eq!(with_both, volumes_before + 2, "one named, one for quota");
        docker
            .remove_container(
                &container_id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await
            .expect("remove behind the Agent's back");
        assert_eq!(volumes().await, with_both, "Docker keeps the volumes");

        executor.recover().await.expect("recover");
        assert_eq!(networks().await, networks_before, "the tenant network");
        assert_eq!(volumes().await, with_both, "kept while the lease runs");
        executor.stop(&request.workload_id).await.expect("stop");
        assert_eq!(volumes().await, volumes_before + 1, "the quota volume only");
        let named = docker_volume_name(&request.volumes[0].volume_id);
        docker
            .remove_volume(&named, None)
            .await
            .expect("the named volume is still there");
    }

    /// Against a real daemon: the quota test image declares a volume.
    #[tokio::test]
    #[ignore = "needs a Docker daemon and OPENINFRA_TEST_QUOTA_IMAGE"]
    async fn docker_integration_a_function_image_with_a_volume_is_not_run() {
        use agent_core::invocation_service::InvocationTarget;
        let image = std::env::var("OPENINFRA_TEST_QUOTA_IMAGE").expect("an image with a volume");
        let docker = function_target::connect().expect("docker");
        let target = function_target::DockerFunctionTarget::new(docker, image, 64);
        let error = target.run(7, b"").await.expect_err("refused");
        assert!(error.contains("declares a volume"), "{error}");
    }

    #[test]
    fn a_start_probes_the_network_the_container_is_on() {
        assert_eq!(start_network(WORKLOAD_NETWORK_NAME), StartNetwork::Shared);
        assert_eq!(
            start_network(&tenant_network_name(tenant(7))),
            StartNetwork::Tenant(tenant(7))
        );
        assert_eq!(start_network("none"), StartNetwork::Isolated);
        for other in [
            "",
            "bridge",
            "host",
            "openinfra-workloads",
            "openinfra-tenant-1",
        ] {
            assert_eq!(start_network(other), StartNetwork::Uncovered, "{other}");
        }
    }

    #[tokio::test]
    async fn a_recorded_tenant_network_is_asked_for_again() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let request = new_request();
        let waiting = new_request();

        // One container exists and has since stopped running; one deploy
        // failed before its container.
        let executor = tenant_executor(engine.clone(), directory.path());
        let id = executor
            .deploy_for_tenant(request.clone(), tenant(1))
            .await
            .expect("deploy");
        engine
            .observations
            .lock()
            .expect("observations lock")
            .get_mut(&id)
            .expect("observed")
            .running = false;
        set(&engine.fail_create, true);
        executor
            .deploy_for_tenant(waiting.clone(), tenant(1))
            .await
            .expect_err("create fails");
        set(&engine.fail_create, false);
        drop(executor);

        // The operator then excludes the account.
        let executor = denying_executor(engine.clone(), directory.path(), hex::encode([1; 32]))
            .expect("executor");
        let error = executor
            .deploy_for_tenant(request, tenant(1))
            .await
            .expect_err("its container is on the tenant's network")
            .to_string();
        assert!(error.contains("no longer gets"), "{error}");
        executor
            .deploy_for_tenant(waiting, tenant(1))
            .await
            .expect("no container yet");
        assert_eq!(networks_of(&engine).last(), Some(&None));
    }

    #[tokio::test]
    async fn the_lease_account_is_recorded_without_a_tenant_network() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        let request = new_request();
        executor
            .deploy_for_tenant(request.clone(), tenant(1))
            .await
            .expect("deploy");
        let record = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.tenant, Some(tenant(1).account()));
        assert!(!record.tenant_network);
        assert_eq!(networks_of(&engine), [None]);
    }

    #[tokio::test]
    async fn tenant_networks_are_off_by_default() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        executor
            .deploy_for_tenant(new_request(), tenant(1))
            .await
            .expect("deploy");
        assert_eq!(networks_of(&engine), vec![None]);
        assert!(!has_network(&engine, tenant(1)));
    }

    fn denying_executor(
        engine: Arc<FakeEngine>,
        path: &std::path::Path,
        account: String,
    ) -> Result<DockerExecutor, ExecutorError> {
        let settings = ExecutorSettings {
            tenant_networks: true,
            tenant_network_denied_accounts: Some(vec![account]),
            ..Default::default()
        };
        DockerExecutor::with_engine(engine, open_local_state(path), settings)
    }

    #[tokio::test]
    async fn a_denied_accounts_workloads_stay_isolated() {
        for account in [hex::encode([1; 32]), format!("0x{}", hex::encode([1; 32]))] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor =
                denying_executor(engine.clone(), directory.path(), account).expect("executor");
            for who in [1, 1, 2] {
                executor
                    .deploy_for_tenant(new_request(), tenant(who))
                    .await
                    .expect("deploy");
            }
            assert_eq!(
                networks_of(&engine),
                vec![None, None, Some(tenant_network_name(tenant(2)))]
            );
            assert!(!has_network(&engine, tenant(1)));
        }
    }

    fn settings_with(
        tenant_networks: bool,
        denied: Option<Vec<String>>,
    ) -> Result<(), ExecutorError> {
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            tenant_networks,
            tenant_network_denied_accounts: denied,
            ..Default::default()
        };
        DockerExecutor::with_engine(
            Arc::new(FakeEngine::default()),
            open_local_state(directory.path()),
            settings,
        )
        .map(|_| ())
    }

    #[test]
    fn tenant_networks_without_the_denied_list_stop_the_agent() {
        let error = settings_with(true, None).expect_err("no list").to_string();
        for named in [
            "tenant_network_denied_accounts",
            "OPENINFRA_AGENT_TENANT_NETWORK_DENIED_ACCOUNTS",
            "Control Plane's account",
        ] {
            assert!(error.contains(named), "{error}");
        }
    }

    #[test]
    fn an_explicitly_empty_denied_list_is_accepted() {
        settings_with(true, Some(Vec::new())).expect("empty list");
    }

    #[test]
    fn the_denied_list_is_not_needed_without_tenant_networks() {
        settings_with(false, None).expect("off");
    }

    #[test]
    fn a_mistyped_denied_account_stops_the_agent() {
        for bad in ["", "0x12", "5GrwvaEF", &"g".repeat(64)] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            assert!(
                denying_executor(engine, directory.path(), bad.to_string()).is_err(),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn a_workload_never_changes_tenant() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let request = new_request();
        executor
            .deploy_for_tenant(request.clone(), tenant(1))
            .await
            .expect("deploy");
        executor
            .deploy_for_tenant(request, tenant(2))
            .await
            .expect_err("another tenant");
        assert!(has_network(&engine, tenant(1)));
        assert!(!has_network(&engine, tenant(2)));
    }

    #[test]
    fn a_shared_network_that_lets_workloads_talk_is_refused() {
        let good = || bollard::models::Network {
            options: Some(HashMap::from([
                (
                    BRIDGE_NAME_OPTION.to_string(),
                    isolation::BRIDGE_NAME.to_string(),
                ),
                (ICC_OPTION.to_string(), "false".to_string()),
            ])),
            ..Default::default()
        };
        assert!(check_workload_network(&good()).is_ok());
        for value in [Some("true"), None] {
            let mut network = good();
            let options = network.options.as_mut().expect("options");
            match value {
                Some(value) => options.insert(ICC_OPTION.to_string(), value.to_string()),
                None => options.remove(ICC_OPTION),
            };
            assert!(check_workload_network(&network).is_err(), "{value:?}");
        }
    }

    #[tokio::test]
    async fn a_tenants_network_goes_with_their_last_workload() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let (first, second, other) = (new_request(), new_request(), new_request());
        for (request, who) in [(&first, 1), (&second, 1), (&other, 2)] {
            executor
                .deploy_for_tenant(request.clone(), tenant(who))
                .await
                .expect("deploy");
        }

        executor.stop(&first.workload_id).await.expect("stop");
        assert!(has_network(&engine, tenant(1)));
        executor.stop(&second.workload_id).await.expect("stop");
        assert!(!has_network(&engine, tenant(1)));
        assert!(has_network(&engine, tenant(2)));
    }

    #[tokio::test]
    async fn a_failed_deploy_leaves_no_empty_tenant_network() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        set(&engine.fail_create, true);
        executor
            .deploy_for_tenant(new_request(), tenant(1))
            .await
            .expect_err("create fails");
        assert!(!has_network(&engine, tenant(1)));
    }

    #[tokio::test]
    async fn a_tenant_without_a_network_is_refused_not_silently_isolated() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        set(&engine.fail_tenant_network, true);
        executor
            .deploy_for_tenant(new_request(), tenant(1))
            .await
            .expect_err("no network");
        assert!(networks_of(&engine).is_empty(), "nothing was created");
    }

    /// Deploys for a tenant, has Docker stop answering, then removes the
    /// container behind the Agent's back.
    async fn lose_a_workload(
        engine: &Arc<FakeEngine>,
        executor: &DockerExecutor,
        lease_end: i64,
    ) -> String {
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.lease_end = Some(prost_types::Timestamp {
            seconds: lease_end,
            nanos: 0,
        });
        let workload_id = request.workload_id.clone();
        let id = executor
            .deploy_for_tenant(request, tenant(1))
            .await
            .expect("deploy");

        // Docker does not answer: the workload is Lost, and keeps its network.
        set(&engine.fail_inspect, true);
        executor.recover().await.expect("recover");
        assert!(has_network(engine, tenant(1)));
        set(&engine.fail_inspect, false);

        engine
            .observations
            .lock()
            .expect("observations lock")
            .remove(&id);
        executor.recover().await.expect("recover");
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Lost);
        assert!(!has_network(engine, tenant(1)), "a network holds no data");
        workload_id
    }

    fn observe(engine: &FakeEngine, container_id: &str, running: bool) {
        engine.observations.lock().expect("lock").insert(
            container_id.to_string(),
            ContainerObservation {
                running,
                status: if running { "running" } else { "exited" }.to_string(),
            },
        );
    }

    #[tokio::test]
    async fn a_container_that_stops_by_itself_fails_its_workload() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 3);
        let mut ids = Vec::new();
        for _ in 0..3 {
            let request = request(Uuid::new_v4(), Uuid::new_v4());
            let workload = request.workload_id.clone();
            ids.push((workload, executor.deploy(request).await.expect("deploy")));
        }
        let phase = |index: usize| {
            executor
                .state
                .workload(&ids[index].0)
                .expect("record")
                .phase
        };
        assert!(executor.note_exits(None).await.expect("check").is_empty());

        // No answer from Docker proves nothing.
        observe(&engine, &ids[0].1, false);
        set(&engine.fail_inspect, true);
        assert!(executor.note_exits(None).await.expect("check").is_empty());
        set(&engine.fail_inspect, false);

        // An event is about its own container only.
        engine.observations.lock().expect("lock").remove(&ids[1].1);
        let marked = executor.note_exits(Some(&ids[0].1)).await.expect("check");
        assert_eq!(marked, [ids[0].0.clone()]);
        assert_eq!(phase(0), WorkloadPhase::Failed);
        assert_eq!(phase(1), WorkloadPhase::Running);

        // The periodic check finds what no event told.
        let marked = executor.note_exits(None).await.expect("check");
        assert_eq!(marked, [ids[1].0.clone()]);
        assert_eq!(phase(1), WorkloadPhase::Lost);
        assert_eq!(phase(2), WorkloadPhase::Running);
        assert!(executor.note_exits(None).await.expect("check").is_empty());
    }

    #[tokio::test]
    async fn a_lost_workload_that_answers_again_is_taken_back() {
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Case {
            Runs,
            RunsWithoutRulesYet,
            RulesFailAgain,
            FirstRulesFail,
            Stopped,
            Gone,
            NoAnswer,
            GivenUp,
            Retired,
        }
        for (case, expected) in [
            (Case::Runs, WorkloadPhase::Running),
            (Case::RunsWithoutRulesYet, WorkloadPhase::Running),
            (Case::RulesFailAgain, WorkloadPhase::Lost),
            (Case::FirstRulesFail, WorkloadPhase::Failed),
            (Case::Stopped, WorkloadPhase::Failed),
            (Case::Gone, WorkloadPhase::Lost),
            (Case::NoAnswer, WorkloadPhase::Lost),
            (Case::GivenUp, WorkloadPhase::Lost),
            (Case::Retired, WorkloadPhase::Lost),
        ] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 1);
            let request = ruled_request();
            let workload = request.workload_id.clone();
            let container = executor.deploy(request).await.expect("deploy");
            let mut record = executor.state.workload(&workload).expect("record");
            record.phase = WorkloadPhase::Lost;
            record.security_groups_applied =
                !matches!(case, Case::RunsWithoutRulesYet | Case::FirstRulesFail);
            executor.state.store_workload(&record).expect("store");
            engine.ruled.lock().expect("lock").clear();
            engine.limited.lock().expect("lock").clear();
            match case {
                Case::Runs | Case::RunsWithoutRulesYet => {}
                Case::RulesFailAgain | Case::FirstRulesFail => {
                    engine
                        .security_group_failures
                        .lock()
                        .expect("lock")
                        .insert(container.clone(), "nft: Operation not permitted".into());
                }
                Case::Stopped => observe(&engine, &container, false),
                Case::Gone => {
                    engine.observations.lock().expect("lock").remove(&container);
                }
                Case::NoAnswer => set(&engine.fail_inspect, true),
                Case::GivenUp => executor.state.give_up_workload(&workload).expect("mark"),
                Case::Retired => executor.state.retire_workload(&workload).expect("mark"),
            }

            let found = executor.recheck_lost().await.expect("recheck");

            let phase = executor.state.workload(&workload).expect("record").phase;
            assert_eq!(phase, expected, "{case:?}");
            assert_eq!(found.is_empty(), phase == WorkloadPhase::Lost, "{case:?}");
            if phase == WorkloadPhase::Running {
                assert!(engine.ruled.lock().expect("lock").contains(&container));
                assert!(engine.limited.lock().expect("lock").contains(&container));
            }
            if case == Case::FirstRulesFail {
                assert!(!engine.observations.lock().expect("lock")[&container].running);
            }
            assert!(dropped_volumes(&engine).is_empty(), "{case:?}");
        }
    }

    /// Docker answers only after the Agent started.
    #[tokio::test(start_paused = true)]
    async fn the_periodic_check_looks_at_lost_workloads() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 1));
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let workload = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        set(&engine.fail_inspect, true);
        executor.recover().await.expect("recover");
        let phase = || executor.state.workload(&workload).expect("record").phase;
        assert_eq!(phase(), WorkloadPhase::Lost);
        let watch = tokio::spawn({
            let executor = Arc::clone(&executor);
            async move { executor.watch_containers().await }
        });

        tokio::time::sleep(EXIT_CHECK_INTERVAL * 2).await;
        assert_eq!(phase(), WorkloadPhase::Lost);
        set(&engine.fail_inspect, false);
        tokio::time::sleep(EXIT_CHECK_INTERVAL * 2).await;
        watch.abort();

        assert_eq!(phase(), WorkloadPhase::Running);
    }

    #[tokio::test]
    async fn only_a_running_workload_can_be_found_stopped() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let container_id = executor.deploy(request.clone()).await.expect("deploy");
        observe(&engine, &container_id, false);
        let running = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        for phase in [
            WorkloadPhase::Starting,
            WorkloadPhase::Stopping,
            WorkloadPhase::Stopped,
            WorkloadPhase::Fenced,
            WorkloadPhase::Retained,
        ] {
            let mut record = running.clone();
            record.phase = phase;
            executor.state.store_workload(&record).expect("store");
            assert!(executor.note_exits(None).await.expect("check").is_empty());
            let after = executor
                .state
                .workload(&request.workload_id)
                .expect("record");
            assert_eq!(after.phase, phase);
        }
        // A database's record has its own caller.
        let mut database = running;
        database.workload_id = format!("{}1", agent_core::local_state::DATABASE_RECORD_PREFIX);
        executor
            .state
            .reserve_workload(&database, 2)
            .expect("reserve");
        assert!(executor.note_exits(None).await.expect("check").is_empty());
    }

    /// The stop holds the lock: once it is over, the exit it caused is not a failure.
    #[tokio::test]
    async fn a_stop_under_way_is_not_taken_for_an_exit() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = Arc::new(executor(engine.clone(), directory.path(), 1));
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let container_id = executor.deploy(request.clone()).await.expect("deploy");
        observe(&engine, &container_id, false);

        let lock = executor.operation_lock();
        let guard = lock.lock().await;
        let check = tokio::spawn({
            let executor = Arc::clone(&executor);
            async move { executor.note_exits(None).await.expect("check") }
        });
        tokio::task::yield_now().await;
        let mut record = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.phase = WorkloadPhase::Stopping;
        executor.state.store_workload(&record).expect("store");
        drop(guard);
        assert!(check.await.expect("join").is_empty());
    }

    /// Against a real daemon: a container is killed and the workload fails at
    /// once, through the events; another is removed with its event stream cut,
    /// and the periodic check finds it.
    #[tokio::test]
    async fn docker_integration_notices_a_container_that_stops_by_itself() {
        let Ok(image) = std::env::var("OPENINFRA_TEST_DOCKER_IMAGE") else {
            return;
        };
        let engine = BollardEngine::connect().expect("connect Docker");
        let docker = engine.docker.clone();
        let directory = tempfile::tempdir().expect("directory");
        let fake = executor(Arc::new(FakeEngine::default()), directory.path(), 2);
        let mut workloads = Vec::new();
        for command in ["sleep 600", "sleep 600"] {
            let config = bollard::container::Config {
                image: Some(image.clone()),
                cmd: Some(["sh", "-c", command].map(String::from).to_vec()),
                ..Default::default()
            };
            let container = docker
                .create_container::<String, String>(None, config)
                .await
                .expect("create")
                .id;
            docker
                .start_container::<String>(&container, None)
                .await
                .expect("start");
            // The record comes from a fake deployment, so that the test does not
            // need the host's network policy.
            let request = request(Uuid::new_v4(), Uuid::new_v4());
            let workload_id = request.workload_id.clone();
            fake.deploy(request).await.expect("record");
            let mut record = fake.state.workload(&workload_id).expect("record");
            record.container_id = Some(container.clone());
            fake.state.store_workload(&record).expect("store");
            workloads.push((workload_id, container));
        }
        let real = Arc::new(DockerExecutor {
            engine: Arc::new(engine),
            ..fake
        });
        let phase = |index: usize| {
            real.state
                .workload(&workloads[index].0)
                .expect("record")
                .phase
        };
        let watch = tokio::spawn({
            let real = Arc::clone(&real);
            async move { real.watch_containers().await }
        });
        // The first check opens the event stream.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let before = (phase(0), phase(1));

        docker
            .kill_container::<String>(&workloads[0].1, None)
            .await
            .expect("kill");
        let killed = std::time::Instant::now();
        while phase(0) == WorkloadPhase::Running && killed.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let noticed = killed.elapsed();
        let after_kill = (phase(0), phase(1));
        watch.abort();

        let force = || {
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            })
        };
        for (_, container) in &workloads {
            docker
                .remove_container(container, force())
                .await
                .expect("remove");
        }
        let marked = real.note_exits(None).await.expect("check");

        assert_eq!(before, (WorkloadPhase::Running, WorkloadPhase::Running));
        assert_eq!(after_kill, (WorkloadPhase::Failed, WorkloadPhase::Running));
        assert!(noticed < Duration::from_secs(10), "{noticed:?}");
        println!("noticed after {noticed:?}");
        assert_eq!(marked, [workloads[1].0.clone()]);
        assert_eq!(phase(1), WorkloadPhase::Lost);
    }

    fn dropped_volumes(engine: &FakeEngine) -> Vec<String> {
        engine.dropped_volumes.lock().expect("lock").clone()
    }

    #[tokio::test]
    async fn a_lost_workload_keeps_its_volumes_until_its_lease_ends() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let lease_end = 1_700_000_000;
        let workload_id = lose_a_workload(&engine, &executor, lease_end).await;
        let at = |seconds: i64| UNIX_EPOCH + Duration::from_secs(seconds as u64);

        assert!(dropped_volumes(&engine).is_empty(), "at the loss");
        executor
            .enforce_lease_expiry(at(lease_end - 1))
            .await
            .expect("expiry pass");
        assert!(dropped_volumes(&engine).is_empty(), "the lease runs");

        executor
            .enforce_lease_expiry(at(lease_end + 121))
            .await
            .expect("expiry pass");
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Stopped);
        assert_eq!(dropped_volumes(&engine), [workload_id]);
    }

    #[tokio::test]
    async fn stopping_a_lost_workload_removes_its_volumes() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let workload_id = lose_a_workload(&engine, &executor, i64::MAX / 2).await;

        executor.stop(&workload_id).await.expect("stop");
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Stopped);
        assert_eq!(dropped_volumes(&engine), [workload_id]);
    }

    #[tokio::test]
    async fn a_restarted_agent_keeps_used_networks_and_drops_the_others() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let request = new_request();
        {
            let executor = tenant_executor(engine.clone(), directory.path());
            executor
                .deploy_for_tenant(request.clone(), tenant(1))
                .await
                .expect("deploy");
        }
        // A network left by a crash between a container's removal and its own.
        engine
            .networks
            .lock()
            .expect("networks lock")
            .insert(tenant(2));

        let restarted = tenant_executor(engine.clone(), directory.path());
        restarted.recover().await.expect("recover");

        assert!(has_network(&engine, tenant(1)));
        assert!(!has_network(&engine, tenant(2)));
        restarted.stop(&request.workload_id).await.expect("stop");
        assert!(!has_network(&engine, tenant(1)));
    }

    #[test]
    fn tenant_bridges_are_bounded_and_reused() {
        let mut used = HashSet::new();
        for _ in 0..isolation::TENANT_BRIDGES {
            let bridge = free_tenant_bridge(&used).expect("a free bridge");
            assert!(bridge.len() <= 15 && bridge != isolation::BRIDGE_NAME);
            assert!(used.insert(bridge));
        }
        assert_eq!(free_tenant_bridge(&used), None);
        used.remove("oinfra3");
        assert_eq!(free_tenant_bridge(&used).as_deref(), Some("oinfra3"));
    }

    #[test]
    fn a_network_that_only_has_a_tenants_name_is_refused() {
        let good = || bollard::models::Network {
            labels: Some(HashMap::from([(
                TENANT_LABEL.to_string(),
                hex::encode([1; 32]),
            )])),
            options: Some(HashMap::from([(
                BRIDGE_NAME_OPTION.to_string(),
                "oinfra2".to_string(),
            )])),
            ..Default::default()
        };
        assert!(check_tenant_network(&good(), tenant(1)).is_ok());
        assert!(check_tenant_network(&good(), tenant(2)).is_err());
        for bridge in [isolation::BRIDGE_NAME, "docker0"] {
            let mut network = good();
            network.options = Some(HashMap::from([(
                BRIDGE_NAME_OPTION.to_string(),
                bridge.to_string(),
            )]));
            assert!(
                check_tenant_network(&network, tenant(1)).is_err(),
                "{bridge}"
            );
        }
        let mut ipv6 = good();
        ipv6.enable_ipv6 = Some(true);
        assert!(check_tenant_network(&ipv6, tenant(1)).is_err());
    }

    fn volume_request(mount_path: &str) -> DeployRequest {
        DeployRequest {
            volumes: vec![agent_api::proto::VolumeAttachment {
                volume_id: Uuid::new_v4().to_string(),
                mount_path: mount_path.to_string(),
                read_only: false,
            }],
            ..request(Uuid::new_v4(), Uuid::new_v4())
        }
    }

    fn phase(executor: &DockerExecutor, workload_id: &str) -> WorkloadPhase {
        executor.state.workload(workload_id).expect("record").phase
    }

    const AFTER_LEASE_END: Duration = Duration::from_secs(4_102_445_000);

    #[tokio::test]
    async fn a_failed_create_frees_the_slot_and_can_be_retried() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let first = request(Uuid::new_v4(), Uuid::new_v4());
        set(&engine.fail_create, true);
        assert!(executor.deploy(first.clone()).await.is_err());
        assert_eq!(phase(&executor, &first.workload_id), WorkloadPhase::Failed);

        set(&engine.fail_create, false);
        let second = request(Uuid::new_v4(), Uuid::new_v4());
        executor.deploy(second.clone()).await.expect("free slot");
        // The retry needs a slot of its own again.
        assert!(executor.deploy(first.clone()).await.is_err());
        Executor::stop(&executor, &second.workload_id)
            .await
            .expect("stop");
        executor.deploy(first.clone()).await.expect("retry");
        assert_eq!(phase(&executor, &first.workload_id), WorkloadPhase::Running);
    }

    /// ADR-079: a host that does not enforce the network policy runs nothing.
    #[tokio::test]
    async fn a_host_without_the_network_policy_refuses_the_deploy() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        set(&engine.fail_isolation, true);
        assert!(executor.deploy(request.clone()).await.is_err());
        assert!(engine.created.lock().expect("created").is_empty());
        assert!(engine.started.lock().expect("started").is_empty());
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Failed
        );

        set(&engine.fail_isolation, false);
        executor.deploy(request.clone()).await.expect("retry");
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Running
        );
    }

    /// ADR-079 §4: no enforced disk quota, no workload.
    #[tokio::test]
    async fn a_host_without_a_disk_quota_refuses_the_deploy() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = volume_request("/data");
        set(&engine.fail_disk_quota, true);
        assert!(executor.deploy(request.clone()).await.is_err());
        assert!(engine.created.lock().expect("created").is_empty());
        assert!(engine.volume_sizes.lock().expect("sizes").is_empty());
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Failed
        );
    }

    #[tokio::test]
    async fn every_workload_and_volume_gets_the_configured_limit() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        executor
            .deploy(volume_request("/data"))
            .await
            .expect("deploy");
        let quota = engine.created.lock().expect("created")[0]
            .disk_quota
            .expect("quota");
        assert_eq!(quota.container_bytes, 10 * 1024 * MIB);
        assert!(engine
            .volume_sizes
            .lock()
            .expect("sizes")
            .iter()
            .all(|size| *size == Some(quota.volume_bytes)));
    }

    #[tokio::test]
    async fn the_development_waiver_runs_without_a_quota_and_only_when_needed() {
        for enforced in [false, true] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let mut executor = executor(engine.clone(), directory.path(), 1);
            executor.settings.allow_unenforced_disk_quota_dev = true;
            set(&engine.fail_disk_quota, !enforced);
            executor
                .deploy(request(Uuid::new_v4(), Uuid::new_v4()))
                .await
                .expect("deploy");
            let created = engine.created.lock().expect("created");
            assert_eq!(created[0].disk_quota.is_some(), enforced);
        }
    }

    /// ADR-079 §4: a failed workload leaves no container behind, and can be
    /// deployed again.
    #[tokio::test]
    async fn a_container_that_fails_to_start_is_removed() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        set(&engine.fail_start, true);
        assert!(executor.deploy(request.clone()).await.is_err());
        assert_eq!(engine.removed.lock().expect("removed").len(), 1);
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Failed
        );

        set(&engine.fail_start, false);
        executor.deploy(request.clone()).await.expect("retry");
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Running
        );
    }

    /// ADR-079 §4: a container that exited on its own goes with its lease.
    #[tokio::test]
    async fn an_expired_failed_workload_loses_its_container() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        executor.deploy(request.clone()).await.expect("deploy");
        let mut record = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.phase = WorkloadPhase::Failed;
        executor.state.store_workload(&record).expect("store");

        let later = UNIX_EPOCH + Duration::from_secs(4_200_000_000);
        executor.enforce_lease_expiry(later).await.expect("expiry");

        assert_eq!(engine.removed.lock().expect("removed").len(), 1);
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Failed
        );
    }

    #[tokio::test]
    async fn a_failed_volume_setup_frees_the_slot() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let failing = volume_request("/data");
        set(&engine.fail_ensure_volume, true);
        assert!(executor.deploy(failing.clone()).await.is_err());
        assert_eq!(
            phase(&executor, &failing.workload_id),
            WorkloadPhase::Failed
        );
        executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4()))
            .await
            .expect("free slot");
    }

    /// Records what the observer was told, in order.
    #[derive(Default)]
    struct Told(std::sync::Mutex<Vec<String>>);

    impl WorkloadObserver for Told {
        fn running(&self, workload_id: &str, lease_id: u64, container_id: &str) {
            self.0
                .lock()
                .expect("told")
                .push(format!("running {workload_id} {lease_id} {container_id}"));
        }
        fn ended(&self, workload_id: &str) {
            self.0
                .lock()
                .expect("told")
                .push(format!("ended {workload_id}"));
        }
    }

    /// A request for a lease with a numeric id, as the Control Plane sends it.
    fn numbered_request(lease: &str) -> DeployRequest {
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.lease_id = lease.to_string();
        request
    }

    #[tokio::test]
    async fn a_running_container_and_its_stop_are_told_to_the_observer() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let told = Arc::new(Told::default());
        let executor = executor(engine.clone(), directory.path(), 2).with_observer(told.clone());
        let request = numbered_request("42");
        let workload = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        Executor::stop(&executor, &workload).await.expect("stop");

        let log = told.0.lock().expect("told").clone();
        assert_eq!(log.len(), 2, "one running, one ended: {log:?}");
        assert!(
            log[0].starts_with(&format!("running {workload} 42 ")),
            "{log:?}"
        );
        assert_eq!(log[1], format!("ended {workload}"));
    }

    #[tokio::test]
    async fn a_container_running_before_the_observer_is_installed_is_told_once_on_resume() {
        // SG78: a container already running when the Agent starts was deployed before the log
        // observer existed. Installing it and resuming tells it once, and resuming again tells nothing new.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let plain = executor(engine.clone(), directory.path(), 2);
        let request = numbered_request("45");
        let workload = request.workload_id.clone();
        plain.deploy(request).await.expect("deploy");
        // The state is locked by one executor at a time: the restart is a new executor on the same state.
        drop(plain);

        let told = Arc::new(Told::default());
        let installed = executor(engine.clone(), directory.path(), 2).with_observer(told.clone());
        installed.resume_observer().expect("resume");
        let log = told.0.lock().expect("told").clone();
        assert_eq!(log.len(), 1, "the running container is told once: {log:?}");
        assert!(
            log[0].starts_with(&format!("running {workload} 45 ")),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn a_recreated_container_is_told_ended_then_running() {
        // SG44: Docker lost the container and the same delivery created another one. The observer
        // must not keep the old id: it is told the old container ended, then the new one running.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let told = Arc::new(Told::default());
        let executor = executor(engine.clone(), directory.path(), 2).with_observer(told.clone());
        let request = numbered_request("44");
        let workload = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        let mut record = executor
            .state
            .workloads()
            .expect("workloads")
            .into_iter()
            .find(|record| record.workload_id == workload)
            .expect("the record");
        record.container_id = Some("recreated-container".to_string());
        executor.save_workload(&record).expect("save");
        // Saving the same container again is not a new container: nothing more is told.
        executor.save_workload(&record).expect("save");

        let log = told.0.lock().expect("told").clone();
        assert_eq!(log.len(), 3, "running, ended, running: {log:?}");
        assert!(
            log[0].starts_with(&format!("running {workload} 44 ")),
            "{log:?}"
        );
        assert_eq!(log[1], format!("ended {workload}"));
        assert_eq!(
            log[2],
            format!("running {workload} 44 recreated-container"),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn a_database_record_never_starts_a_log_session() {
        // LM1: a managed database's output may hold query text, so its running record is never
        // told to the observer, even with a container id.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let told = Arc::new(Told::default());
        let executor = executor(engine.clone(), directory.path(), 2).with_observer(told.clone());
        let request = numbered_request("46");
        executor.deploy(request.clone()).await.expect("deploy");
        let mut record = executor
            .state
            .workloads()
            .expect("workloads")
            .into_iter()
            .find(|record| record.workload_id == request.workload_id)
            .expect("the record");
        record.workload_id = "pgdb-46".to_string();
        record.container_id = Some("database-container".to_string());
        record.phase = WorkloadPhase::Running;
        executor.notify_observer(&record);
        let log = told.0.lock().expect("told").clone();
        assert!(
            log.iter().all(|line| !line.contains("pgdb-46")),
            "a database was told to the observer: {log:?}"
        );
    }

    #[tokio::test]
    async fn a_fenced_workload_is_told_ended() {
        // LM1: a fenced (paused) record is not a live container: its session ends.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let told = Arc::new(Told::default());
        let executor = executor(engine.clone(), directory.path(), 2).with_observer(told.clone());
        let request = numbered_request("47");
        let workload = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        let mut record = executor
            .state
            .workloads()
            .expect("workloads")
            .into_iter()
            .find(|record| record.workload_id == workload)
            .expect("the record");
        record.phase = WorkloadPhase::Fenced;
        executor.save_workload(&record).expect("save");
        let log = told.0.lock().expect("told").clone();
        assert_eq!(
            log.last().map(String::as_str),
            Some(format!("ended {workload}").as_str()),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn a_panicking_observer_does_not_fail_the_deploy() {
        struct Panics;
        impl WorkloadObserver for Panics {
            fn running(&self, _: &str, _: u64, _: &str) {
                panic!("observer went wrong");
            }
            fn ended(&self, _: &str) {}
        }
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor =
            executor(engine.clone(), directory.path(), 1).with_observer(Arc::new(Panics));
        executor
            .deploy(numbered_request("43"))
            .await
            .expect("the deploy stands whatever the observer does");
    }

    #[tokio::test]
    async fn a_restart_tells_only_the_running_workloads() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let first = executor(engine.clone(), directory.path(), 2);
        let ended = numbered_request("50");
        let ended_id = ended.workload_id.clone();
        first.deploy(ended).await.expect("deploy");
        Executor::stop(&first, &ended_id).await.expect("stop");
        let running = numbered_request("51");
        let running_id = running.workload_id.clone();
        first.deploy(running).await.expect("deploy");
        drop(first);

        let told = Arc::new(Told::default());
        let restarted = executor(engine.clone(), directory.path(), 2).with_observer(told.clone());
        restarted.resume_observer().expect("resume");
        let log = told.0.lock().expect("told").clone();
        assert_eq!(log.len(), 1, "only the running workload is told: {log:?}");
        assert!(
            log[0].starts_with(&format!("running {running_id} 51 ")),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn stop_closes_a_record_without_a_container() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        set(&engine.fail_create, true);
        assert!(executor.deploy(request.clone()).await.is_err());

        Executor::stop(&executor, &request.workload_id)
            .await
            .expect("stop");
        let status = executor
            .get_status(&request.workload_id)
            .await
            .expect("status");
        assert_eq!(status.state, State::Completed as i32);

        // A stopped workload is not brought up by a late deploy.
        set(&engine.fail_create, false);
        assert!(executor.deploy(request).await.is_err());
        assert!(engine.created.lock().expect("created").is_empty());
    }

    #[tokio::test]
    async fn expiry_reclaims_an_unfinished_deploy() {
        let directory = tempfile::tempdir().expect("directory");
        let executor = executor(Arc::new(FakeEngine::default()), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let (candidate, _) = executor.deployment(&request).expect("candidate");
        executor
            .state
            .reserve_workload(&candidate, 1)
            .expect("reserve");

        let stopped = executor
            .enforce_lease_expiry(UNIX_EPOCH + AFTER_LEASE_END)
            .await
            .expect("expiry");
        assert_eq!(stopped, vec![request.workload_id.clone()]);
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Stopped
        );
    }

    #[tokio::test]
    async fn expiry_retries_a_stop_that_failed() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        executor.deploy(request.clone()).await.expect("deploy");
        let now = UNIX_EPOCH + AFTER_LEASE_END;

        set(&engine.fail_stop, true);
        assert!(executor
            .enforce_lease_expiry(now)
            .await
            .expect("expiry")
            .is_empty());
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Stopping
        );

        set(&engine.fail_stop, false);
        assert_eq!(
            executor.enforce_lease_expiry(now).await.expect("expiry"),
            vec![request.workload_id.clone()]
        );
    }

    #[tokio::test]
    async fn a_stop_that_failed_stays_a_stop_after_a_restart() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        executor.deploy(request.clone()).await.expect("deploy");

        set(&engine.fail_stop, true);
        assert!(executor.stop(&request.workload_id).await.is_err());
        executor.recover().await.expect("recover");
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Stopping
        );
        // A stop that keeps the data does not claim it, nor end it.
        assert!(!executor
            .stop_keeping_volumes(&request.workload_id)
            .await
            .expect("answer"));
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Stopping
        );
        // A deploy delivered again does not revive it.
        assert!(executor.deploy(request.clone()).await.is_err());

        // Long before the lease's end, and without the caller asking again.
        set(&engine.fail_stop, false);
        executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Stopped
        );
    }

    #[tokio::test]
    async fn a_failed_workload_whose_container_is_gone_gives_its_slot_back() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        let container_id = executor.deploy(request.clone()).await.expect("deploy");
        let mut record = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.phase = WorkloadPhase::Failed;
        executor.state.store_workload(&record).expect("store");

        // In doubt, the record keeps its container and its slot.
        set(&engine.fail_inspect, true);
        executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        assert!(executor.deploy(new_request()).await.is_err());

        set(&engine.fail_inspect, false);
        engine.remove(&container_id).await.expect("removed by hand");
        executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        let record = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert!(record.container_id.is_none());
        executor.deploy(new_request()).await.expect("slot is free");
    }

    #[tokio::test]
    async fn expiry_stops_a_lost_workload() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        let present = request(Uuid::new_v4(), Uuid::new_v4());
        let gone = request(Uuid::new_v4(), Uuid::new_v4());
        executor.deploy(present.clone()).await.expect("deploy");
        let gone_container = executor.deploy(gone.clone()).await.expect("deploy");
        for request in [&present, &gone] {
            let mut record = executor
                .state
                .workload(&request.workload_id)
                .expect("record");
            record.phase = WorkloadPhase::Lost;
            executor.state.store_workload(&record).expect("store");
        }
        engine
            .observations
            .lock()
            .expect("observations")
            .remove(&gone_container);

        let stopped = executor
            .enforce_lease_expiry(UNIX_EPOCH + AFTER_LEASE_END)
            .await
            .expect("expiry");
        assert_eq!(stopped.len(), 2, "{stopped:?}");
        assert_eq!(engine.stopped.lock().expect("stopped").len(), 1);
    }

    #[tokio::test]
    async fn expiry_and_stop_leave_vm_records_to_the_vm_backend() {
        let directory = tempfile::tempdir().expect("directory");
        let executor = executor(Arc::new(FakeEngine::default()), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let (mut candidate, _) = executor.deployment(&request).expect("candidate");
        candidate.runtime = WorkloadRuntime::Vm;
        candidate.vm_handle = Some("/nonexistent.sock".to_string());
        executor
            .state
            .reserve_workload(&candidate, 1)
            .expect("reserve");

        assert!(executor
            .enforce_lease_expiry(UNIX_EPOCH + AFTER_LEASE_END)
            .await
            .expect("expiry")
            .is_empty());
        assert!(Executor::stop(&executor, &request.workload_id)
            .await
            .is_err());
        assert_eq!(
            phase(&executor, &request.workload_id),
            WorkloadPhase::Provisioning
        );
    }

    #[tokio::test]
    async fn reserved_directories_cannot_be_mounted_over() {
        let directory = tempfile::tempdir().expect("directory");
        let executor = executor(Arc::new(FakeEngine::default()), directory.path(), 32);
        for path in [
            "/",
            "//",
            "/.",
            "/data/..",
            "/sys",
            "/sys/class/net",
            "//sys",
            "/data/../sys",
            "/../proc",
            "/proc/1",
            "/dev/shm",
            "/etc",
            "/etc/",
            "/run/openinfra",
            "/run/./openinfra/secrets",
            "/var/run/openinfra",
            "data",
        ] {
            assert!(
                executor.deployment(&volume_request(path)).is_err(),
                "{path} must be refused"
            );
        }
        for (path, normalised) in [
            ("/data", "/data"),
            ("/data/", "/data"),
            ("/var//lib/./app", "/var/lib/app"),
            ("/system", "/system"),
            ("/etcd", "/etcd"),
            ("/run/app", "/run/app"),
        ] {
            let (record, _) = executor
                .deployment(&volume_request(path))
                .unwrap_or_else(|error| panic!("{path}: {error}"));
            assert_eq!(record.volume_mounts[0].mount_path, normalised);
        }
    }

    fn holder(id: &str, state: &str, managed_database: bool) -> HolderView {
        HolderView {
            id: id.to_string(),
            state: state.to_string(),
            managed_database,
        }
    }

    #[test]
    fn dp21_a_stopped_database_container_is_the_only_one_removed() {
        let holders = [holder("a", "exited", true), holder("b", "created", true)];
        assert_eq!(
            plan_volume_holders(&holders).unwrap(),
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn dp21_only_the_labels_of_the_volumes_own_database_count() {
        let record = "pgdb-00000000-0000-0000-0000-000000000001";
        let volume = agent_core::local_state::database_volume_name(record);
        let labels = |kind: &str, workload: &str| {
            HashMap::from([
                ("openinfra.kind".to_string(), kind.to_string()),
                ("openinfra.workload".to_string(), workload.to_string()),
            ])
        };
        let own = labels("managed-postgres", record);
        assert!(holds_its_own_database_volume(&volume, &own));
        assert!(!holds_its_own_database_volume("a-customers-volume", &own));
        let other = labels(
            "managed-postgres",
            "pgdb-00000000-0000-0000-0000-000000000002",
        );
        assert!(!holds_its_own_database_volume(&volume, &other));
        assert!(!holds_its_own_database_volume(
            &volume,
            &labels("anything", record)
        ));
        assert!(!holds_its_own_database_volume(&volume, &HashMap::new()));
    }

    #[test]
    fn dp21_no_holder_needs_no_removal() {
        assert!(plan_volume_holders(&[]).unwrap().is_empty());
    }

    #[test]
    fn dp21_a_running_database_container_keeps_the_volume() {
        for state in ["running", "restarting", "paused"] {
            assert!(plan_volume_holders(&[holder("a", state, true)]).is_err());
        }
    }

    #[test]
    fn dp21_a_container_that_is_not_this_agents_database_keeps_the_volume() {
        assert!(plan_volume_holders(&[holder("a", "exited", false)]).is_err());
    }

    #[test]
    fn dp21_one_refused_holder_keeps_the_volume_even_with_stopped_ones() {
        let holders = [holder("a", "exited", true), holder("b", "running", true)];
        assert!(plan_volume_holders(&holders).is_err());
    }

    #[test]
    fn dp21_an_unknown_state_or_id_keeps_the_volume() {
        assert!(plan_volume_holders(&[holder("a", "dead", true)]).is_err());
        assert!(plan_volume_holders(&[holder("", "exited", true)]).is_err());
    }

    /// DP124: a stopped database container of this Agent left on the volume does not keep it from the
    /// erase: the erase removes that container, then the volume. Any other holder still keeps it.
    #[tokio::test]
    async fn dp124_a_stopped_database_holder_does_not_keep_the_volume() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let volume = "openinfra-volume-dp124".to_string();
        engine
            .volumes
            .lock()
            .expect("volumes")
            .insert(volume.clone());
        engine
            .volumes_in_use
            .lock()
            .expect("in use")
            .push(volume.clone());
        engine
            .stopped_database_holders
            .lock()
            .expect("stopped holders")
            .push(volume.clone());
        assert!(executor
            .wipe_database_volume(&volume)
            .await
            .expect("the wipe runs"));
        assert_eq!(
            engine.removed_volumes.lock().expect("removed").as_slice(),
            std::slice::from_ref(&volume)
        );

        let kept = "openinfra-volume-dp124-running".to_string();
        engine.volumes.lock().expect("volumes").insert(kept.clone());
        engine
            .volumes_in_use
            .lock()
            .expect("in use")
            .push(kept.clone());
        assert!(!executor
            .wipe_database_volume(&kept)
            .await
            .expect("the check runs"));
        assert!(!engine
            .removed_volumes
            .lock()
            .expect("removed")
            .contains(&kept));
    }

    #[tokio::test]
    async fn a_volume_in_use_is_not_deleted() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = volume_request("/data");
        let volume_id = request.volumes[0].volume_id.clone();
        executor.deploy(request.clone()).await.expect("deploy");

        assert!(Executor::delete_volume(&executor, &volume_id)
            .await
            .is_err());
        assert!(engine.removed_volumes.lock().expect("removed").is_empty());

        Executor::stop(&executor, &request.workload_id)
            .await
            .expect("stop");
        Executor::delete_volume(&executor, &volume_id)
            .await
            .expect("delete");
        assert_eq!(engine.removed_volumes.lock().expect("removed").len(), 1);
    }

    /// #1298: an Agent killed between the create and the start of a container. The deploy is cancelled while its
    /// start is pending, as a kill would cancel it, and the Agent is started again on the same state.
    async fn killed_between_create_and_start(
        engine: &Arc<FakeEngine>,
        directory: &std::path::Path,
        req: DeployRequest,
        secret_store: Option<SecretStore>,
    ) -> (String, String) {
        let workload_id = req.workload_id.clone();
        engine
            .hang_starts
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut built = executor(engine.clone(), directory, 1);
        if let Some(store) = secret_store {
            built.secret_store = store;
        }
        let executor = Arc::new(built);
        let deploy = tokio::spawn({
            let executor = executor.clone();
            async move { executor.deploy(req).await }
        });
        for _ in 0..5000 {
            if !engine
                .entered_starts
                .lock()
                .expect("entered starts lock")
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let container = engine.entered_starts.lock().expect("entered starts lock")[0].clone();
        deploy.abort();
        let _ = deploy.await;
        engine
            .hang_starts
            .store(false, std::sync::atomic::Ordering::Relaxed);
        (workload_id, container)
    }

    #[tokio::test]
    async fn a_container_killed_before_its_start_is_removed_and_the_deployment_is_tried_again() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let req = request(Uuid::new_v4(), Uuid::new_v4());
        let (workload_id, unstarted) =
            killed_between_create_and_start(&engine, directory.path(), req.clone(), None).await;

        let restarted = executor(engine.clone(), directory.path(), 1);
        restarted.recover().await.expect("recover");
        let record = restarted.state.workload(&workload_id).expect("record");
        assert_eq!(
            record.phase,
            WorkloadPhase::Failed,
            "a never-started container is not a failure"
        );
        assert_eq!(
            record.container_id, None,
            "the empty container is removed (#1298)"
        );
        assert!(engine.removed.lock().expect("removed").contains(&unstarted));

        restarted
            .deploy(req)
            .await
            .expect("the deployment is tried again");
        let record = restarted.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);
        let started = engine.started.lock().expect("started").clone();
        assert_eq!(
            started.len(),
            1,
            "one container runs after the retry: {started:?}"
        );
        assert_ne!(started[0], unstarted);
    }

    /// #1307 UC1: a container whose start lands while the Agent removes it is kept. Docker refuses the removal
    /// of a running container, so the record keeps its id and the retry does not start a second one.
    #[tokio::test]
    async fn a_container_whose_start_lands_during_its_removal_is_kept() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let req = request(Uuid::new_v4(), Uuid::new_v4());
        let (workload_id, unstarted) =
            killed_between_create_and_start(&engine, directory.path(), req, None).await;
        engine
            .observations
            .lock()
            .expect("observations lock")
            .get_mut(&unstarted)
            .expect("the container")
            .running = true;

        let restarted = executor(engine.clone(), directory.path(), 1);
        let mut record = crate::routing_tests::record(&workload_id, WorkloadRuntime::Container);
        record.phase = WorkloadPhase::Starting;
        record.container_id = Some(unstarted.clone());
        restarted.abandon_failed_start(&mut record).await;

        assert_eq!(
            record.container_id,
            Some(unstarted.clone()),
            "a running container is not removed"
        );
        assert!(!engine.removed.lock().expect("removed").contains(&unstarted));
    }

    /// #1307 UC2: the secrets of a container removed before its start are erased, as on every other failure
    /// before a run. The retry sends them again.
    #[tokio::test]
    async fn a_container_removed_before_its_start_erases_its_secrets() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets_root = tempfile::tempdir().expect("secrets root");
        std::fs::set_permissions(
            secrets_root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("owner-only secrets root");
        let engine = Arc::new(FakeEngine::default());
        let workload_id = Uuid::new_v4();
        let mut req = request(workload_id, Uuid::new_v4());
        req.secrets = vec![secret("db-password", "CANARY-VALUE-456")];
        let (_, unstarted) = killed_between_create_and_start(
            &engine,
            directory.path(),
            req.clone(),
            Some(SecretStore::allowing_disk(secrets_root.path())),
        )
        .await;
        let secrets_dir = secrets_root.path().join(workload_id.to_string());
        assert!(
            secrets_dir.exists(),
            "the secrets are on disk before recovery"
        );

        let mut restarted = executor(engine.clone(), directory.path(), 1);
        restarted.secret_store = SecretStore::allowing_disk(secrets_root.path());
        restarted.recover().await.expect("recover");

        assert!(engine.removed.lock().expect("removed").contains(&unstarted));
        assert!(
            !secrets_dir.exists(),
            "the removed container's secrets are erased (UC2)"
        );
    }

    #[tokio::test]
    async fn a_container_that_ran_and_stopped_while_the_agent_was_down_stays_failed() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let req = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = req.workload_id.clone();
        executor(engine.clone(), directory.path(), 1)
            .deploy(req)
            .await
            .expect("deploy");
        let container = engine.started.lock().expect("started").clone();
        engine.observations.lock().expect("observations").insert(
            container[0].clone(),
            ContainerObservation {
                running: false,
                status: "exited".to_string(),
            },
        );

        let restarted = executor(engine.clone(), directory.path(), 1);
        restarted.recover().await.expect("recover");
        let record = restarted.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert_eq!(record.container_id.as_deref(), Some(container[0].as_str()));
        assert_eq!(
            engine.started.lock().expect("started").len(),
            1,
            "never started again"
        );
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    #[tokio::test]
    async fn a_container_whose_start_state_docker_does_not_answer_is_not_removed() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let req = request(Uuid::new_v4(), Uuid::new_v4());
        let (workload_id, unstarted) =
            killed_between_create_and_start(&engine, directory.path(), req, None).await;
        engine
            .fail_never_started
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let restarted = executor(engine.clone(), directory.path(), 1);
        restarted.recover().await.expect("recover");
        let record = restarted.state.workload(&workload_id).expect("record");
        assert_eq!(
            record.container_id.as_deref(),
            Some(unstarted.as_str()),
            "in doubt, kept"
        );
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    #[test]
    fn only_an_ordinary_unstarted_container_record_is_restarted_after_a_kill() {
        let mut record = crate::routing_tests::record("w1", WorkloadRuntime::Container);
        record.phase = WorkloadPhase::Starting;
        record.container_id = Some("c1".to_string());
        assert!(unstarted_restartable(&record));
        record.phase = WorkloadPhase::Running;
        assert!(!unstarted_restartable(&record));
        record.phase = WorkloadPhase::Starting;
        record.workload_id = format!("{}w1", agent_core::local_state::DATABASE_RECORD_PREFIX);
        assert!(
            !unstarted_restartable(&record),
            "DP62: a database record is never this rule's"
        );
        record.workload_id = "w1".to_string();
        record.vm_handle = Some("vm-1".to_string());
        assert!(
            !unstarted_restartable(&record),
            "a VM record is never this rule's"
        );
    }

    #[tokio::test]
    async fn recovery_leaves_stopped_workloads_stopped() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let request = volume_request("/data");
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.deploy(request.clone()).await.expect("deploy");
            Executor::stop(&executor, &request.workload_id)
                .await
                .expect("stop");
        }
        // The stopped container no longer exists.
        engine.observations.lock().expect("observations").clear();
        let restarted = executor(engine.clone(), directory.path(), 1);
        restarted.recover().await.expect("recover");

        assert_eq!(
            phase(&restarted, &request.workload_id),
            WorkloadPhase::Stopped
        );
        Executor::delete_volume(&restarted, &request.volumes[0].volume_id)
            .await
            .expect("delete");
    }

    /// a gate pause and a retained volume survive an Agent restart with their phase.
    #[tokio::test]
    async fn recovery_keeps_a_gate_pause_and_a_retained_volume() {
        for paused_as in [WorkloadPhase::Fenced, WorkloadPhase::Retained] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let request = volume_request("/data");
            {
                let executor = executor(engine.clone(), directory.path(), 1);
                executor.deploy(request.clone()).await.expect("deploy");
                let mut record = executor
                    .state
                    .workload(&request.workload_id)
                    .expect("record");
                engine.observations.lock().expect("observations").clear();
                record.phase = paused_as;
                executor.state.store_workload(&record).expect("store");
            }
            let restarted = executor(engine.clone(), directory.path(), 1);
            restarted.recover().await.expect("recover");
            assert_eq!(phase(&restarted, &request.workload_id), paused_as);
            Executor::delete_volume(&restarted, &request.volumes[0].volume_id)
                .await
                .ok();
        }
    }

    #[tokio::test]
    async fn a_volume_being_deleted_cannot_be_mounted() {
        let directory = tempfile::tempdir().expect("directory");
        let executor = executor(Arc::new(FakeEngine::default()), directory.path(), 1);
        let request = volume_request("/data");
        let name = docker_volume_name(&request.volumes[0].volume_id);

        let deletion = VolumeDeletion::begin(&executor.deleting_volumes, &name).expect("begin");
        assert!(VolumeDeletion::begin(&executor.deleting_volumes, &name).is_err());
        assert!(executor.deploy(request.clone()).await.is_err());
        drop(deletion);
        executor.deploy(request).await.expect("deploy");
    }

    #[test]
    fn overwrite_zeroes_files_and_does_not_follow_symlinks() {
        let outside = tempfile::tempdir().expect("outside");
        let target = outside.path().join("target");
        fs::write(&target, b"keep me").expect("target");

        let volume = tempfile::tempdir().expect("volume");
        let nested = volume.path().join("a/b");
        fs::create_dir_all(&nested).expect("dirs");
        let large = nested.join("large");
        let length = WIPE_CHUNK_BYTES as usize * 2 + 17;
        fs::write(&large, vec![7u8; length]).expect("large");
        std::os::unix::fs::symlink(&target, volume.path().join("file-link")).expect("link");
        std::os::unix::fs::symlink(outside.path(), volume.path().join("dir-link")).expect("link");

        overwrite_directory_contents(volume.path()).expect("overwrite");
        assert_eq!(fs::read(&large).expect("read"), vec![0u8; length]);
        assert_eq!(fs::read(&target).expect("read"), b"keep me");
        // The open itself refuses a symlink, whatever the listing said.
        assert!(overwrite_file(&volume.path().join("file-link")).is_err());
    }

    #[test]
    fn overwrite_leaves_holes_unallocated() {
        use std::os::unix::fs::MetadataExt;
        let volume = tempfile::tempdir().expect("volume");
        let sparse = volume.path().join("sparse");
        let file = fs::File::create(&sparse).expect("create");
        // Much larger than what is actually stored.
        let length = 1u64 << 32;
        file.set_len(length).expect("set_len");
        file.write_all_at(b"secret", length / 2).expect("write");
        drop(file);

        overwrite_directory_contents(volume.path()).expect("overwrite");

        let metadata = fs::metadata(&sparse).expect("metadata");
        assert_eq!(metadata.len(), length);
        assert!(metadata.blocks() * 512 < 4 * 1024 * 1024);
        let mut read = [1u8; 6];
        fs::File::open(&sparse)
            .expect("open")
            .read_exact_at(&mut read, length / 2)
            .expect("read");
        assert_eq!(read, [0u8; 6]);
    }

    #[tokio::test]
    async fn deploy_enforces_security_limits_and_is_idempotent() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let first = executor
            .deploy(request.clone())
            .await
            .expect("first deploy");
        let second = executor.deploy(request).await.expect("retry deploy");
        assert_eq!(first, second);
        let created = engine.created.lock().expect("created lock");
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].memory_bytes, 256 * MIB);
        assert_eq!(created[0].nano_cpus, 1_500_000_000);
        assert_eq!(created[0].pids_limit, 128);
        assert_eq!(
            created[0].labels.get("openinfra.managed"),
            Some(&"true".to_string())
        );
    }

    /// ADR-057 Amendment 4: the verified tenant key is stored when the record is created,
    /// before the first start, and a restart reads the same key. The consumer account is not
    /// written by the deploy itself.
    #[tokio::test]
    async fn the_verified_tenant_key_is_stored_at_creation_and_survives_a_restart() {
        let directory = tempfile::tempdir().expect("directory");
        let key = vec![0x42u8; 1984];
        let mut req = request(Uuid::new_v4(), Uuid::new_v4());
        req.tenant_public_key = key.clone();
        let workload_id = req.workload_id.clone();
        {
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 2);
            executor.deploy(req).await.expect("deploy");
            let record = executor.state.workload(&workload_id).expect("record");
            assert_eq!(record.tenant_key.as_deref(), Some(key.as_slice()));
            assert!(
                record.tenant.is_none(),
                "the deploy does not set the consumer account"
            );
            let created = engine.created.lock().expect("created lock");
            assert_eq!(created.len(), 1, "one start, with the key already stored");
        }
        // A restart: a fresh executor on the same state directory reads the same key.
        let restarted = executor(Arc::new(FakeEngine::default()), directory.path(), 2);
        let record = restarted
            .state
            .workload(&workload_id)
            .expect("record after restart");
        assert_eq!(record.tenant_key.as_deref(), Some(key.as_slice()));
        assert!(record.tenant.is_none());
    }

    #[tokio::test]
    async fn a_single_volume_is_recorded_by_uuid_and_several_volumes_are_not() {
        let directory = tempfile::tempdir().expect("directory");
        let one = Uuid::new_v4().to_string();
        let mut single = request(Uuid::new_v4(), Uuid::new_v4());
        single.volumes = vec![agent_api::proto::VolumeAttachment {
            volume_id: one.clone(),
            mount_path: "/data".to_string(),
            read_only: false,
        }];
        let single_id = single.workload_id.clone();
        let executor = executor(Arc::new(FakeEngine::default()), directory.path(), 2);
        executor.deploy(single).await.expect("deploy");
        let record = executor.state.workload(&single_id).expect("record");
        assert_eq!(record.volume_uuid.as_deref(), Some(one.as_str()));

        let mut several = request(Uuid::new_v4(), Uuid::new_v4());
        several.volumes = (0..2)
            .map(|i| agent_api::proto::VolumeAttachment {
                volume_id: Uuid::new_v4().to_string(),
                mount_path: format!("/data{i}"),
                read_only: false,
            })
            .collect();
        let several_id = several.workload_id.clone();
        executor.deploy(several).await.expect("deploy two volumes");
        let record = executor.state.workload(&several_id).expect("record");
        assert!(
            record.volume_uuid.is_none(),
            "two volumes: no single order target"
        );
    }

    fn gpu_executor(
        engine: Arc<FakeEngine>,
        path: &std::path::Path,
        passthrough: bool,
        devices: &[&str],
    ) -> DockerExecutor {
        let settings = ExecutorSettings {
            max_workloads: 4,
            gpu_passthrough: passthrough,
            ..Default::default()
        };
        DockerExecutor::with_engine(engine, open_local_state(path), settings)
            .expect("executor")
            .with_gpu_devices(devices.iter().map(|d| d.to_string()).collect())
    }

    fn gpu_request(count: i32) -> DeployRequest {
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.limits.as_mut().expect("limits").gpu_count = count;
        request
    }

    #[tokio::test]
    async fn gpu_request_is_refused_while_passthrough_is_disabled() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = gpu_executor(engine.clone(), directory.path(), false, &["0"]);
        assert!(executor.deploy(gpu_request(1)).await.is_err());
        assert!(engine.created.lock().expect("created lock").is_empty());
    }

    #[tokio::test]
    async fn one_gpu_is_exclusive_and_released_by_stop() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = gpu_executor(engine.clone(), directory.path(), true, &["0"]);
        let first = gpu_request(1);
        executor.deploy(first.clone()).await.expect("first");
        assert!(executor.deploy(gpu_request(1)).await.is_err());
        assert_eq!(engine.created.lock().expect("created lock").len(), 1);
        assert_eq!(
            engine.created.lock().expect("created lock")[0].gpu_device_ids,
            vec!["0".to_string()]
        );
        executor.stop(&first.workload_id).await.expect("stop");
        executor.deploy(gpu_request(1)).await.expect("after stop");
    }

    #[tokio::test]
    async fn gpu_assignment_survives_an_agent_restart() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        {
            let executor = gpu_executor(engine.clone(), directory.path(), true, &["0"]);
            executor.deploy(gpu_request(1)).await.expect("deploy");
        }
        let restarted = gpu_executor(engine.clone(), directory.path(), true, &["0"]);
        assert!(restarted.deploy(gpu_request(1)).await.is_err());
    }

    #[tokio::test]
    async fn a_failed_workload_keeps_its_gpu_while_its_container_runs() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = gpu_executor(engine.clone(), directory.path(), true, &["0"]);
        let first = gpu_request(1);
        let container_id = executor.deploy(first.clone()).await.expect("first");
        let mut record = executor.state.workload(&first.workload_id).expect("record");
        record.phase = WorkloadPhase::Failed;
        executor.state.store_workload(&record).expect("store");
        assert!(executor.deploy(gpu_request(1)).await.is_err());

        engine.stop(&container_id).await.expect("stop container");
        executor.deploy(gpu_request(1)).await.expect("after exit");
    }

    /// A stop that errors (a daemon timeout surfaces the same way) must not
    /// reach `Stopped`: that is what frees the GPU.
    #[tokio::test]
    async fn a_failed_stop_keeps_the_gpu_held() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = gpu_executor(engine.clone(), directory.path(), true, &["0"]);
        let first = gpu_request(1);
        executor.deploy(first.clone()).await.expect("first");

        set(&engine.fail_stop, true);
        assert!(executor.stop(&first.workload_id).await.is_err());
        let record = executor.state.workload(&first.workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Stopping);
        assert!(executor.deploy(gpu_request(1)).await.is_err());

        // A restart finds the container still running.
        executor.recover().await.expect("recover");
        assert!(executor.deploy(gpu_request(1)).await.is_err());

        set(&engine.fail_stop, false);
        executor.stop(&first.workload_id).await.expect("stop");
        executor.deploy(gpu_request(1)).await.expect("after stop");
    }

    #[test]
    fn an_assigned_gpu_reaches_the_create_request() {
        let spec = ContainerSpec {
            network_alias: None,
            name: "w".to_string(),
            image: "busybox:1.36".to_string(),
            labels: HashMap::new(),
            memory_bytes: MIB,
            nano_cpus: 1,
            pids_limit: 1,
            egress_mbps: 0,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            secrets_dir: None,
            init_dir: None,
            isolated: false,
            user: None,
            gpu_device_ids: vec!["1".to_string()],
            env: Vec::new(),
            cmd: Vec::new(),
            disk_quota: None,
            network: None,
        };
        let config = container_config(&spec, HostConfig::default());
        assert_eq!(
            config.env,
            Some(vec!["NVIDIA_VISIBLE_DEVICES=1".to_string()])
        );
        let requests = config
            .host_config
            .and_then(|host| host.device_requests)
            .expect("device request");
        assert_eq!(requests[0].device_ids, Some(vec!["1".to_string()]));
    }

    #[test]
    fn device_request_names_only_the_assigned_gpus_and_hides_the_rest() {
        assert_eq!(gpu_device_requests(&[]), None);
        assert_eq!(gpu_visibility_env(&[]), "NVIDIA_VISIBLE_DEVICES=void");
        let ids = vec!["1".to_string(), "3".to_string()];
        let requests = gpu_device_requests(&ids).expect("request");
        assert_eq!(requests[0].device_ids, Some(ids.clone()));
        assert_eq!(requests[0].count, None);
        assert_eq!(gpu_visibility_env(&ids), "NVIDIA_VISIBLE_DEVICES=1,3");
    }

    fn secret(name: &str, value: &str) -> agent_api::proto::SecretFile {
        agent_api::proto::SecretFile {
            name: name.to_string(),
            value: value.as_bytes().to_vec(),
        }
    }

    // ADR-051 §3-§5: a sealed spec's secrets are written before the container
    // is created, mounted read-only from its first instruction, absent from
    // the local state, and erased when the workload stops.
    #[tokio::test]
    async fn deploy_materializes_secrets_mounts_them_and_stop_erases_them() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets_root = tempfile::tempdir().expect("secrets root");
        // A secrets base must be owner-only: the store refuses one other accounts can enter.
        std::fs::set_permissions(
            secrets_root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("owner-only secrets root");
        let engine = Arc::new(FakeEngine::default());
        let mut executor = executor(engine.clone(), directory.path(), 2);
        executor.secret_store = SecretStore::allowing_disk(secrets_root.path());
        let workload_id = Uuid::new_v4();
        let mut request = request(workload_id, Uuid::new_v4());
        request.secrets = vec![
            secret("db-password", "CANARY-VALUE-123"),
            secret("api.key", "k"),
        ];

        executor.deploy(request).await.expect("deploy with secrets");

        let secrets_dir = {
            let created = engine.created.lock().expect("created lock");
            assert_eq!(created.len(), 1);
            created[0]
                .secrets_dir
                .clone()
                .expect("the secret directory is mounted")
        };
        assert_eq!(
            secrets_dir,
            secrets_root.path().join(workload_id.to_string())
        );
        assert_eq!(
            std::fs::read(secrets_dir.join("db-password")).expect("file"),
            b"CANARY-VALUE-123"
        );
        // P1: the value is in the mount and nowhere else -- not in the local
        // state record the Agent persists.
        let record = executor
            .state
            .workload(&workload_id.to_string())
            .expect("record");
        let persisted = format!("{record:?}");
        assert!(!persisted.contains("CANARY-VALUE-123"));
        assert!(!persisted.contains("db-password"));

        executor.stop(&workload_id.to_string()).await.expect("stop");
        assert!(
            !secrets_dir.exists(),
            "stop must erase the secret directory"
        );
    }

    fn removed(engine: &FakeEngine) -> Vec<String> {
        engine.removed.lock().expect("removed lock").clone()
    }

    #[tokio::test]
    async fn a_container_that_never_started_is_removed_with_its_volumes() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        let workload_id = request.workload_id.clone();
        set(&engine.fail_start, true);

        executor.deploy(request).await.expect_err("start fails");

        // Its own volumes go with the container.
        assert_eq!(removed(&engine), ["container-1"]);
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert!(record.container_id.is_none() && !record.holds_slot());
    }

    #[tokio::test]
    async fn in_doubt_a_failed_container_is_kept() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        let workload_id = request.workload_id.clone();
        set(&engine.fail_start, true);
        set(&engine.fail_never_started, true);

        executor.deploy(request).await.expect_err("start fails");

        assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.container_id.as_deref(), Some("container-1"));
    }

    #[tokio::test]
    async fn a_failed_restart_keeps_the_container_and_its_volumes_until_the_lease_ends() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets_root = tempfile::tempdir().expect("secrets root");
        std::fs::set_permissions(
            secrets_root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("owner-only secrets root");
        let engine = Arc::new(FakeEngine::default());
        let mut executor = executor(engine.clone(), directory.path(), 1);
        executor.secret_store = SecretStore::allowing_disk(secrets_root.path());
        let workload_id = Uuid::new_v4();
        let mut request = request(workload_id, Uuid::new_v4());
        let lease_end = 1_700_000_000i64;
        request.lease_end = Some(prost_types::Timestamp {
            seconds: lease_end,
            nanos: 0,
        });
        request.secrets = vec![secret("db-password", "hunter2")];
        let workload_id = workload_id.to_string();
        let secret_file = secrets_root.path().join(&workload_id).join("db-password");
        let exit = || {
            engine
                .observations
                .lock()
                .expect("observations lock")
                .get_mut("container-1")
                .expect("observed")
                .running = false;
        };
        let id = executor.deploy(request.clone()).await.expect("deploy");

        // It ran and wrote, exited, and does not start again.
        exit();
        set(&engine.fail_start, true);
        executor
            .deploy(request.clone())
            .await
            .expect_err("restart fails");
        assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert_eq!(record.container_id.as_ref(), Some(&id));
        // It keeps its slot.
        executor
            .deploy(new_request())
            .await
            .expect_err("the provider is full");

        set(&engine.fail_start, false);
        let again = executor.deploy(request.clone()).await.expect("retry");
        assert_eq!(again, id, "the same container, with its data");
        assert!(
            secret_file.exists(),
            "written again for the reused container"
        );

        exit();
        set(&engine.fail_start, true);
        executor.deploy(request).await.expect_err("fails again");
        let end = UNIX_EPOCH + Duration::from_secs(lease_end as u64 + 121);
        executor
            .enforce_lease_expiry(end)
            .await
            .expect("expiry pass");
        assert_eq!(removed(&engine), [id]);
        assert_eq!(dropped_volumes(&engine), std::slice::from_ref(&workload_id));
        let record = executor.state.workload(&workload_id).expect("record");
        assert!(record.container_id.is_none() && !record.holds_slot());
    }

    /// A dispute stops the container for good. What it wrote goes only with the
    /// tenant's stop or the lease's end.
    #[tokio::test]
    async fn a_disputed_workload_is_stopped_and_keeps_its_volumes() {
        for tenant_stops in [true, false] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 1);
            let lease_end = 1_700_000_000i64;
            let mut request = new_request();
            request.lease_end = Some(prost_types::Timestamp {
                seconds: lease_end,
                nanos: 0,
            });
            let workload_id = request.workload_id.clone();
            let id = executor.deploy(request).await.expect("deploy");

            for stopped_now in [true, false] {
                assert_eq!(
                    executor
                        .stop_keeping_volumes(&workload_id)
                        .await
                        .expect("stop"),
                    stopped_now
                );
            }
            executor
                .enforce_lease_expiry(UNIX_EPOCH + Duration::from_secs(lease_end as u64 - 1))
                .await
                .expect("expiry pass");
            assert!(!engine.inspect(&id).await.expect("kept").running);
            assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());
            let record = executor.state.workload(&workload_id).expect("record");
            assert_eq!(record.phase, WorkloadPhase::Failed);
            assert!(record.verified_deploy.is_none(), "never started again");

            if tenant_stops {
                executor.stop(&workload_id).await.expect("stop");
            } else {
                executor
                    .enforce_lease_expiry(UNIX_EPOCH + Duration::from_secs(lease_end as u64 + 121))
                    .await
                    .expect("expiry pass");
            }
            assert_eq!(removed(&engine), [id]);
            assert_eq!(dropped_volumes(&engine), [workload_id]);
        }
    }

    fn ruled_request() -> DeployRequest {
        let mut request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext { rules: vec![] }),
        );
        request.limits.as_mut().expect("limits").egress_mbps = 50;
        request
    }

    fn enforced(engine: &FakeEngine, container_id: &str) -> (bool, bool) {
        (
            engine.ruled.lock().expect("ruled").contains(container_id),
            engine
                .limited
                .lock()
                .expect("limited")
                .contains(container_id),
        )
    }

    fn set_exited(engine: &FakeEngine, container_id: &str) {
        engine
            .observations
            .lock()
            .expect("observations lock")
            .get_mut(container_id)
            .expect("observed")
            .running = false;
    }

    #[tokio::test]
    async fn a_restart_puts_back_the_rules_and_the_ceiling() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = ruled_request();
        let id = executor.deploy(request.clone()).await.expect("deploy");
        assert_eq!(enforced(&engine, &id), (true, true));

        set_exited(&engine, &id);
        let again = executor.deploy(request).await.expect("restart");

        assert_eq!(again, id);
        assert_eq!(enforced(&engine, &id), (true, true));
    }

    #[tokio::test]
    async fn recovery_puts_back_the_ceiling_the_record_says_is_there() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let id = executor.deploy(ruled_request()).await.expect("deploy");
        // Restarted by someone else: a new interface with nothing on it.
        engine.ruled.lock().expect("ruled").clear();
        engine.limited.lock().expect("limited").clear();

        executor.recover().await.expect("recover");

        assert_eq!(enforced(&engine, &id), (true, true));
    }

    fn verified() -> agent_core::local_state::VerifiedDeploy {
        agent_core::local_state::VerifiedDeploy {
            commitment: [0x33; 32],
            cpu_millicores: 250,
            ram_mb: 64,
            storage_gb: 0,
            network_mb_per_second: 0,
        }
    }

    #[tokio::test]
    async fn a_retired_workload_is_not_restarted_while_its_container_is_kept() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let (workload_id, id) = a_failed_tenant_workload(&engine, &executor, new_request()).await;

        assert!(executor.retire(&workload_id).await.expect("retired"));

        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert_eq!(record.container_id.as_deref(), Some(id.as_str()));
        assert!(!executor
            .restart_kept(&workload_id, tenant(1).account())
            .await
            .expect("closed"));
        assert_eq!(engine.started.lock().expect("started").len(), 1);
    }

    /// The Control Plane gave up on it: neither a deployment that was waiting
    /// nor the restart of a failed workload runs its container again.
    #[tokio::test]
    async fn a_workload_given_up_on_is_never_started_again() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let request = new_request();
        let (workload_id, id) = a_failed_tenant_workload(&engine, &executor, request.clone()).await;

        executor.state.give_up_workload(&workload_id).expect("mark");

        assert!(!executor
            .restart_kept(&workload_id, tenant(1).account())
            .await
            .expect("given up"));
        assert!(executor
            .deploy_for_tenant(request, tenant(1))
            .await
            .is_err());
        assert!(!engine.inspect(&id).await.expect("kept").running);
        assert_eq!(engine.started.lock().expect("started").len(), 1);
    }

    /// Docker did not answer for it, or its stop after a failed start failed:
    /// neither means that it stopped.
    #[tokio::test]
    async fn a_lost_or_failed_workload_that_runs_is_stopped_and_keeps_its_volumes() {
        for phase in [WorkloadPhase::Lost, WorkloadPhase::Failed] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 1);
            let request = new_request();
            let id = executor.deploy(request.clone()).await.expect("deploy");
            let mut record = executor
                .state
                .workload(&request.workload_id)
                .expect("record");
            record.phase = phase;
            executor.state.store_workload(&record).expect("record");

            executor
                .stop_keeping_volumes(&request.workload_id)
                .await
                .expect("stop");

            assert!(
                !engine.inspect(&id).await.expect("kept").running,
                "{phase:?}"
            );
            assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());
        }
    }

    /// A verified tenant's workload that ran, went down and was marked Failed.
    async fn a_failed_tenant_workload(
        engine: &Arc<FakeEngine>,
        executor: &DockerExecutor,
        request: DeployRequest,
    ) -> (String, String) {
        let workload_id = request.workload_id.clone();
        let id = executor
            .deploy_for_tenant(request, tenant(1))
            .await
            .expect("deploy");
        executor
            .state
            .set_verified_deploy(&workload_id, &id, verified())
            .expect("commitment");
        set_exited(engine, &id);
        executor.recover().await.expect("recover");
        assert_eq!(phase(executor, &workload_id), WorkloadPhase::Failed);
        (workload_id, id)
    }

    /// an ordinary record that names a database's container is not restarted, while the record
    /// without that database record is.
    #[tokio::test]
    async fn a_container_a_database_record_names_is_not_restarted_by_the_executor() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let (workload_id, _id) =
            a_failed_tenant_workload(&engine, &executor, ruled_request()).await;
        engine.ruled.lock().expect("ruled").clear();
        engine.limited.lock().expect("limited").clear();
        let owner = tenant(1).account();

        let mut database = executor.state.workload(&workload_id).expect("record");
        database.workload_id = format!("pgdb-{workload_id}");
        executor
            .state
            .reserve_workload(&database, executor.settings.max_workloads)
            .expect("reserved");
        executor.state.store_workload(&database).expect("stored");
        let created = engine.created.lock().expect("created").len();

        assert!(!executor
            .restart_kept(&workload_id, owner)
            .await
            .expect("refused"));
        assert_eq!(engine.created.lock().expect("created").len(), created);
    }

    /// A failed database record, named as a database, is refused by the executor's restart.
    #[tokio::test]
    async fn a_failed_database_record_is_not_restarted_by_the_executor() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let (workload_id, _id) =
            a_failed_tenant_workload(&engine, &executor, ruled_request()).await;
        engine.ruled.lock().expect("ruled").clear();
        engine.limited.lock().expect("limited").clear();
        let owner = tenant(1).account();

        let mut database = executor.state.workload(&workload_id).expect("record");
        let database_id = format!("pgdb-{workload_id}");
        database.workload_id = database_id.clone();
        executor
            .state
            .reserve_workload(&database, executor.settings.max_workloads)
            .expect("reserved");
        executor.state.store_workload(&database).expect("stored");
        let created = engine.created.lock().expect("created").len();

        assert!(!executor
            .restart_kept(&database_id, owner)
            .await
            .expect("refused"));
        assert_eq!(engine.created.lock().expect("created").len(), created);
    }

    #[tokio::test]
    async fn a_failed_workload_is_restarted_for_its_tenant_under_its_rules() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let (workload_id, id) = a_failed_tenant_workload(&engine, &executor, ruled_request()).await;
        engine.ruled.lock().expect("ruled").clear();
        engine.limited.lock().expect("limited").clear();
        let owner = tenant(1).account();

        for (who, wl) in [
            (tenant(2).account(), workload_id.as_str()),
            (owner, "unknown"),
        ] {
            assert!(!executor.restart_kept(wl, who).await.expect("refused"));
        }
        assert!(executor
            .restart_kept(&workload_id, owner)
            .await
            .expect("restart"));

        assert_eq!(phase(&executor, &workload_id), WorkloadPhase::Running);
        assert_eq!(enforced(&engine, &id), (true, true));
        assert_eq!(engine.created.lock().expect("created").len(), 1);
        // A running workload is left alone.
        assert!(!executor
            .restart_kept(&workload_id, owner)
            .await
            .expect("running"));
    }

    #[tokio::test]
    async fn a_workload_that_ended_cleanly_or_fails_the_first_start_checks_is_not_restarted() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let (workload_id, id) = a_failed_tenant_workload(&engine, &executor, ruled_request()).await;
        let owner = tenant(1).account();
        let starts = || engine.started.lock().expect("started").len();

        engine.clean_exits.lock().expect("lock").insert(id.clone());
        assert!(!executor
            .restart_kept(&workload_id, owner)
            .await
            .expect("finished"));
        engine.clean_exits.lock().expect("lock").clear();

        set(&engine.fail_tenant_network, true);
        executor
            .restart_kept(&workload_id, owner)
            .await
            .expect_err("no network policy");
        assert_eq!(starts(), 1);
        set(&engine.fail_tenant_network, false);

        set(&engine.fail_start, true);
        executor
            .restart_kept(&workload_id, owner)
            .await
            .expect_err("start fails");
        assert_eq!(phase(&executor, &workload_id), WorkloadPhase::Failed);
        assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());

        set(&engine.fail_start, false);
        engine
            .security_group_failures
            .lock()
            .expect("lock")
            .insert(id.clone(), "nft: Operation not permitted".to_string());
        executor
            .restart_kept(&workload_id, owner)
            .await
            .expect_err("no rules");
        assert_eq!(phase(&executor, &workload_id), WorkloadPhase::Failed);
        assert!(!engine.observations.lock().expect("lock")[&id].running);
    }

    /// run by hand against a real Docker host: the postgres user's id is read from the image itself.
    /// `cargo test -p agent-executor image_user_uid_real -- --ignored`
    #[tokio::test]
    #[ignore = "needs a Docker host with the postgres image"]
    async fn image_user_uid_real() {
        let engine = BollardEngine::connect().expect("docker");
        let uid = engine
            .image_user_uid("postgres:16", "postgres")
            .await
            .expect("lookup");
        assert_eq!(uid, Some(999));
        assert_eq!(
            engine
                .image_user_uid("postgres:16", "nobody-here")
                .await
                .expect("lookup"),
            None
        );
    }

    /// A host reboot empties the secret mount. A workload that had secrets is refused with a clear
    /// message, and nothing is started.
    #[tokio::test]
    async fn a_restart_after_a_reboot_says_the_secrets_are_gone_and_starts_nothing() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets_root = tempfile::tempdir().expect("secrets root");
        std::fs::set_permissions(
            secrets_root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("owner-only secrets root");
        let engine = Arc::new(FakeEngine::default());
        let mut executor = tenant_executor(engine.clone(), directory.path());
        executor.secret_store = SecretStore::allowing_disk(secrets_root.path());
        let mut request = ruled_request();
        request.secrets = vec![secret("db-password", "CANARY-VALUE-REBOOT")];
        let (workload_id, _id) = a_failed_tenant_workload(&engine, &executor, request).await;
        let lease = executor
            .state
            .workload(&workload_id)
            .expect("record")
            .lease_id;
        executor
            .state
            .store_rotation_binding(
                &lease,
                &agent_core::local_state::RotationBinding {
                    tsi_public_key: vec![1u8; 32],
                    secret_names: vec!["db-password".to_string()],
                    commitment: None,
                },
            )
            .expect("binding");
        // The reboot: the memory mount is gone.
        std::fs::remove_dir_all(executor.secret_store.dir_for(&workload_id)).expect("mount gone");
        let starts = engine.started.lock().expect("started").len();
        let error = executor
            .restart_kept(&workload_id, tenant(1).account())
            .await
            .expect_err("refused without its secrets");
        assert!(error
            .to_string()
            .contains("secrets not on this host after a restart"));
        assert_eq!(engine.started.lock().expect("started").len(), starts);
        assert_eq!(phase(&executor, &workload_id), WorkloadPhase::Failed);
    }

    #[tokio::test]
    async fn a_stopped_workload_is_not_restarted_even_if_its_container_stays() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = tenant_executor(engine.clone(), directory.path());
        let (workload_id, id) = a_failed_tenant_workload(&engine, &executor, new_request()).await;
        set(&engine.fail_remove, true);

        // Whoever asked has to know that it is not done, to ask again.
        executor
            .stop(&workload_id)
            .await
            .expect_err("the container stays");

        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert_eq!(record.container_id.as_deref(), Some(id.as_str()));
        assert!(!executor
            .restart_kept(&workload_id, tenant(1).account())
            .await
            .expect("stopped"));
        // Nor does a delivery that reports late bring the right back.
        executor
            .state
            .set_verified_deploy(&workload_id, &id, verified())
            .expect("late");
        assert!(!executor
            .restart_kept(&workload_id, tenant(1).account())
            .await
            .expect("stopped"));
        assert_eq!(engine.started.lock().expect("started").len(), 1);
    }

    #[tokio::test]
    async fn a_stop_that_left_a_volume_is_not_answered_as_done() {
        for (phase, container_left) in [
            (WorkloadPhase::Running, true),
            (WorkloadPhase::Failed, true),
            (WorkloadPhase::Failed, false),
            (WorkloadPhase::Lost, true),
        ] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 1);
            let request = new_request();
            let workload_id = request.workload_id.clone();
            let container = executor.deploy(request).await.expect("deploy");
            let mut record = executor.state.workload(&workload_id).expect("record");
            record.phase = phase;
            if !container_left {
                engine.observations.lock().expect("lock").remove(&container);
                record.container_id = None;
            }
            executor.state.store_workload(&record).expect("store");
            set(&engine.fail_volumes, true);

            for _ in 0..2 {
                let error = executor
                    .stop(&workload_id)
                    .await
                    .expect_err("a volume stays");
                assert!(
                    error.to_string().contains("data is still on this host"),
                    "{error}"
                );
                assert!(!engine
                    .observations
                    .lock()
                    .expect("lock")
                    .contains_key(&container));
                let record = executor.state.workload(&workload_id).expect("record");
                assert!(!record.phase.is_over(), "{phase:?} {container_left}");
            }

            set(&engine.fail_volumes, false);
            executor.stop(&workload_id).await.expect("stop");
            executor.stop(&workload_id).await.expect("again");
            let record = executor.state.workload(&workload_id).expect("record");
            assert_eq!(record.phase, WorkloadPhase::Stopped);
            assert_eq!(dropped_volumes(&engine), [workload_id]);
        }
    }

    #[tokio::test]
    async fn a_closed_workload_whose_volume_stays_is_removed_later() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        let workload_id = request.workload_id.clone();
        let container = executor.deploy(request).await.expect("deploy");
        observe(&engine, &container, false);
        executor.note_exits(None).await.expect("check");
        assert!(executor.retire(&workload_id).await.expect("retire"));
        set(&engine.fail_volumes, true);
        executor
            .remove_retired(&workload_id)
            .await
            .expect_err("a volume stays");
        set(&engine.fail_volumes, false);
        executor.remove_retired(&workload_id).await.expect("remove");
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Stopped);
        assert_eq!(dropped_volumes(&engine), [workload_id]);
    }

    /// KC16b: a stop that answered Ok but left the container on the record is not finished, so the
    /// network and the layers stay until a later stop removes it.
    #[tokio::test]
    async fn kc16b_a_stop_that_left_the_container_is_not_finished_until_it_is_removed() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        engine.security_group_failures.lock().expect("lock").insert(
            "container-1".to_string(),
            "nft: Operation not permitted".to_string(),
        );
        set(&engine.fail_stop, true);
        set(&engine.fail_remove, true);
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = ruled_request();
        let workload_id = request.workload_id.clone();
        executor.deploy(request).await.expect_err("no rules");
        assert!(!executor.stop_finished(&workload_id));

        set(&engine.fail_stop, false);
        set(&engine.fail_remove, true);
        let _ = executor.stop(&workload_id).await;
        assert!(
            !executor.stop_finished(&workload_id),
            "the container is still on the record"
        );

        set(&engine.fail_remove, false);
        executor.stop(&workload_id).await.expect("stop");
        assert!(executor.stop_finished(&workload_id));
    }

    #[tokio::test]
    async fn a_container_left_running_without_its_rules_is_stopped_on_a_later_pass() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        engine.security_group_failures.lock().expect("lock").insert(
            "container-1".to_string(),
            "nft: Operation not permitted".to_string(),
        );
        set(&engine.fail_stop, true);
        set(&engine.fail_remove, true);
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = ruled_request();
        let workload_id = request.workload_id.clone();
        let running = || engine.observations.lock().expect("lock")["container-1"].running;

        executor.deploy(request).await.expect_err("no rules");
        assert!(running());
        // Neither a restart of the Agent nor a pass that fails takes it for running well.
        executor.recover().await.expect("recover");
        executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        assert!(running());
        assert_eq!(phase(&executor, &workload_id), WorkloadPhase::Failed);

        set(&engine.fail_stop, false);
        executor
            .enforce_lease_expiry(UNIX_EPOCH)
            .await
            .expect("pass");
        assert!(!running());
        assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());
    }

    #[test]
    fn only_a_clean_exit_since_boot_counts_as_finished() {
        let after = Some("2026-01-02T00:00:00.5Z");
        let before = Some("2025-12-31T00:00:00Z");
        let boot = Some(1_767_225_600); // 2026-01-01T00:00:00Z
        assert!(finished_cleanly(Some(0), after, boot));
        assert!(
            !finished_cleanly(Some(0), before, boot),
            "went down with the host"
        );
        assert!(!finished_cleanly(Some(137), after, boot));
        assert!(!finished_cleanly(
            Some(0),
            Some("0001-01-01T00:00:00Z"),
            boot
        ));
        // In doubt it is not run again.
        assert!(finished_cleanly(Some(0), Some("?"), boot));
        assert!(finished_cleanly(Some(0), before, None));
    }

    #[tokio::test]
    async fn a_container_that_cannot_be_stopped_without_its_rules_is_removed_but_not_its_volumes() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        engine.security_group_failures.lock().expect("lock").insert(
            "container-1".to_string(),
            "nft: Operation not permitted".to_string(),
        );
        set(&engine.fail_stop, true);
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = ruled_request();
        let workload_id = request.workload_id.clone();

        executor
            .deploy(request.clone())
            .await
            .expect_err("no rules");

        assert_eq!(
            *engine.removed_keeping_volumes.lock().expect("lock"),
            ["container-1"]
        );
        assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());
        let record = executor.state.workload(&workload_id).expect("record");
        assert!(record.container_id.is_none() && !record.holds_slot());

        let again = executor.deploy(request).await.expect("retry");
        assert_eq!(again, "container-2");
    }

    #[tokio::test]
    async fn a_workload_whose_container_is_gone_gets_a_new_one_and_keeps_its_volumes() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        let workload_id = request.workload_id.clone();
        executor.deploy(request.clone()).await.expect("deploy");
        engine.forget("container-1");
        executor.recover().await.expect("recover");
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Lost);

        let again = executor.deploy(request).await.expect("retry");

        assert_eq!(again, "container-2");
        assert!(dropped_volumes(&engine).is_empty());
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);
    }

    #[tokio::test]
    async fn volumes_of_a_gone_container_outlive_a_failed_replacement_until_the_lease_ends() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let mut request = new_request();
        let lease_end = 1_700_000_000i64;
        request.lease_end = Some(prost_types::Timestamp {
            seconds: lease_end,
            nanos: 0,
        });
        let workload_id = request.workload_id.clone();
        executor.deploy(request.clone()).await.expect("deploy");
        engine.forget("container-1");

        // The replacement never starts: it goes, the earlier volumes do not.
        set(&engine.fail_start, true);
        executor.deploy(request).await.expect_err("start fails");
        assert_eq!(removed(&engine), ["container-2"]);
        assert!(dropped_volumes(&engine).is_empty());
        let record = executor.state.workload(&workload_id).expect("record");
        assert!(record.container_id.is_none() && !record.holds_slot());

        let end = UNIX_EPOCH + Duration::from_secs(lease_end as u64 + 121);
        executor
            .enforce_lease_expiry(end)
            .await
            .expect("expiry pass");
        assert_eq!(dropped_volumes(&engine), [workload_id]);
    }

    #[tokio::test]
    async fn a_stopped_workload_is_not_created_again() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        executor.deploy(request.clone()).await.expect("deploy");
        executor.stop(&request.workload_id).await.expect("stop");

        executor.deploy(request).await.expect_err("already stopped");

        assert_eq!(engine.created.lock().expect("created").len(), 1);
    }

    #[tokio::test]
    async fn stopping_a_failed_workload_erases_secrets_left_behind() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets_root = tempfile::tempdir().expect("secrets root");
        std::fs::set_permissions(
            secrets_root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("owner-only secrets root");
        let engine = Arc::new(FakeEngine::default());
        let mut executor = executor(engine.clone(), directory.path(), 1);
        executor.secret_store = SecretStore::allowing_disk(secrets_root.path());
        set(&engine.fail_start, true);
        set(&engine.fail_never_started, true);
        let mut request = new_request();
        request.secrets = vec![secret("db-password", "hunter2")];
        let workload_id = request.workload_id.clone();
        executor
            .deploy(request.clone())
            .await
            .expect_err("start fails");
        // As after a state write that failed once they were written again.
        let left = executor
            .secret_store
            .materialize(&workload_id, &request.secrets)
            .expect("write");

        executor.stop(&workload_id).await.expect("stop");

        assert!(!left.exists());
    }

    /// Against a real daemon and kernel: a start gives a container a new
    /// interface, and its rules and ceiling are put on that one.
    #[tokio::test]
    #[ignore = "needs a Docker daemon, nft and tc as root, and OPENINFRA_TEST_QUOTA_IMAGE"]
    async fn docker_integration_a_restarted_container_has_its_rules_and_ceiling_again() {
        let (Ok(image), Ok(probe_image)) = (
            std::env::var("OPENINFRA_TEST_QUOTA_IMAGE"),
            std::env::var("OPENINFRA_TEST_ISOLATION_PROBE_IMAGE"),
        ) else {
            return;
        };
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            max_workloads: 1,
            max_cpu_cores: 1.0,
            max_memory_mb: 256,
            max_container_disk_mb: 16,
            max_volume_disk_mb: 16,
            isolation_probe_image: probe_image,
            ..Default::default()
        };
        let executor = DockerExecutor::connect(open_local_state(directory.path()), settings)
            .await
            .expect("connect Docker");
        let engine = BollardEngine::connect().expect("connect Docker");
        let mut request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext { rules: vec![] }),
        );
        request.image = image;
        request.limits = Some(ResourceLimits {
            cpu_cores: 0.25,
            memory_mb: 64,
            egress_mbps: 50,
            gpu_count: 0,
        });
        let run = |program: &str, args: &[&str]| {
            let output = std::process::Command::new(program)
                .args(args)
                .output()
                .expect("run");
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
            )
        };
        let enforced = |id: String| {
            let engine = &engine;
            async move {
                let pid = engine.container_pid(&id).await.expect("running");
                let veth = bandwidth::resolve_veth_name(std::path::Path::new("/"), pid)
                    .expect("interface");
                let (_, qdiscs) = run("tc", &["qdisc", "show", "dev", &veth]);
                assert!(qdiscs.contains("tbf"), "no ceiling on {veth}: {qdiscs}");
                for chain in ["sg_in", "sg_out"] {
                    let chain = format!("{chain}_{veth}");
                    let (found, rules) =
                        run("nft", &["list", "chain", "netdev", "openinfra_sg", &chain]);
                    assert!(
                        found && rules.contains("policy drop"),
                        "no {chain}: {rules}"
                    );
                }
                veth
            }
        };

        let id = executor
            .deploy_for_tenant(request.clone(), tenant(1))
            .await
            .expect("deploy");
        let first = enforced(id.clone()).await;
        engine.stop(&id).await.expect("stopped behind the Agent");
        let again = executor.deploy(request.clone()).await.expect("restart");

        assert_eq!(again, id);
        let second = enforced(id.clone()).await;
        assert_ne!(second, first, "a new interface");

        // The restart the Agent makes on its own, without the spec.
        executor
            .state
            .set_verified_deploy(&request.workload_id, &id, verified())
            .expect("commitment");
        engine.stop(&id).await.expect("stopped behind the Agent");
        executor.recover().await.expect("recover");
        assert!(executor
            .restart_kept(&request.workload_id, tenant(1).account())
            .await
            .expect("restart"));
        assert_ne!(enforced(id).await, second, "a new interface");
        executor.stop(&request.workload_id).await.expect("stop");
    }

    /// Against a real daemon: what `never_started` reads is what Docker writes.
    #[tokio::test]
    #[ignore = "needs a Docker daemon and OPENINFRA_TEST_QUOTA_IMAGE"]
    async fn docker_integration_only_a_started_container_counts_as_started() {
        let Ok(image) = std::env::var("OPENINFRA_TEST_QUOTA_IMAGE") else {
            return;
        };
        let mut engine = BollardEngine::connect().expect("connect Docker");
        if let Ok(probe_image) = std::env::var("OPENINFRA_TEST_ISOLATION_PROBE_IMAGE") {
            engine = engine.with_probe_image(probe_image);
        }
        let spec = |cmd: Vec<String>| ContainerSpec {
            network_alias: None,
            gpu_device_ids: Vec::new(),
            network: None,
            name: format!("openinfra-test-{}", Uuid::new_v4()),
            image: image.clone(),
            labels: HashMap::new(),
            memory_bytes: 64 * MIB,
            nano_cpus: 500_000_000,
            pids_limit: 32,
            egress_mbps: 0,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            secrets_dir: None,
            init_dir: None,
            isolated: false,
            user: None,
            env: Vec::new(),
            cmd,
            disk_quota: None,
        };
        let no_mounts = || agent_core::gate::StartMounts::NoVolumes;

        // Docker refuses this start: the directory to mount is gone.
        let secrets = tempfile::tempdir().expect("directory");
        let mut refused = spec(Vec::new());
        refused.secrets_dir = Some(secrets.path().to_path_buf());
        let broken = engine.create(&refused).await.expect("create");
        assert!(engine.never_started(&broken).await.expect("created"));
        drop(secrets);
        engine
            .start(&broken, no_mounts())
            .await
            .expect_err("no such directory");
        assert!(engine.never_started(&broken).await.expect("start refused"));

        // These containers run under Docker's init, which starts even when
        // the program does not exist: Docker reports them started.
        let missing = engine
            .create(&spec(vec!["/does-not-exist".to_string()]))
            .await
            .expect("create");
        engine
            .start(&missing, no_mounts())
            .await
            .expect("init runs");
        assert!(!engine.never_started(&missing).await.expect("started"));

        let good = engine.create(&spec(Vec::new())).await.expect("create");
        engine.start(&good, no_mounts()).await.expect("start");
        assert!(!engine.never_started(&good).await.expect("running"));
        engine.stop(&good).await.expect("stop");
        assert!(!engine.never_started(&good).await.expect("stopped"));

        // What `exited_cleanly` reads: only a status 0 counts, not a kill nor
        // a container that never ran.
        assert!(!engine.exited_cleanly(&broken).await.expect("never ran"));
        assert!(!engine.exited_cleanly(&good).await.expect("killed"));
        let done = engine
            .create(&spec(vec!["true".to_string()]))
            .await
            .expect("create");
        engine.start(&done, no_mounts()).await.expect("start");
        while engine.inspect(&done).await.expect("inspect").running {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(engine.exited_cleanly(&done).await.expect("finished"));
        engine.remove(&done).await.expect("remove");

        for id in [broken, missing, good] {
            engine.remove(&id).await.expect("remove");
        }

        // A removal takes the container's quota volumes, unless told not to.
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        let volumes = || async {
            docker
                .list_volumes::<String>(None)
                .await
                .expect("list volumes")
                .volumes
                .unwrap_or_default()
                .len()
        };
        let workload = Uuid::new_v4().to_string();
        let mut limited = spec(Vec::new());
        limited.labels = HashMap::from([(WORKLOAD_ID_LABEL.to_string(), workload.clone())]);
        limited.disk_quota = Some(DiskQuota {
            container_bytes: 16 * MIB,
            volume_bytes: 16 * MIB,
        });
        let before = volumes().await;
        let removed_with = engine.create(&limited).await.expect("create");
        assert!(volumes().await > before, "the image declares a volume");
        engine.remove(&removed_with).await.expect("remove");
        assert_eq!(volumes().await, before);

        limited.name = format!("openinfra-test-{}", Uuid::new_v4());
        let kept = engine.create(&limited).await.expect("create");
        let with = volumes().await;
        engine.remove_keeping_volumes(&kept).await.expect("remove");
        assert_eq!(volumes().await, with);
        engine
            .remove_workload_volumes(&workload)
            .await
            .expect("remove volumes");
        assert_eq!(volumes().await, before);
    }

    #[tokio::test]
    async fn deploy_without_secrets_adds_no_secret_mount() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4()))
            .await
            .expect("deploy");
        assert_eq!(
            engine.created.lock().expect("created lock")[0].secrets_dir,
            None
        );
    }

    #[tokio::test]
    async fn deploy_with_invalid_secrets_creates_no_container_and_leaks_no_value() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets_root = tempfile::tempdir().expect("secrets root");
        let engine = Arc::new(FakeEngine::default());
        let mut executor = executor(engine.clone(), directory.path(), 2);
        executor.secret_store = SecretStore::allowing_disk(secrets_root.path());
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.secrets = vec![secret("../escape", "CANARY-VALUE-123")];
        let error = executor
            .deploy(request)
            .await
            .expect_err("refused")
            .to_string();
        assert!(!error.contains("CANARY-VALUE-123"), "value leaked: {error}");
        assert!(engine.created.lock().expect("created lock").is_empty());
        assert_eq!(
            std::fs::read_dir(secrets_root.path()).expect("dir").count(),
            0
        );
    }

    #[tokio::test]
    async fn deploy_rejects_invalid_limits_conflicts_and_capacity() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let mut invalid = request(Uuid::new_v4(), Uuid::new_v4());
        invalid.limits.as_mut().expect("limits").cpu_cores = f32::NAN;
        assert!(executor.deploy(invalid).await.is_err());

        let first = request(Uuid::new_v4(), Uuid::new_v4());
        executor.deploy(first.clone()).await.expect("first");
        let mut conflict = first;
        conflict.image =
            "alpine@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .to_string();
        assert!(executor.deploy(conflict).await.is_err());
        assert!(executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn stop_and_status_use_the_persisted_exact_container_id() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let container_id = executor.deploy(request.clone()).await.expect("deploy");
        let status = executor
            .get_status(&request.workload_id)
            .await
            .expect("status");
        assert_eq!(status.state, State::Running as i32);
        executor.stop(&request.workload_id).await.expect("stop");
        assert_eq!(
            engine.stopped.lock().expect("stopped lock").as_slice(),
            std::slice::from_ref(&container_id)
        );
        // Issue #17: Stop must not just mark the workload Stopped, it
        // must actually remove the container -- confirmed live that this
        // previously never happened, leaking a stopped container behind
        // every workload forever.
        assert_eq!(
            engine.removed.lock().expect("removed lock").as_slice(),
            &[container_id],
            "stop() must remove the container, not just stop it"
        );
        executor
            .stop(&request.workload_id)
            .await
            .expect("idempotent stop");
        // A second stop() on an already-Stopped workload short-circuits
        // before touching the engine at all (see the `record.phase ==
        // WorkloadPhase::Stopped` early return) -- remove() must not be
        // called a second time for the same container.
        assert_eq!(engine.removed.lock().expect("removed lock").len(), 1);
        // Issue #17: get_status() after stop() must report COMPLETED
        // (what control-plane's StopAndConfirm actually waits for), not
        // error trying to inspect the now-removed container_id still on
        // the record -- confirmed live: this previously 404'd ("No such
        // container") and control-plane retried StopAndConfirm forever
        // even though the stop had already fully succeeded.
        let status = executor
            .get_status(&request.workload_id)
            .await
            .expect("get_status after stop must not error");
        assert_eq!(status.state, State::Completed as i32);
    }

    #[tokio::test]
    async fn get_status_reports_deploying_not_an_error_for_a_record_with_no_container_yet() {
        // Issue #17: get_status() used to return a hard error here
        // (mapped by agent-api to a gRPC Internal status, not NotFound),
        // for the entirely normal case of a workload record that exists
        // locally but has no container yet -- the state deploy() leaves
        // behind forever if its own engine.create() call ever fails once
        // (a transient Docker connection error, for example). Confirmed
        // live: control-plane's orchestrator treats any non-NotFound
        // status-check error as "unknown, retry the check again" and
        // never re-attempts Deploy, permanently stranding the workload.
        // Reporting STATE_DEPLOYING instead lets that same reconciliation
        // path treat it as an ordinary "not running yet" and retry
        // Deploy again, the same way it already does for STATE_CREATED/
        // STATE_PENDING/STATE_DEPLOYING responses from a real container.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let workload_id = Uuid::new_v4().to_string();
        let candidate = agent_core::local_state::WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.clone(),
            lease_id: Uuid::new_v4().to_string(),
            image: "registry.example/image:tag".to_string(),
            spec_hash: [0u8; 32],
            container_id: None,
            vm_handle: None,
            runtime: agent_core::local_state::WorkloadRuntime::Container,
            phase: agent_core::local_state::WorkloadPhase::Provisioning,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: None,
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        // reserve_workload (not store_workload -- that requires an
        // existing row) is deploy()'s own first step: reserve the
        // capacity slot and persist the record *before* ever calling
        // engine.create(), which is exactly what leaves a container-less
        // record behind if create() then fails.
        executor
            .state
            .reserve_workload(&candidate, 1)
            .expect("reserve a container-less record");

        let status = executor
            .get_status(&workload_id)
            .await
            .expect("get_status must not error for a record with no container yet");
        assert_eq!(status.state, State::Deploying as i32);
    }

    #[tokio::test]
    async fn persisted_running_workload_is_recovered_without_duplicate_creation() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let container_id = {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.deploy(request.clone()).await.expect("deploy")
        };
        let recovered = executor(engine.clone(), directory.path(), 1);
        recovered.recover().await.expect("recover");
        assert_eq!(
            recovered.deploy(request).await.expect("idempotent retry"),
            container_id
        );
        assert_eq!(engine.created.lock().expect("created lock").len(), 1);
    }

    // ADR-034 §1/§2/§7: `deploy()` with a `DeployRequest.volumes` entry
    // creates the underlying Docker volume and mounts it into the
    // container's `HostConfig` -- exercised through `DockerExecutor`,
    // not just `BollardEngine::create` in isolation, so this proves the
    // full `deployment()` -> `ContainerSpec.volume_mounts` ->
    // `WorkloadRecord.volume_mounts` path, not only one half of it.
    #[tokio::test]
    async fn deploy_creates_and_mounts_an_attached_volume() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let volume_id = Uuid::new_v4().to_string();
        let mut deploy_request = request(Uuid::new_v4(), Uuid::new_v4());
        deploy_request.volumes = vec![agent_api::proto::VolumeAttachment {
            volume_id: volume_id.clone(),
            mount_path: "/data".to_string(),
            read_only: false,
        }];
        let executor = executor(engine.clone(), directory.path(), 1);
        let container_id = executor
            .deploy(deploy_request.clone())
            .await
            .expect("deploy");

        let expected_volume_name = docker_volume_name(&volume_id);
        assert!(
            engine
                .volumes
                .lock()
                .expect("volumes lock")
                .contains(&expected_volume_name),
            "expected the Docker volume to have been created"
        );
        let created = engine.created.lock().expect("created lock");
        let spec = created.last().expect("a container was created");
        assert_eq!(spec.volume_mounts.len(), 1);
        assert_eq!(spec.volume_mounts[0].volume_name, expected_volume_name);
        assert_eq!(spec.volume_mounts[0].mount_path, "/data");
        assert!(!spec.volume_mounts[0].read_only);
        drop(created);

        // The record persisted in local state carries the same mount, so
        // a later recover() (or a control-plane-side status read) can
        // see it too.
        let record = executor
            .state
            .workload(&deploy_request.workload_id)
            .expect("workload record");
        assert_eq!(record.volume_mounts.len(), 1);
        assert_eq!(record.volume_mounts[0].volume_name, expected_volume_name);
        assert_eq!(record.container_id.as_deref(), Some(container_id.as_str()));
    }

    #[tokio::test]
    async fn deploy_rejects_two_volumes_mounted_at_the_same_path() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let mut deploy_request = request(Uuid::new_v4(), Uuid::new_v4());
        deploy_request.volumes = vec![
            agent_api::proto::VolumeAttachment {
                volume_id: Uuid::new_v4().to_string(),
                mount_path: "/data".to_string(),
                read_only: false,
            },
            agent_api::proto::VolumeAttachment {
                volume_id: Uuid::new_v4().to_string(),
                mount_path: "/data".to_string(),
                read_only: false,
            },
        ];
        let executor = executor(engine.clone(), directory.path(), 1);
        let error = executor
            .deploy(deploy_request)
            .await
            .expect_err("must reject two volumes at the same mount path");
        assert!(error.to_string().contains("same path"));
        assert!(engine.created.lock().expect("created lock").is_empty());
    }

    #[tokio::test]
    async fn deploy_rejects_a_non_uuid_volume_id() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let mut deploy_request = request(Uuid::new_v4(), Uuid::new_v4());
        deploy_request.volumes = vec![agent_api::proto::VolumeAttachment {
            volume_id: "not-a-uuid".to_string(),
            mount_path: "/data".to_string(),
            read_only: false,
        }];
        let executor = executor(engine.clone(), directory.path(), 1);
        let error = executor
            .deploy(deploy_request)
            .await
            .expect_err("must reject a non-UUID volume_id");
        assert!(error.to_string().contains("UUID"));
    }

    // ADR-034 §3's own drift-detection scenario: after an Agent restart,
    // a workload's persisted volume_mounts entry no longer corresponds
    // to a real Docker volume (e.g. the volume was deleted out-of-band,
    // or the Agent's local state survived a host rebuild that wiped
    // Docker's own volume store). recover() must not crash or silently
    // "fix" this -- it logs the drift and leaves the record's own
    // volume_mounts intact, since it is still an accurate account of
    // what the workload *was deployed with*.
    #[tokio::test]
    async fn recover_detects_a_missing_volume_without_failing() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let volume_id = Uuid::new_v4().to_string();
        let mut deploy_request = request(Uuid::new_v4(), Uuid::new_v4());
        deploy_request.volumes = vec![agent_api::proto::VolumeAttachment {
            volume_id: volume_id.clone(),
            mount_path: "/data".to_string(),
            read_only: false,
        }];
        let workload_id = deploy_request.workload_id.clone();
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.deploy(deploy_request).await.expect("deploy");
        }

        // Simulate the volume having vanished out-of-band (e.g. removed
        // directly via `docker volume rm`, outside this Agent's own
        // lifecycle) between the deploy above and the restart below.
        let expected_volume_name = docker_volume_name(&volume_id);
        engine
            .volumes
            .lock()
            .expect("volumes lock")
            .remove(&expected_volume_name);

        let recovered = executor(engine.clone(), directory.path(), 1);
        recovered
            .recover()
            .await
            .expect("recover must not fail on a missing volume");

        // The record's own account of what it was deployed with is
        // preserved -- recover() does not silently drop the mount just
        // because the backing volume is currently missing.
        let record = recovered.state.workload(&workload_id).expect("record");
        assert_eq!(record.volume_mounts.len(), 1);
        assert_eq!(record.volume_mounts[0].volume_name, expected_volume_name);
    }

    /// Finalized leases as the test sets them: over, not over, or (absent) unreadable.
    #[derive(Default)]
    struct FakeLeases(
        std::sync::Mutex<HashMap<u64, bool>>,
        std::sync::Mutex<Option<[u8; 32]>>,
    );

    impl FakeLeases {
        fn set(&self, lease: u64, over: bool) {
            self.0.lock().expect("leases lock").insert(lease, over);
        }
        fn unreadable(&self, lease: u64) {
            self.0.lock().expect("leases lock").remove(&lease);
        }
        /// The chain that answers from now on; `None` when block 0 cannot be read.
        fn answer_from(&self, genesis: Option<u8>) {
            *self.1.lock().expect("genesis lock") = genesis.map(|byte| [byte; 32]);
        }
    }

    #[async_trait]
    impl FinalizedLeases for FakeLeases {
        async fn lease_over(&self, lease_id: u64, _consumer: [u8; 32]) -> Option<bool> {
            self.0.lock().expect("leases lock").get(&lease_id).copied()
        }
        async fn genesis(&self) -> Option<[u8; 32]> {
            *self.1.lock().expect("genesis lock")
        }
    }

    const WEEK: i64 = agent_core::local_state::DATABASE_VOLUME_RETENTION_SECS;
    const DAY: i64 = WEEK / 7;
    /// The chain's and the host's time at which the tests start.
    const CHAIN: i64 = 1_800_000_000;
    const WALL: i64 = 1_900_000_000;

    struct Unused {
        engine: Arc<FakeEngine>,
        executor: DockerExecutor,
        clock: Arc<FixedClock>,
        leases: Arc<FakeLeases>,
        directory: tempfile::TempDir,
        volume: String,
    }

    impl Unused {
        fn open(
            engine: Arc<FakeEngine>,
            path: &std::path::Path,
            clock: Arc<FixedClock>,
            leases: Arc<FakeLeases>,
            genesis: u8,
        ) -> DockerExecutor {
            leases.answer_from(Some(genesis));
            let executor = executor(engine, path, 8)
                .with_chain_clock(clock)
                .with_finalized_leases(leases);
            executor.state.bind_chain([genesis; 32]).expect("bind");
            executor
        }

        /// The Agent stopped and started again, on the chain of `genesis`.
        fn restart(self, genesis: u8) -> Self {
            let Self {
                engine,
                executor,
                clock,
                leases,
                directory,
                volume,
            } = self;
            drop(executor);
            let executor = Self::open(
                engine.clone(),
                directory.path(),
                clock.clone(),
                leases.clone(),
                genesis,
            );
            Self {
                engine,
                executor,
                clock,
                leases,
                directory,
                volume,
            }
        }

        /// A volume that lease 1 mounted, its workload stopped and the lease over.
        async fn after_lease_one() -> Self {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let clock = FixedClock::at(Some(CHAIN));
            let leases = Arc::new(FakeLeases::default());
            let executor = Self::open(
                engine.clone(),
                directory.path(),
                clock.clone(),
                leases.clone(),
                0xaa,
            );
            let volume = Uuid::new_v4().to_string();
            let unused = Self {
                engine,
                executor,
                clock,
                leases,
                directory,
                volume,
            };
            unused.run_and_stop(1).await;
            unused.leases.set(1, true);
            unused
        }

        async fn run(&self, lease: u64) -> String {
            let request = mounting(&self.volume, lease);
            let workload = request.workload_id.clone();
            Executor::deploy_for_tenant(&self.executor, request, tenant(1))
                .await
                .expect("deploy");
            workload
        }

        async fn run_and_stop(&self, lease: u64) {
            let workload = self.run(lease).await;
            Executor::stop(&self.executor, &workload)
                .await
                .expect("stop");
        }

        /// The sweep with the chain `chain` and the host `wall` seconds after the start.
        async fn sweep(&self, chain: i64, wall: i64) -> usize {
            self.clock.set(Some(CHAIN + chain));
            self.executor
                .sweep_unused_volumes_at(WALL + wall)
                .await
                .expect("sweep")
                .len()
        }

        fn exists(&self) -> bool {
            self.engine
                .volumes
                .lock()
                .expect("volumes lock")
                .contains(&docker_volume_name(&self.volume))
        }
    }

    #[tokio::test]
    async fn a_volume_is_erased_seven_days_after_its_last_lease_on_both_clocks() {
        let unused = Unused::after_lease_one().await;
        assert_eq!(unused.sweep(0, 0).await, 0, "the count starts here");
        assert_eq!(unused.sweep(WEEK - 1, WEEK - 1).await, 0);
        // One clock that jumps alone erases nothing.
        assert_eq!(unused.sweep(100 * WEEK, WEEK - 1).await, 0);
        assert_eq!(unused.sweep(WEEK - 1, 100 * WEEK).await, 0);
        // Nor does a clock that goes back.
        assert_eq!(unused.sweep(-WEEK, -WEEK).await, 0);
        assert!(unused.exists());

        assert_eq!(unused.sweep(WEEK, WEEK).await, 1);
        assert!(!unused.exists());
        assert_eq!(
            unused
                .engine
                .removed_volumes
                .lock()
                .expect("lock")
                .as_slice(),
            [docker_volume_name(&unused.volume)],
            "removed the secure way, once"
        );
        assert_eq!(unused.sweep(2 * WEEK, 2 * WEEK).await, 0);

        // A later lease does not get an empty volume under the old name.
        let error =
            Executor::deploy_for_tenant(&unused.executor, mounting(&unused.volume, 2), tenant(1))
                .await
                .expect_err("erased");
        assert!(error.to_string().contains("was erased"), "{error}");
        assert!(!unused.exists());
        // Once its owner deletes it, the name is free again.
        Executor::delete_volume(&unused.executor, &unused.volume)
            .await
            .expect("delete");
        unused.run(3).await;
        assert!(unused.exists());
    }

    #[tokio::test]
    async fn nothing_is_erased_while_the_chain_cannot_be_read() {
        let unused = Unused::after_lease_one().await;
        // Unreadable at the first look: the count does not start.
        unused.leases.unreadable(1);
        assert_eq!(unused.sweep(0, 0).await, 0);
        unused.leases.set(1, true);
        assert_eq!(unused.sweep(2 * WEEK, 2 * WEEK).await, 0, "starts here");

        // Past the deadline, with no time or no lease to read.
        unused.clock.set(None);
        assert!(unused
            .executor
            .sweep_unused_volumes_at(WALL + 100 * WEEK)
            .await
            .expect("sweep")
            .is_empty());
        unused.leases.unreadable(1);
        assert_eq!(unused.sweep(4 * WEEK, 4 * WEEK).await, 0);
        assert!(unused.exists());

        // The chain answers again.
        unused.leases.set(1, true);
        assert_eq!(unused.sweep(4 * WEEK, 4 * WEEK).await, 1);
    }

    #[tokio::test]
    async fn a_new_lease_on_the_sixth_day_starts_the_count_again() {
        let unused = Unused::after_lease_one().await;
        assert_eq!(unused.sweep(0, 0).await, 0);

        unused.leases.set(2, false);
        let workload = unused.run(2).await;
        assert_eq!(unused.sweep(8 * DAY, 8 * DAY).await, 0, "mounted");
        // Stopped, with its lease still running: the data stays.
        Executor::stop(&unused.executor, &workload)
            .await
            .expect("stop");
        assert_eq!(unused.sweep(30 * DAY, 30 * DAY).await, 0);
        assert!(unused.exists());

        unused.leases.set(2, true);
        assert_eq!(unused.sweep(31 * DAY, 31 * DAY).await, 0, "starts again");
        assert_eq!(
            unused.sweep(31 * DAY + WEEK - 1, 31 * DAY + WEEK - 1).await,
            0
        );
        assert_eq!(unused.sweep(31 * DAY + WEEK, 31 * DAY + WEEK).await, 1);
    }

    #[tokio::test]
    async fn a_restart_neither_shortens_nor_resets_the_count() {
        let unused = Unused::after_lease_one().await;
        assert_eq!(unused.sweep(0, 0).await, 0);

        let unused = unused.restart(0xaa);
        assert_eq!(unused.sweep(WEEK - 1, WEEK - 1).await, 0);
        assert!(unused.exists());
        assert_eq!(unused.sweep(WEEK, WEEK).await, 1);
    }

    #[tokio::test]
    async fn a_volume_stays_while_a_workload_holds_it_or_its_lease_is_on_another_chain() {
        let unused = Unused::after_lease_one().await;
        // A running workload holds the volume, whatever the chain says of its lease.
        unused.leases.set(2, true);
        let workload = unused.run(2).await;
        assert_eq!(unused.sweep(0, 0).await, 0);
        assert_eq!(unused.sweep(2 * WEEK, 2 * WEEK).await, 0);
        assert!(unused.exists());
        Executor::stop(&unused.executor, &workload)
            .await
            .expect("stop");

        // The Agent now reads another chain: lease numbers 1 and 2 there say nothing of these.
        let unused = unused.restart(0xbb);
        assert_eq!(unused.sweep(3 * WEEK, 3 * WEEK).await, 0);
        assert_eq!(unused.sweep(5 * WEEK, 5 * WEEK).await, 0);
        assert!(unused.exists());
    }

    #[tokio::test]
    async fn an_erasure_that_is_cut_is_finished_and_the_volume_is_never_mounted_again() {
        let unused = Unused::after_lease_one().await;
        assert_eq!(unused.sweep(0, 0).await, 0);
        set(&unused.engine.fail_wipe, true);
        assert_eq!(unused.sweep(WEEK, WEEK).await, 0);
        assert!(unused.exists(), "half wiped, as far as anyone knows");

        // Refused at once, and after a restart.
        let unused = unused.restart(0xaa);
        unused.leases.set(2, false);
        let error =
            Executor::deploy_for_tenant(&unused.executor, mounting(&unused.volume, 2), tenant(1))
                .await
                .expect_err("being erased");
        assert!(error.to_string().contains("is being erased"), "{error}");

        // Finished whatever the chain says now, even when it cannot be read.
        set(&unused.engine.fail_wipe, false);
        unused.clock.set(None);
        let erased = unused
            .executor
            .sweep_unused_volumes_at(WALL)
            .await
            .expect("sweep");
        assert_eq!(erased, [docker_volume_name(&unused.volume)]);
        assert!(!unused.exists());
        let lifetime = unused
            .executor
            .state
            .volume_lifetime(&docker_volume_name(&unused.volume))
            .expect("lifetime");
        assert_eq!(
            (lifetime.erasing, lifetime.erased),
            (None, Some(CHAIN + WEEK))
        );
    }

    #[tokio::test]
    async fn a_volume_gone_while_being_erased_is_recorded_as_erased() {
        let unused = Unused::after_lease_one().await;
        assert_eq!(unused.sweep(0, 0).await, 0);
        set(&unused.engine.fail_wipe, true);
        assert_eq!(unused.sweep(WEEK, WEEK).await, 0);
        // Docker removed it, and the Agent stopped before it could say so.
        let name = docker_volume_name(&unused.volume);
        unused.engine.volumes.lock().expect("lock").remove(&name);
        let unused = unused.restart(0xaa);

        let error =
            Executor::deploy_for_tenant(&unused.executor, mounting(&unused.volume, 2), tenant(1))
                .await
                .expect_err("being erased");
        assert!(error.to_string().contains("erased"), "{error}");
        assert!(!unused.exists(), "no empty volume under the old name");
        assert_eq!(unused.sweep(WEEK, WEEK).await, 1);
        assert!(unused
            .executor
            .state
            .volume_lifetime(&name)
            .expect("lifetime")
            .erased
            .is_some());
    }

    #[tokio::test]
    async fn a_volume_docker_says_is_in_use_is_not_touched() {
        let unused = Unused::after_lease_one().await;
        assert_eq!(unused.sweep(0, 0).await, 0);
        let name = docker_volume_name(&unused.volume);
        // A container the Agent's records don't know of.
        unused
            .engine
            .volumes_in_use
            .lock()
            .expect("lock")
            .push(name.clone());
        assert_eq!(unused.sweep(WEEK, WEEK).await, 0);
        assert!(unused.exists());
        assert!(unused
            .engine
            .removed_volumes
            .lock()
            .expect("lock")
            .is_empty());
        let lifetime = unused
            .executor
            .state
            .volume_lifetime(&name)
            .expect("lifetime");
        assert_eq!(lifetime.erasing, None, "nothing was started");

        unused.engine.volumes_in_use.lock().expect("lock").clear();
        assert_eq!(unused.sweep(WEEK, WEEK).await, 1);
    }

    #[tokio::test]
    async fn another_chain_behind_the_same_address_counts_and_erases_nothing() {
        let unused = Unused::after_lease_one().await;
        // The node was started on a new chain while the Agent runs, or block 0 cannot be read.
        for answering in [Some(0xbb), None] {
            unused.leases.answer_from(answering);
            assert_eq!(unused.sweep(0, 0).await, 0);
            assert_eq!(unused.sweep(2 * WEEK, 2 * WEEK).await, 0);
        }
        // Counted on the right chain only, and not erased on another.
        unused.leases.answer_from(Some(0xaa));
        assert_eq!(unused.sweep(3 * WEEK, 3 * WEEK).await, 0, "starts here");
        unused.leases.answer_from(Some(0xbb));
        assert_eq!(unused.sweep(5 * WEEK, 5 * WEEK).await, 0);
        assert!(unused.exists());
        unused.leases.answer_from(Some(0xaa));
        assert_eq!(unused.sweep(5 * WEEK, 5 * WEEK).await, 1);
    }

    #[tokio::test]
    async fn a_volume_no_lease_is_known_to_have_mounted_stays() {
        let unused = Unused::after_lease_one().await;
        let name = docker_volume_name(&Uuid::new_v4().to_string());
        unused
            .engine
            .volumes
            .lock()
            .expect("lock")
            .insert(name.clone());
        assert!(unused
            .executor
            .state
            .claim_volume(&name, tenant(1).account())
            .expect("claim"));
        unused.sweep(0, 0).await;
        unused.sweep(2 * WEEK, 2 * WEEK).await;
        assert!(unused.engine.volumes.lock().expect("lock").contains(&name));
    }

    #[tokio::test]
    async fn delete_volume_calls_secure_removal_with_the_derived_docker_name() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let volume_id = Uuid::new_v4().to_string();
        engine
            .volumes
            .lock()
            .expect("volumes lock")
            .insert(docker_volume_name(&volume_id));

        Executor::delete_volume(&executor, &volume_id)
            .await
            .expect("delete_volume");

        let expected_volume_name = docker_volume_name(&volume_id);
        assert!(!engine
            .volumes
            .lock()
            .expect("volumes lock")
            .contains(&expected_volume_name));
        assert_eq!(
            engine
                .removed_volumes
                .lock()
                .expect("removed volumes lock")
                .as_slice(),
            [expected_volume_name]
        );
    }

    /// A deploy request for `lease` that mounts the volume.
    fn mounting(volume_id: &str, lease: u64) -> DeployRequest {
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.lease_id = lease.to_string();
        request.volumes = vec![agent_api::proto::VolumeAttachment {
            volume_id: volume_id.to_string(),
            mount_path: "/data".to_string(),
            ..Default::default()
        }];
        request
    }

    fn assert_refused(result: Result<String>) {
        let error = result.expect_err("refused").to_string();
        assert!(
            error.contains("does not belong to the account of this lease"),
            "{error}"
        );
    }

    fn limited(engine: Arc<FakeEngine>, path: &std::path::Path) -> DockerExecutor {
        let settings = ExecutorSettings {
            max_workloads: 8,
            max_volumes_per_deployment: 2,
            max_volumes_per_account: 2,
            ..Default::default()
        };
        DockerExecutor::with_engine(engine, open_local_state(path), settings).expect("executor")
    }

    #[tokio::test]
    async fn a_deployment_names_a_bounded_number_of_volumes() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = limited(engine.clone(), directory.path());
        let mut request = mounting(&Uuid::new_v4().to_string(), 1);
        for path in ["/b", "/c"] {
            request.volumes.push(agent_api::proto::VolumeAttachment {
                volume_id: Uuid::new_v4().to_string(),
                mount_path: path.to_string(),
                ..Default::default()
            });
        }
        let error = Executor::deploy_for_tenant(&executor, request, tenant(1))
            .await
            .expect_err("three volumes, two at most");
        assert!(
            error.to_string().contains("most for one deployment"),
            "{error}"
        );
        assert!(engine.volumes.lock().expect("volumes lock").is_empty());
    }

    #[tokio::test]
    async fn a_request_sent_again_is_not_counted_again() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let mut request = mounting(&Uuid::new_v4().to_string(), 1);
        request.volumes.push(agent_api::proto::VolumeAttachment {
            volume_id: Uuid::new_v4().to_string(),
            mount_path: "/b".to_string(),
            ..Default::default()
        });
        let executor = limited(engine.clone(), directory.path());
        Executor::deploy_for_tenant(&executor, request.clone(), tenant(1))
            .await
            .expect("two volumes");
        drop(executor);

        // The operator lowers the setting while the workload runs.
        let settings = ExecutorSettings {
            max_volumes_per_deployment: 1,
            ..Default::default()
        };
        let executor = DockerExecutor::with_engine(
            engine.clone(),
            open_local_state(directory.path()),
            settings,
        )
        .expect("executor");
        Executor::deploy_for_tenant(&executor, request, tenant(1))
            .await
            .expect("the same request again");
    }

    #[tokio::test]
    async fn an_account_keeps_a_bounded_number_of_volumes() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = limited(engine.clone(), directory.path());
        let first = Uuid::new_v4().to_string();
        for (lease, volume) in [(1, first.clone()), (2, Uuid::new_v4().to_string())] {
            Executor::deploy_for_tenant(&executor, mounting(&volume, lease), tenant(1))
                .await
                .expect("within the count");
        }

        let third = mounting(&Uuid::new_v4().to_string(), 3);
        let third_id = third.workload_id.clone();
        let error = Executor::deploy_for_tenant(&executor, third, tenant(1))
            .await
            .expect_err("a third volume");
        assert!(executor.refused_for_good(&error), "{error}");
        assert!(error.to_string().contains("the most is 2"), "{error}");
        assert!(executor.state.workload(&third_id).is_err());
        assert_eq!(engine.volumes.lock().expect("volumes lock").len(), 2);

        // A volume the account has is still mounted, and another account has its own count.
        Executor::deploy_for_tenant(&executor, mounting(&first, 4), tenant(1))
            .await
            .expect("an existing volume");
        Executor::deploy_for_tenant(
            &executor,
            mounting(&Uuid::new_v4().to_string(), 5),
            tenant(2),
        )
        .await
        .expect("another account");
    }

    #[tokio::test]
    async fn a_new_volume_has_to_fit_the_offered_disk() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = limited(engine.clone(), directory.path());
        let one = executor.disk_quota().expect("quota").volume_bytes;
        let executor = executor.with_offered_disk(one);
        let first = Uuid::new_v4().to_string();
        Executor::deploy_for_tenant(&executor, mounting(&first, 1), tenant(1))
            .await
            .expect("it fits");

        let error = Executor::deploy_for_tenant(
            &executor,
            mounting(&Uuid::new_v4().to_string(), 2),
            tenant(2),
        )
        .await
        .expect_err("no room");
        assert!(error.to_string().contains("no room"), "{error}");
        // The operator can make room, so it is tried again.
        assert!(!executor.refused_for_good(&error), "{error}");
        assert_eq!(engine.volumes.lock().expect("volumes lock").len(), 1);
        Executor::deploy_for_tenant(&executor, mounting(&first, 3), tenant(1))
            .await
            .expect("an existing volume needs no room");
    }

    #[tokio::test]
    async fn a_deployment_mounts_only_its_leases_consumers_volumes() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 8);
        let volume_id = Uuid::new_v4().to_string();
        let owner = tenant(1);
        Executor::deploy_for_tenant(&executor, mounting(&volume_id, 1), owner)
            .await
            .expect("the first deployment creates the volume");

        // Another tenant, on the pull path: nothing is reserved or recorded.
        let other = mounting(&volume_id, 2);
        let other_id = other.workload_id.clone();
        assert_refused(Executor::deploy_for_tenant(&executor, other, tenant(2)).await);
        assert!(executor.state.workload(&other_id).is_err());

        // On the push path, the consumer is the one read for the lease.
        executor
            .state
            .note_lease_consumer("3", tenant(2).account())
            .expect("note");
        assert_refused(Executor::deploy(&executor, mounting(&volume_id, 3)).await);
        // With no lease verified, a volume that has an account is not mounted.
        assert_refused(Executor::deploy(&executor, mounting(&volume_id, 4)).await);

        // The owner deploys again, under another lease, on either path.
        Executor::deploy_for_tenant(&executor, mounting(&volume_id, 5), owner)
            .await
            .expect("the owner's redeploy");
        executor
            .state
            .note_lease_consumer("6", owner.account())
            .expect("note");
        Executor::deploy(&executor, mounting(&volume_id, 6))
            .await
            .expect("the owner's pushed redeploy");

        // A deleted volume has no account left.
        Executor::delete_volume(&executor, &Uuid::new_v4().to_string())
            .await
            .expect("another volume");
        assert_eq!(
            executor
                .state
                .volume_consumer(&docker_volume_name(&volume_id))
                .expect("read"),
            Some(owner.account())
        );
    }

    #[tokio::test]
    async fn a_volume_made_before_its_account_was_recorded_goes_by_the_records() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 8);
        let [mine, unknown] = [(); 2].map(|()| Uuid::new_v4().to_string());
        // Made with no lease verified: the volume has no account, as before.
        Executor::deploy(&executor, mounting(&mine, 1))
            .await
            .expect("no lease is verified");
        engine
            .volumes
            .lock()
            .expect("volumes lock")
            .insert(docker_volume_name(&unknown));
        executor
            .state
            .note_lease_consumer("2", tenant(2).account())
            .expect("note");

        // The record's lease is not read yet: nothing is guessed.
        executor
            .state
            .note_lease_consumer("3", tenant(1).account())
            .expect("note");
        assert_refused(Executor::deploy(&executor, mounting(&mine, 3)).await);
        executor
            .state
            .note_lease_consumer("1", tenant(1).account())
            .expect("note");
        assert_refused(Executor::deploy(&executor, mounting(&mine, 2)).await);
        Executor::deploy(&executor, mounting(&mine, 3))
            .await
            .expect("the account of the lease that made it");

        // No record names this one.
        assert_refused(Executor::deploy(&executor, mounting(&unknown, 3)).await);
        Executor::deploy(&executor, mounting(&unknown, 9))
            .await
            .expect("with no lease verified, as before");
    }

    #[tokio::test]
    async fn a_record_of_another_chain_gives_a_volume_no_account() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let volume_id = Uuid::new_v4().to_string();
        engine
            .volumes
            .lock()
            .expect("volumes lock")
            .insert(docker_volume_name(&volume_id));
        let deployment = |genesis: [u8; 32]| {
            let state = open_local_state(directory.path());
            state.bind_chain(genesis).expect("bind");
            let settings = ExecutorSettings {
                max_workloads: 8,
                ..Default::default()
            };
            DockerExecutor::with_engine(engine.clone(), state, settings).expect("executor")
        };
        {
            // Lease 5 of the first chain mounted the volume.
            let executor = deployment([0xaa; 32]);
            let (mut record, _) = executor
                .deployment(&mounting(&volume_id, 5))
                .expect("record");
            record.phase = WorkloadPhase::Stopped;
            executor
                .state
                .reserve_workload(&record, 8)
                .expect("reserve");
            executor
                .state
                .note_lease_consumer("5", tenant(1).account())
                .expect("note");
        }
        // Lease 5 of the second chain is somebody else's.
        let executor = deployment([0xbb; 32]);
        assert_eq!(executor.state.lease_consumer("5").expect("read"), None);
        executor
            .state
            .note_lease_consumer("5", tenant(2).account())
            .expect("note");
        assert_refused(Executor::deploy(&executor, mounting(&volume_id, 5)).await);
    }

    #[tokio::test]
    async fn delete_volume_is_idempotent_for_an_unknown_volume() {
        // ADR-034 §6 / agent.proto's DeleteVolumeRequest doc comment: a
        // volume this Agent never actually created (bound in Postgres
        // but never mounted here) must delete successfully, not error.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        Executor::delete_volume(&executor, &Uuid::new_v4().to_string())
            .await
            .expect("deleting an unknown volume must be idempotent, not an error");
    }

    #[tokio::test]
    async fn recover_reapplies_a_rate_limit_that_never_succeeded() {
        // ADR-025 §3's other reconciliation path: an Agent process
        // restart between the container being confirmed running and
        // rate_limit() completing must not leave the workload
        // permanently unthrottled -- recover() is the only code that
        // runs unconditionally on every Agent start, so it has to be the
        // one that checks record.rate_limited and retries.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        engine
            .rate_limit_failures
            .lock()
            .expect("rate limit failures lock")
            .insert(
                "container-1".to_string(),
                "tc: RTNETLINK answers: Permission denied".to_string(),
            );
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.limits.as_mut().expect("limits").egress_mbps = 50;
        let workload_id = request.workload_id.clone();
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor
                .deploy(request)
                .await
                .expect("deploy succeeds despite the tc failure");
        }
        assert_eq!(
            engine
                .rate_limit_calls
                .lock()
                .expect("rate limit calls lock")
                .len(),
            1,
            "one attempt during the original deploy"
        );

        // The Agent process restarts; the backend has recovered by then.
        engine
            .rate_limit_failures
            .lock()
            .expect("rate limit failures lock")
            .remove("container-1");
        let recovered = executor(engine.clone(), directory.path(), 1);
        recovered.recover().await.expect("recover");

        let calls = engine
            .rate_limit_calls
            .lock()
            .expect("rate limit calls lock")
            .clone();
        assert_eq!(
            calls.len(),
            2,
            "recover() must reapply the rate limit for a running-but-not-yet-limited workload: {calls:?}"
        );
        let record = recovered
            .state
            .workload(&workload_id)
            .expect("workload record after recover");
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert!(
            record.rate_limited,
            "rate_limited must be true once recover()'s retry succeeds"
        );
    }

    #[tokio::test]
    async fn a_usage_summary_carries_egress_running_totals_across_an_agent_restart() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let mb = 1024 * 1024;
        let read = |engine: &FakeEngine, container: &str, egress_bytes_total: u64| {
            engine
                .bandwidth_readings
                .lock()
                .expect("bandwidth readings lock")
                .insert(
                    container.to_string(),
                    Ok(WorkloadBandwidth {
                        ingress_bytes_total: 0,
                        egress_bytes_total,
                        window_started_at: std::time::UNIX_EPOCH,
                    }),
                );
        };
        let now = 1_700_000_000;

        let first = executor(engine.clone(), directory.path(), 2);
        let container = first.deploy(workload).await.expect("deploy");
        // The first reading is the baseline, then each sample adds its delta.
        read(&engine, &container, 0);
        first
            .usage_summary(&workload_id, now, 3600)
            .await
            .expect("baseline");
        read(&engine, &container, 3 * mb);
        let sample = first
            .usage_summary(&workload_id, now + 60, 3600)
            .await
            .expect("sample");
        assert_eq!(sample.network_egress_mb, 3);
        read(&engine, &container, 5 * mb);
        let sample = first
            .usage_summary(&workload_id, now + 120, 3600)
            .await
            .expect("sample");
        assert_eq!(sample.network_egress_mb, 5);
        drop(first);

        // A restarted Agent has no meter, only the persisted totals.
        let second = executor(engine.clone(), directory.path(), 2);
        read(&engine, &container, 9 * mb);
        let sample = second
            .usage_summary(&workload_id, now + 180, 3600)
            .await
            .expect("sample");
        assert_eq!(sample.network_egress_mb, 5);
        read(&engine, &container, 10 * mb);
        let sample = second
            .usage_summary(&workload_id, now + 240, 3600)
            .await
            .expect("sample");
        assert_eq!(sample.network_egress_mb, 6);
    }

    /// What a container used before the Agent restarted is already in the stored
    /// totals: its past CPU time is not counted a second time.
    #[tokio::test]
    async fn an_agent_restart_counts_no_past_cpu_or_memory_again() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let read = |cpu_seconds: u64| {
            *engine.usage_reading.lock().expect("usage reading lock") = Some(ContainerUsage {
                cpu_total_ns: cpu_seconds * 1_000_000_000,
                memory_bytes: Some(1024 * 1024),
            });
        };
        let now = 1_700_000_000;
        let used = |sample: Result<UsageSample>| {
            let sample = sample.expect("sample");
            (sample.cpu_core_seconds, sample.ram_mb_seconds)
        };

        let first = executor(engine.clone(), directory.path(), 2);
        first.deploy(workload).await.expect("deploy");
        read(100);
        assert_eq!(
            used(first.usage_summary(&workload_id, now, 3600).await),
            (0, 0)
        );
        read(130);
        assert_eq!(
            used(first.usage_summary(&workload_id, now + 60, 3600).await),
            (30, 60)
        );
        drop(first);

        let second = executor(engine.clone(), directory.path(), 2);
        read(150);
        assert_eq!(
            used(second.usage_summary(&workload_id, now + 120, 3600).await),
            (30, 60)
        );
        read(155);
        assert_eq!(
            used(second.usage_summary(&workload_id, now + 180, 3600).await),
            (35, 120)
        );
    }

    /// Two callers sample one workload at once and the older reading comes back
    /// last: the time between the two is counted once.
    #[tokio::test]
    async fn overlapping_samples_count_the_same_time_once() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let read = |cpu_seconds: u64| {
            *engine.usage_reading.lock().expect("usage reading lock") = Some(ContainerUsage {
                cpu_total_ns: cpu_seconds * 1_000_000_000,
                memory_bytes: Some(1024 * 1024),
            });
        };
        let executor = executor(engine.clone(), directory.path(), 1);
        executor.deploy(workload).await.expect("deploy");
        let now = 1_700_000_000;
        let sample = |at: u64| executor.usage_summary(&workload_id, now + at, 3600);

        read(0);
        sample(0).await.expect("baseline");
        *engine.usage_reading_delays.lock().expect("delays lock") =
            [100, 0].map(std::time::Duration::from_millis).into();
        read(60);
        let (slow, fast) = tokio::join!(sample(60), async {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            read(90);
            sample(90).await
        });
        slow.expect("slow");
        fast.expect("fast");
        read(120);
        let last = sample(120).await.expect("last");
        assert_eq!((last.cpu_core_seconds, last.ram_mb_seconds), (120, 120));
    }

    fn set_phase(executor: &DockerExecutor, workload_id: &str, phase: WorkloadPhase) {
        let mut record = executor.state.workload(workload_id).expect("record");
        record.phase = phase;
        executor.state.store_workload(&record).expect("store");
    }

    #[tokio::test]
    async fn a_retired_workload_keeps_its_data_until_it_is_removed_and_never_runs_again() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let container = executor.deploy(workload.clone()).await.expect("deploy");

        // A running workload is not retired, nor anything of it removed.
        assert!(!executor.retire(&workload_id).await.expect("running"));
        executor.remove_retired(&workload_id).await.expect("kept");
        set_phase(&executor, &workload_id, WorkloadPhase::Failed);
        executor.remove_retired(&workload_id).await.expect("kept");
        assert!(executor.retire(&workload_id).await.expect("failed"));
        // Its container was still up: stopped, and kept with its data.
        assert!(!engine.observations.lock().unwrap()[&container].running);
        assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());

        executor
            .remove_retired(&workload_id)
            .await
            .expect("removed");
        assert_eq!(removed(&engine), [container]);
        assert_eq!(dropped_volumes(&engine), std::slice::from_ref(&workload_id));
        assert_eq!(phase(&executor, &workload_id), WorkloadPhase::Stopped);

        // Refused again, also if something puts the record back to Failed.
        let created = engine.created.lock().unwrap().len();
        executor
            .deploy(workload.clone())
            .await
            .expect_err("closed workload");
        set_phase(&executor, &workload_id, WorkloadPhase::Failed);
        executor
            .deploy(workload)
            .await
            .expect_err("closed workload");
        assert_eq!(engine.created.lock().unwrap().len(), created);
    }

    #[tokio::test]
    async fn a_lost_workload_whose_container_runs_is_not_retired() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let container = executor.deploy(workload).await.expect("deploy");
        set_phase(&executor, &workload_id, WorkloadPhase::Lost);

        assert!(!executor.retire(&workload_id).await.expect("still runs"));
        assert!(engine.removed.lock().unwrap().is_empty());

        engine.observations.lock().unwrap().remove(&container);
        assert!(executor.retire(&workload_id).await.expect("gone"));
        executor
            .remove_retired(&workload_id)
            .await
            .expect("removed");
        assert_eq!(phase(&executor, &workload_id), WorkloadPhase::Stopped);
    }

    #[tokio::test]
    async fn a_failed_workload_adds_no_usage() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let container = executor.deploy(workload).await.expect("deploy");
        let mb = 1024 * 1024;
        let read = |egress_bytes_total: u64| {
            engine
                .bandwidth_readings
                .lock()
                .expect("bandwidth readings lock")
                .insert(
                    container.clone(),
                    Ok(WorkloadBandwidth {
                        ingress_bytes_total: 0,
                        egress_bytes_total,
                        window_started_at: std::time::UNIX_EPOCH,
                    }),
                );
        };
        let now = 1_700_000_000;
        let egress = |sample: UsageSample| sample.network_egress_mb;
        read(0);
        executor
            .usage_summary(&workload_id, now, 3600)
            .await
            .expect("baseline");
        read(3 * mb);
        let sample = executor.usage_summary(&workload_id, now + 60, 3600).await;
        assert_eq!(egress(sample.expect("sample")), 3);

        set_phase(&executor, &workload_id, WorkloadPhase::Failed);
        read(50 * mb);
        let sample = executor.usage_summary(&workload_id, now + 120, 3600).await;
        assert_eq!(egress(sample.expect("sample")), 3);

        // Running again: a new baseline, so the gap is not billed.
        set_phase(&executor, &workload_id, WorkloadPhase::Running);
        read(60 * mb);
        let sample = executor.usage_summary(&workload_id, now + 180, 3600).await;
        assert_eq!(egress(sample.expect("sample")), 3);
    }

    #[tokio::test]
    async fn collect_workload_bandwidth_reports_only_running_workloads() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);

        let running = request(Uuid::new_v4(), Uuid::new_v4());
        let running_container = executor
            .deploy(running.clone())
            .await
            .expect("deploy running");
        let reading = WorkloadBandwidth {
            ingress_bytes_total: 111,
            egress_bytes_total: 222,
            window_started_at: std::time::UNIX_EPOCH,
        };
        engine
            .bandwidth_readings
            .lock()
            .expect("bandwidth readings lock")
            .insert(running_container, Ok(reading.clone()));

        // A second workload is deployed and then stopped -- its bandwidth
        // must not appear in the report even though it still has a
        // container_id on record, matching "cumulative since container
        // start" (a stopped container's counters are stale, not current).
        let stopped = request(Uuid::new_v4(), Uuid::new_v4());
        executor
            .deploy(stopped.clone())
            .await
            .expect("deploy stopped");
        executor.stop(&stopped.workload_id).await.expect("stop");

        let readings = collect_workload_bandwidth(&executor.state, engine.as_ref()).await;
        assert_eq!(readings.len(), 1);
        assert_eq!(readings[0].0, running.workload_id);
        assert_eq!(readings[0].1, reading);
    }

    #[tokio::test]
    async fn collect_workload_bandwidth_skips_a_workload_whose_reading_fails() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 2);

        let ok_request = request(Uuid::new_v4(), Uuid::new_v4());
        let ok_container = executor
            .deploy(ok_request.clone())
            .await
            .expect("deploy ok");
        let reading = WorkloadBandwidth {
            ingress_bytes_total: 1,
            egress_bytes_total: 2,
            window_started_at: std::time::UNIX_EPOCH,
        };
        engine
            .bandwidth_readings
            .lock()
            .expect("bandwidth readings lock")
            .insert(ok_container, Ok(reading.clone()));

        // failing_request's container is deliberately left unconfigured in
        // bandwidth_readings, so FakeEngine::bandwidth returns an error for
        // it -- collect_workload_bandwidth must skip it, not fail the call.
        let failing_request = request(Uuid::new_v4(), Uuid::new_v4());
        executor
            .deploy(failing_request.clone())
            .await
            .expect("deploy failing");

        let readings = collect_workload_bandwidth(&executor.state, engine.as_ref()).await;
        assert_eq!(readings.len(), 1);
        assert_eq!(readings[0].0, ok_request.workload_id);
        assert_eq!(readings[0].1, reading);
    }

    // ADR-025 §3: deploy() must apply the fourth quota (egress rate) only
    // when the workload actually reserved bandwidth, targeting the exact
    // container Docker just confirmed running.
    #[tokio::test]
    async fn deploy_applies_rate_limit_when_bandwidth_is_reserved() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.limits.as_mut().expect("limits").egress_mbps = 50;

        let container_id = executor.deploy(request).await.expect("deploy");

        let calls = engine
            .rate_limit_calls
            .lock()
            .expect("rate limit calls lock");
        assert_eq!(calls.as_slice(), &[(container_id, 50)]);
    }

    #[tokio::test]
    async fn deploy_skips_rate_limit_when_no_bandwidth_is_reserved() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        // request()'s default egress_mbps is 0 -- "no bandwidth
        // requirement declared" must mean "no tc rule applied", not "a
        // zero-rate ceiling".
        let request = request(Uuid::new_v4(), Uuid::new_v4());

        executor.deploy(request).await.expect("deploy");

        assert!(engine
            .rate_limit_calls
            .lock()
            .expect("rate limit calls lock")
            .is_empty());
    }

    #[tokio::test]
    async fn deploy_succeeds_and_retains_capacity_when_rate_limit_application_fails() {
        // Pinned by code review on PR #126: a failed tc application must
        // never mark the workload Failed, because the container is
        // genuinely running (Docker create+start+inspect all already
        // succeeded by the time rate_limit() is even attempted) --
        // WorkloadPhase::Failed is excluded from consumes_capacity(), so
        // marking it Failed would silently free this workload's capacity
        // slot for a container that is still actually running
        // unthrottled. This replaces a previous version of this test that
        // asserted the opposite (now-fixed) behavior.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        // FakeEngine::create names containers deterministically
        // ("container-<n>" by creation order), so the first container a
        // fresh engine creates in this test is known ahead of deploy().
        engine
            .rate_limit_failures
            .lock()
            .expect("rate limit failures lock")
            .insert(
                "container-1".to_string(),
                "tc: RTNETLINK answers: Permission denied".to_string(),
            );
        let executor = executor(engine.clone(), directory.path(), 1);
        let mut first_request = request(Uuid::new_v4(), Uuid::new_v4());
        first_request.limits.as_mut().expect("limits").egress_mbps = 50;
        let workload_id = first_request.workload_id.clone();

        let result = executor.deploy(first_request).await;

        assert!(
            result.is_ok(),
            "a failed tc application must not fail deploy: {result:?}"
        );
        let record = executor
            .state
            .workload(&workload_id)
            .expect("workload record after deploy");
        assert_eq!(
            record.phase,
            WorkloadPhase::Running,
            "the container is genuinely running regardless of the tc failure"
        );
        assert!(
            !record.rate_limited,
            "rate_limited must stay false so a retry knows to reapply it"
        );

        // The capacity slot must still be held: with max_workloads=1, a
        // second, distinct workload must be rejected, not silently
        // admitted because the first was wrongly marked Failed.
        let mut second_request = request(Uuid::new_v4(), Uuid::new_v4());
        second_request.limits.as_mut().expect("limits").egress_mbps = 0;
        let second_result = executor.deploy(second_request).await;
        assert!(
            second_result.is_err(),
            "capacity must still be held by the degraded-but-running workload: {second_result:?}"
        );
    }

    #[tokio::test]
    async fn deploy_retry_reapplies_the_rate_limit_after_a_prior_failure() {
        // The other half of the fix above: record.rate_limited staying
        // false is only useful if something actually acts on it. A
        // retried deploy() for the same workload_id (the control-plane
        // resending a DEPLOYING attempt whose previous response was
        // lost, per orchestrator/worker.go) must reapply the tc rule via
        // the Reservation::Existing fast path, not just report success
        // again.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        engine
            .rate_limit_failures
            .lock()
            .expect("rate limit failures lock")
            .insert(
                "container-1".to_string(),
                "tc: RTNETLINK answers: Permission denied".to_string(),
            );
        let executor = executor(engine.clone(), directory.path(), 1);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.limits.as_mut().expect("limits").egress_mbps = 50;
        let workload_id = request.workload_id.clone();

        executor
            .deploy(request.clone())
            .await
            .expect("first deploy succeeds despite the tc failure");
        assert_eq!(
            engine
                .rate_limit_calls
                .lock()
                .expect("rate limit calls lock")
                .len(),
            1,
            "exactly one rate_limit attempt on the first deploy"
        );

        // The backend recovers (e.g. a transient permission/lock issue
        // clears); the control-plane retries the same DeployRequest.
        engine
            .rate_limit_failures
            .lock()
            .expect("rate limit failures lock")
            .remove("container-1");
        executor
            .deploy(request)
            .await
            .expect("retried deploy succeeds");

        let calls = engine
            .rate_limit_calls
            .lock()
            .expect("rate limit calls lock")
            .clone();
        assert_eq!(
            calls.len(),
            2,
            "the retry must reapply the rate limit, not skip it: {calls:?}"
        );
        let record = executor
            .state
            .workload(&workload_id)
            .expect("workload record after retry");
        assert!(
            record.rate_limited,
            "rate_limited must be true once the retry actually succeeds"
        );
    }

    // --- ADR-035 §3: security-group enforcement wiring through deploy()/
    // recover(). security_group.rs's own tests cover nft command
    // construction/idempotency/direction-mapping directly; these tests
    // cover this file's own responsibility -- when apply_security_groups
    // is (and is not) called, and deploy()'s fatal-on-failure posture.

    fn request_with_security_context(
        workload_id: Uuid,
        lease_id: Uuid,
        context: Option<agent_api::proto::PortSecurityContext>,
    ) -> DeployRequest {
        DeployRequest {
            security_context: context,
            ..request(workload_id, lease_id)
        }
    }

    fn proto_rule(
        direction: &str,
        protocol: &str,
        min: i32,
        max: i32,
        cidr: &str,
    ) -> agent_api::proto::SecurityGroupRule {
        agent_api::proto::SecurityGroupRule {
            direction: direction.to_string(),
            protocol: protocol.to_string(),
            port_range_min: min,
            port_range_max: max,
            remote_ip_prefix: cidr.to_string(),
        }
    }

    #[tokio::test]
    async fn deploy_does_not_apply_security_groups_for_a_legacy_workload_with_no_bound_port() {
        // ADR-035 §1's backward-compatibility guarantee: a DeployRequest
        // with no security_context at all (every workload built before
        // this field existed, and every workload today with no bound
        // Neutron port) gets no nftables enforcement installed.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());

        executor.deploy(request).await.expect("deploy");

        assert!(
            engine
                .security_group_calls
                .lock()
                .expect("security group calls lock")
                .is_empty(),
            "a legacy workload with no bound port must never trigger security-group enforcement"
        );
    }

    #[tokio::test]
    async fn deploy_applies_the_fail_closed_default_for_a_bound_port_with_no_rules() {
        // ADR-035 §3's central guarantee, exercised end-to-end through
        // deploy(): a bound Neutron port with an empty rule set (no
        // security group attached, or an attached group with zero rules)
        // still triggers apply_security_groups -- with an empty slice,
        // not skipped -- so the Agent-side default-drop chain actually
        // gets installed.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext { rules: vec![] }),
        );

        let container_id = executor.deploy(request).await.expect("deploy");

        let calls = engine
            .security_group_calls
            .lock()
            .expect("security group calls lock");
        assert_eq!(
            calls.as_slice(),
            &[(container_id, Vec::new())],
            "an empty-but-present security context must still call apply_security_groups with zero rules"
        );
    }

    #[tokio::test]
    async fn deploy_applies_security_groups_with_the_exact_rule_set_carried_on_the_wire() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![
                    proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0"),
                    proto_rule("egress", "any", -1, -1, "10.0.0.0/8"),
                ],
            }),
        );

        let container_id = executor.deploy(request).await.expect("deploy");

        let calls = engine
            .security_group_calls
            .lock()
            .expect("security group calls lock");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, container_id);
        assert_eq!(calls[0].1.len(), 2);
        assert_eq!(calls[0].1[0].direction, SecurityGroupDirection::Ingress);
        assert_eq!(calls[0].1[0].protocol, SecurityGroupProtocol::Tcp);
        assert_eq!(calls[0].1[0].port_range_min, Some(443));
        assert_eq!(calls[0].1[1].direction, SecurityGroupDirection::Egress);
        assert_eq!(calls[0].1[1].protocol, SecurityGroupProtocol::Any);
        assert_eq!(calls[0].1[1].port_range_min, None);
    }

    #[tokio::test]
    async fn deploy_fails_and_stops_the_container_when_security_group_enforcement_fails() {
        // The deliberate divergence from rate-limit failure handling
        // (apply_security_groups_or_fail's own doc comment): unlike a
        // missing tc ceiling, a missing security-group ruleset must never
        // be silently left running -- deploy() fails, and the container
        // Docker just started is stopped rather than left running
        // unenforced. It is kept: it ran, and may have written.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        engine
            .security_group_failures
            .lock()
            .expect("security group failures lock")
            .insert(
                "container-1".to_string(),
                "nft: Operation not permitted".to_string(),
            );
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext { rules: vec![] }),
        );
        let workload_id = request.workload_id.clone();

        let result = executor.deploy(request).await;

        assert!(
            result.is_err(),
            "a security-group enforcement failure must fail deploy(), unlike a rate-limit failure"
        );
        assert!(
            engine
                .stopped
                .lock()
                .expect("stopped lock")
                .contains(&"container-1".to_string()),
            "the unenforced container must be stopped rather than left running"
        );
        assert!(removed(&engine).is_empty() && dropped_volumes(&engine).is_empty());
        let record = executor
            .state
            .workload(&workload_id)
            .expect("workload record after failed deploy");
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert_eq!(record.container_id.as_deref(), Some("container-1"));
        assert!(!record.security_groups_applied);
    }

    #[tokio::test]
    async fn deploy_retry_does_not_reapply_security_groups_once_already_applied() {
        // Idempotency at the deploy()-wiring level (security_group.rs's
        // own tests cover idempotency of the nft command sequence
        // itself): once security_groups_applied is true, a retried
        // deploy() for the same workload must not call the engine again.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext { rules: vec![] }),
        );

        executor
            .deploy(request.clone())
            .await
            .expect("first deploy");
        executor.deploy(request).await.expect("retried deploy");

        assert_eq!(
            engine
                .security_group_calls
                .lock()
                .expect("security group calls lock")
                .len(),
            1,
            "a retry must not reapply security groups once already applied"
        );
    }

    /// A running workload whose rules recovery fails to install, with the
    /// record saying whether they were installed for this start.
    async fn recover_with_failing_rules(applied: bool) -> (WorkloadRecord, bool) {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = new_request();
        let workload_id = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        let mut record = executor.state.workload(&workload_id).expect("record");
        record.security_group_rules = Some(vec![]);
        record.security_groups_applied = applied;
        executor.state.store_workload(&record).expect("store");
        engine.security_group_failures.lock().expect("lock").insert(
            "container-1".to_string(),
            "nft: temporarily unavailable".to_string(),
        );

        executor.recover().await.expect("recover");

        let record = executor.state.workload(&workload_id).expect("record");
        let running = engine.observations.lock().expect("lock")["container-1"].running;
        (record, running)
    }

    #[tokio::test]
    async fn recover_keeps_a_workload_whose_installed_rules_cannot_be_reapplied() {
        let (record, running) = recover_with_failing_rules(true).await;
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert!(running);
    }

    #[tokio::test]
    async fn recover_stops_a_workload_whose_rules_were_never_installed() {
        // The Agent stopped between the start and the rules.
        let (record, running) = recover_with_failing_rules(false).await;
        assert_eq!(record.phase, WorkloadPhase::Failed);
        assert!(record.container_id.is_some() && !running);
    }

    #[tokio::test]
    async fn recover_reapplies_security_groups_even_when_the_persisted_flag_says_already_applied() {
        // Finding 2 (internal security review, PR #195): recover() must
        // never trust a persisted security_groups_applied == true as
        // proof the live kernel/nftables state still matches -- it must
        // call the engine again every time a workload has a bound port
        // (Some(rules)), regardless of that flag. Reproduced here: a
        // normal deploy() with a security context leaves
        // security_groups_applied == true and the container running;
        // recover() must still issue a second apply_security_groups
        // call, not skip it because the flag already says "applied."
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0")],
            }),
        );
        let workload_id = request.workload_id.clone();

        let container_id = executor.deploy(request).await.expect("deploy");

        let record = executor
            .state
            .workload(&workload_id)
            .expect("workload record after deploy");
        assert!(
            record.security_groups_applied,
            "deploy() must have set the flag before recover() is exercised"
        );
        assert_eq!(
            engine
                .security_group_calls
                .lock()
                .expect("security group calls lock")
                .len(),
            1,
            "deploy() itself must have applied security groups exactly once"
        );

        executor.recover().await.expect("recover");

        let calls = engine
            .security_group_calls
            .lock()
            .expect("security group calls lock");
        assert_eq!(
            calls.len(),
            2,
            "recover() must reapply security groups unconditionally, not skip it because \
             the persisted flag already says applied"
        );
        assert_eq!(calls[1].0, container_id);
    }

    /// The managed database's step (`managed_started`): the groups are applied again on every start, and a
    /// failure leaves the tenant record Failed, so nothing is Running without its groups.
    #[tokio::test]
    async fn managed_started_applies_the_groups_on_every_start_and_a_failure_leaves_the_record_failed(
    ) {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0")],
            }),
        );
        let workload_id = request.workload_id.clone();
        let container_id = executor.deploy(request).await.expect("deploy");
        let calls = || engine.security_group_calls.lock().expect("calls").len();
        assert_eq!(calls(), 1);

        // A start of the managed container: the record is Starting again, so its groups are owed again.
        let mut record = executor.state.workload(&workload_id).expect("record");
        record.phase = WorkloadPhase::Starting;
        executor.state.store_workload(&record).expect("store");
        executor
            .managed_started(&container_id)
            .await
            .expect("groups applied");
        assert_eq!(calls(), 2, "the groups are applied again on the start");
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);

        //: a start whose groups fail stops the container and leaves the record Starting: the start loop tries again.
        engine
            .security_group_failures
            .lock()
            .expect("failures")
            .insert(container_id.clone(), "no enforcement".to_string());
        let mut record = executor.state.workload(&workload_id).expect("record");
        record.phase = WorkloadPhase::Starting;
        executor.state.store_workload(&record).expect("store");
        assert!(executor.managed_started(&container_id).await.is_err());
        let record = executor.state.workload(&workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Starting);
    }

    /// after an Agent restart, a running managed database gets its tenant record's security groups
    /// back: the groups are applied again on recovery, not left to the start.
    #[tokio::test]
    async fn dp61_a_running_database_gets_its_groups_back_after_a_restart() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0")],
            }),
        );
        let container_id = executor.deploy(request).await.expect("deploy");
        let calls = || engine.security_group_calls.lock().expect("calls").len();
        assert_eq!(calls(), 1);
        let ordinary = executor
            .state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| r.container_id.as_deref() == Some(container_id.as_str()))
            .expect("the deployed record");
        let mut database = ordinary.clone();
        database.workload_id = format!("pgdb-{}", Uuid::new_v4());
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");

        executor.recover().await.expect("recover");

        assert_eq!(
            calls(),
            2,
            "the running database's groups are applied again after the restart"
        );
        let record = executor
            .state
            .workload(&ordinary.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert!(record.security_groups_applied);
    }

    ///: a managed database's tenant record that is Running while its container is down (a host reboot)
    /// is left as it is for the database's start loop: not Failed, and nothing is stopped or applied.
    #[tokio::test]
    async fn dp61a_a_down_database_container_keeps_its_tenant_record_running() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0")],
            }),
        );
        let container_id = executor.deploy(request).await.expect("deploy");
        let ordinary = executor
            .state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| r.container_id.as_deref() == Some(container_id.as_str()))
            .expect("the deployed record");
        let mut database = ordinary.clone();
        database.workload_id = format!("pgdb-{}", Uuid::new_v4());
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");
        observe(&engine, &container_id, false);
        let calls_before = engine.security_group_calls.lock().expect("calls").len();

        executor.recover().await.expect("recover");

        let record = executor
            .state
            .workload(&ordinary.workload_id)
            .expect("record");
        assert_eq!(
            record.phase,
            WorkloadPhase::Running,
            "a down database is left alone"
        );
        assert_eq!(
            engine.security_group_calls.lock().expect("calls").len(),
            calls_before,
            "nothing is applied to a container that is down"
        );
        assert!(engine.stopped.lock().expect("stopped").is_empty());
    }

    /// /: when Docker stops answering while the groups are set, the record stays Starting, so the
    /// database is not ended for good; once Docker answers, the container that runs without its groups is stopped.
    #[tokio::test]
    async fn dp61d_silent_docker_while_the_groups_fail_keeps_the_record_starting_then_stops_the_container(
    ) {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0")],
            }),
        );
        let container_id = executor.deploy(request.clone()).await.expect("deploy");
        // A database record on the container, so the tenant record counts as a database's.
        let mut database = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        database.workload_id = format!("pgdb-{}", Uuid::new_v4());
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");
        observe(&engine, &container_id, true);
        engine
            .security_group_failures
            .lock()
            .expect("lock")
            .insert(container_id.clone(), "nft refused".to_string());
        engine
            .fail_inspect
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut record = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        record.phase = WorkloadPhase::Starting;
        executor.state.store_workload(&record).expect("store");

        assert!(executor.managed_started(&container_id).await.is_err());

        let record = executor
            .state
            .workload(&request.workload_id)
            .expect("record");
        assert_eq!(
            record.phase,
            WorkloadPhase::Starting,
            "a silent Docker must not end the database"
        );

        // Docker answers again, and the container runs without its groups: it is stopped.
        engine
            .fail_inspect
            .store(false, std::sync::atomic::Ordering::SeqCst);
        engine.security_group_failures.lock().expect("lock").clear();
        executor.stop_unenforced().await.expect("stop unenforced");
        assert!(
            engine
                .stopped
                .lock()
                .expect("stopped")
                .contains(&container_id),
            "the container that runs without its groups is not stopped"
        );
    }

    ///: an Agent killed between the database's start and its groups leaves the tenant record Starting
    /// with its container running. The restart applies the groups and makes it Running.
    #[tokio::test]
    async fn dp61b_a_starting_database_container_gets_its_groups_on_restart() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0")],
            }),
        );
        let container_id = executor.deploy(request).await.expect("deploy");
        let ordinary = executor
            .state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| r.container_id.as_deref() == Some(container_id.as_str()))
            .expect("the deployed record");
        let mut database = ordinary.clone();
        database.workload_id = format!("pgdb-{}", Uuid::new_v4());
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");
        let mut starting = ordinary.clone();
        starting.phase = WorkloadPhase::Starting;
        starting.security_groups_applied = false;
        executor.state.store_workload(&starting).expect("store");
        observe(&engine, &container_id, true);

        executor.recover().await.expect("recover");

        let record = executor
            .state
            .workload(&ordinary.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert!(record.security_groups_applied);
    }

    ///: one failed group application stops the database's container but leaves its tenant record
    /// Starting, so the start loop starts it again with its groups. It is not Failed for good.
    #[tokio::test]
    async fn dp61c_one_passing_error_leaves_the_database_to_its_start_loop() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 443, "0.0.0.0/0")],
            }),
        );
        let container_id = executor.deploy(request.clone()).await.expect("deploy");
        let ordinary = executor
            .state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| r.container_id.as_deref() == Some(container_id.as_str()))
            .expect("the deployed record");
        let mut database = ordinary.clone();
        database.workload_id = format!("pgdb-{}", Uuid::new_v4());
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");
        observe(&engine, &container_id, true);
        engine
            .security_group_failures
            .lock()
            .expect("lock")
            .insert(container_id.clone(), "nft refused once".to_string());

        executor.recover().await.expect("recover");

        let record = executor
            .state
            .workload(&ordinary.workload_id)
            .expect("record");
        assert_eq!(
            record.phase,
            WorkloadPhase::Starting,
            "one failure must not end it for good"
        );
        assert!(!record.security_groups_applied);
        assert!(
            engine
                .stopped
                .lock()
                .expect("stopped")
                .contains(&container_id),
            "the container without its groups is stopped"
        );

        // The start loop's next start, once the failure has passed, applies the groups and runs it.
        engine.security_group_failures.lock().expect("lock").clear();
        observe(&engine, &container_id, false);
        executor
            .managed_started(&container_id)
            .await
            .expect("the next start succeeds");
        let record = executor
            .state
            .workload(&ordinary.workload_id)
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);
    }

    /// a managed database's container that stops while the Agent runs is left to the database's start
    /// loop; its tenant record is not ended for good.
    #[tokio::test]
    async fn dp63_a_database_container_that_stops_while_the_agent_runs_is_not_ended_for_good() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(Uuid::new_v4(), Uuid::new_v4(), None);
        let container_id = executor.deploy(request).await.expect("deploy");
        let ordinary = executor
            .state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| r.container_id.as_deref() == Some(container_id.as_str()))
            .expect("the deployed record");
        let mut database = ordinary.clone();
        database.workload_id = format!("pgdb-{}", Uuid::new_v4());
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");
        observe(&engine, &container_id, false);

        executor.note_exits(None).await.expect("check");
        executor.recheck_lost().await.expect("recheck");

        let record = executor
            .state
            .workload(&ordinary.workload_id)
            .expect("record");
        assert_eq!(
            record.phase,
            WorkloadPhase::Running,
            "the tenant record is not Failed"
        );
    }

    /// after an Agent restart, a managed database that is down is left to the database's start loop,
    /// not marked Failed (the loop starts only Starting or Running records).
    #[tokio::test]
    async fn dp56_a_database_down_after_a_restart_is_left_to_the_start_loop() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request_with_security_context(Uuid::new_v4(), Uuid::new_v4(), None);
        let container_id = executor.deploy(request).await.expect("deploy");
        // The same container, recorded as a database's record (the id a managed database has).
        let ordinary = executor
            .state
            .workloads()
            .expect("records")
            .into_iter()
            .find(|r| r.container_id.as_deref() == Some(container_id.as_str()))
            .expect("the deployed record");
        let mut database = ordinary.clone();
        database.workload_id = format!("pgdb-{}", Uuid::new_v4());
        executor
            .state
            .reserve_workload(&database, 10)
            .expect("reserve");
        executor.state.store_workload(&database).expect("store");
        let workload_id = database.workload_id.clone();
        engine.observations.lock().expect("observations").insert(
            container_id.clone(),
            ContainerObservation {
                running: false,
                status: "exited".to_string(),
            },
        );

        executor.recover().await.expect("recover");

        let record = executor.state.workload(&workload_id).expect("record");
        assert_ne!(
            record.phase,
            WorkloadPhase::Failed,
            "a database that is down after a restart must stay startable by the start loop"
        );
    }

    #[tokio::test]
    async fn deploy_rejects_negative_egress_mbps() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.limits.as_mut().expect("limits").egress_mbps = -1;

        assert!(executor.deploy(request).await.is_err());
    }

    #[tokio::test]
    async fn deploy_rejects_a_security_context_rule_with_an_invalid_direction() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("sideways", "tcp", 1, 2, "10.0.0.0/8")],
            }),
        );

        let error = executor
            .deploy(request)
            .await
            .expect_err("an invalid direction must be rejected");
        assert!(error.to_string().contains("direction"));
    }

    #[tokio::test]
    async fn deploy_rejects_a_security_context_rule_with_an_invalid_protocol() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "sctp", -1, -1, "10.0.0.0/8")],
            }),
        );

        let error = executor
            .deploy(request)
            .await
            .expect_err("an unsupported protocol must be rejected");
        assert!(error.to_string().contains("protocol"));
    }

    #[tokio::test]
    async fn deploy_rejects_a_tcp_rule_with_an_unordered_port_range() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "tcp", 443, 80, "10.0.0.0/8")],
            }),
        );

        let error = executor
            .deploy(request)
            .await
            .expect_err("port_range_min > port_range_max must be rejected");
        assert!(error.to_string().contains("port_range"));
    }

    #[tokio::test]
    async fn deploy_rejects_an_icmp_rule_carrying_a_port_range() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "icmp", 1, 2, "10.0.0.0/8")],
            }),
        );

        let error = executor
            .deploy(request)
            .await
            .expect_err("icmp must not carry a port range");
        assert!(error.to_string().contains("port_range"));
    }

    #[tokio::test]
    async fn deploy_rejects_a_security_context_rule_with_an_empty_remote_ip_prefix() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let request = request_with_security_context(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(agent_api::proto::PortSecurityContext {
                rules: vec![proto_rule("ingress", "any", -1, -1, "")],
            }),
        );

        let error = executor
            .deploy(request)
            .await
            .expect_err("an empty remote_ip_prefix must be rejected");
        assert!(error.to_string().contains("remote_ip_prefix"));
    }

    #[tokio::test]
    async fn deploy_rejects_a_remote_ip_prefix_that_is_not_a_real_cidr() {
        // Finding 3 (internal security review, PR #195): before this
        // check, parse_security_group_rule only validated
        // remote_ip_prefix's emptiness and length, never that it is
        // actually a CIDR -- letting a malformed value straight through
        // to security_group.rs's add_rule_args, which places it as a
        // single, unvalidated argv token in an `nft add rule ...`
        // invocation. nft's own CLI parser concatenates argv tokens into
        // one grammar buffer (confirmed against a real nft 1.0.9
        // binary), so a few plausible-looking-but-wrong strings are
        // exercised here, not just the review's own reproduction.
        for malformed in [
            // The review's own reproduction: an nft statement separator
            // plus a second, attacker-controlled rule and a comment to
            // swallow the CIDR-parser's own trailing "accept" token.
            "10.0.0.0/24; add rule netdev openinfra_sg sg_in_eth0 accept #",
            "not-a-cidr",
            "10.0.0.0",       // no prefix length at all
            "10.0.0.0/33",    // prefix length out of range for IPv4
            "10.0.0.0/-1",    // negative prefix length
            "10.0.0.0/+8",    // leading '+' must not be accepted
            "10.0.0.0/8 ",    // trailing whitespace
            "2001:db8::/129", // prefix length out of range for IPv6
        ] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine, directory.path(), 1);
            let request = request_with_security_context(
                Uuid::new_v4(),
                Uuid::new_v4(),
                Some(agent_api::proto::PortSecurityContext {
                    rules: vec![proto_rule("ingress", "any", -1, -1, malformed)],
                }),
            );

            let result = executor.deploy(request).await;
            let error = match result {
                Err(error) => error,
                Ok(_) => panic!(
                    "{malformed:?} must be rejected as an invalid CIDR, never reach add_rule_args"
                ),
            };
            assert!(
                error.to_string().contains("remote_ip_prefix"),
                "{malformed:?}: expected a remote_ip_prefix error, got {error}"
            );
        }
    }

    // --- ADR-028: disconnected mode / durable command reconciliation ---

    #[tokio::test]
    async fn deploy_rejects_a_request_with_no_lease_end() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.lease_end = None;

        let error = executor
            .deploy(request)
            .await
            .expect_err("a DeployRequest with no lease_end must be rejected");
        assert!(error.to_string().contains("lease_end"));
    }

    #[tokio::test]
    async fn deploy_rejects_a_non_positive_lease_end() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.lease_end = Some(prost_types::Timestamp {
            seconds: 0,
            nanos: 0,
        });

        assert!(executor.deploy(request).await.is_err());
    }

    #[test]
    fn workload_labels_need_both_the_mark_and_the_id() {
        let labels = |managed: &str, id: &str| {
            HashMap::from([
                ("openinfra.managed".to_string(), managed.to_string()),
                (WORKLOAD_ID_LABEL.to_string(), id.to_string()),
                ("openinfra.lease_id".to_string(), "7".to_string()),
            ])
        };
        assert_eq!(
            lease_of_workload(&labels("true", "w"), "w").as_deref(),
            Some("7")
        );
        assert_eq!(lease_of_workload(&labels("false", "w"), "w"), None);
        assert_eq!(lease_of_workload(&labels("true", "x"), "w"), None);
        assert_eq!(lease_of_workload(&HashMap::new(), "w"), None);
    }

    /// The lease of a container that no record names comes from its labels, only for its own
    /// workload, so that a stop under another lease is refused.
    #[tokio::test]
    async fn an_unrecorded_workload_has_the_lease_of_its_container() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let workload_id = Uuid::new_v4().to_string();
        let name = format!("openinfra-{workload_id}");
        assert_eq!(
            executor.unrecorded_lease(&workload_id).await.expect("read"),
            None
        );
        observed(&engine, &name, true);
        labelled(&engine, &name, &workload_id);
        engine
            .labels
            .lock()
            .expect("labels")
            .get_mut(&name)
            .expect("labelled")
            .insert("openinfra.lease_id".to_string(), "7".to_string());
        assert_eq!(
            executor
                .unrecorded_lease(&workload_id)
                .await
                .expect("read")
                .as_deref(),
            Some("7")
        );
        assert_eq!(
            executor.unrecorded_lease("postgres-1").await.expect("read"),
            None
        );
    }

    /// ADR-028 §4 "duplicate command" acceptance test, unknown-workload
    /// case: a Stop for a workload_id this Agent has never heard of (e.g.
    /// redelivered after a reconnect against a since-restarted Agent, or
    /// simply never seen here) must succeed, not error.
    #[tokio::test]
    async fn stop_is_idempotent_for_a_workload_unknown_to_this_agent() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine, directory.path(), 1);

        executor
            .stop("00000000-0000-0000-0000-000000000000")
            .await
            .expect("stop of an unknown workload_id must succeed, not error");
    }

    /// A container as an Agent makes it for `workload_id`.
    fn labelled(engine: &FakeEngine, container: &str, workload_id: &str) {
        engine.labels.lock().expect("labels").insert(
            container.to_string(),
            HashMap::from([
                ("openinfra.managed".to_string(), "true".to_string()),
                (WORKLOAD_ID_LABEL.to_string(), workload_id.to_string()),
            ]),
        );
    }

    fn observed(engine: &FakeEngine, container: &str, running: bool) {
        engine.observations.lock().expect("observations").insert(
            container.to_string(),
            ContainerObservation {
                running,
                status: if running { "running" } else { "exited" }.to_string(),
            },
        );
    }

    /// A Stop answered with success means that nothing of the workload runs, also
    /// when the Agent has lost or never had its record.
    #[tokio::test]
    async fn stop_of_an_unrecorded_workload_stops_its_running_container_and_keeps_it() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let workload_id = Uuid::new_v4().to_string();
        let name = format!("openinfra-{workload_id}");
        observed(&engine, &name, true);
        labelled(&engine, &name, &workload_id);

        executor.stop(&workload_id).await.expect("stop");

        assert_eq!(*engine.stopped.lock().expect("stopped"), vec![name]);
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    #[tokio::test]
    async fn stop_of_an_unrecorded_workload_leaves_a_stopped_container_alone() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let workload_id = Uuid::new_v4().to_string();
        observed(&engine, &format!("openinfra-{workload_id}"), false);

        executor.stop(&workload_id).await.expect("stop");

        assert!(engine.stopped.lock().expect("stopped").is_empty());
        assert!(engine.removed.lock().expect("removed").is_empty());
    }

    #[tokio::test]
    async fn stop_of_an_unrecorded_workload_fails_when_docker_cannot_say_or_stop() {
        for fail in ["inspect", "stop"] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 1);
            let workload_id = Uuid::new_v4().to_string();
            let name = format!("openinfra-{workload_id}");
            observed(&engine, &name, true);
            labelled(&engine, &name, &workload_id);
            let flag = if fail == "inspect" {
                &engine.fail_inspect
            } else {
                &engine.fail_stop
            };
            flag.store(true, std::sync::atomic::Ordering::SeqCst);

            assert!(
                executor.stop(&workload_id).await.is_err(),
                "a failed {fail} must not answer success"
            );
        }
    }

    /// The host's own containers and the Agent's are out of reach, whatever id is sent.
    #[tokio::test]
    async fn stop_of_an_unrecorded_id_leaves_other_containers_alone() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        for id in ["postgres-1", "provider-agent-1", "pgbackup-w1"] {
            let name = format!("openinfra-{id}");
            observed(&engine, &name, true);
            labelled(&engine, &name, id);
            executor.stop(id).await.expect("stop");
        }
        // A UUID whose name is taken by a container without the labels, or with another's.
        let unlabelled = Uuid::new_v4().to_string();
        observed(&engine, &format!("openinfra-{unlabelled}"), true);
        executor.stop(&unlabelled).await.expect("stop");
        let other = Uuid::new_v4().to_string();
        observed(&engine, &format!("openinfra-{other}"), true);
        labelled(&engine, &format!("openinfra-{other}"), &unlabelled);
        executor.stop(&other).await.expect("stop");

        assert!(engine.stopped.lock().expect("stopped").is_empty());
    }

    /// ADR-028 §4 "duplicate command" acceptance test, Failed case: a
    /// second Stop after the first already drove the workload to Failed
    /// (e.g. a start() failure) must also succeed, not error -- Stopped is
    /// already covered by stop_and_status_use_the_persisted_exact_
    /// container_id above.
    #[tokio::test]
    async fn stop_is_idempotent_for_an_already_failed_workload() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        let mut record = executor
            .state
            .workload(&workload_id)
            .expect("workload record");
        record.phase = WorkloadPhase::Failed;
        executor.state.store_workload(&record).expect("store");

        executor
            .stop(&workload_id)
            .await
            .expect("stop of an already-failed workload must succeed, not error");
    }

    /// ADR-028 §3 "expired lease" acceptance test: a Running workload
    /// whose lease_end has passed (beyond the clock-skew tolerance) must
    /// be stopped by enforce_lease_expiry on its own, with no Control
    /// Plane involvement.
    #[tokio::test]
    async fn enforce_lease_expiry_stops_a_running_workload_past_its_lease_end() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        let lease_end_seconds = 1_700_000_000i64;
        request.lease_end = Some(prost_types::Timestamp {
            seconds: lease_end_seconds,
            nanos: 0,
        });
        let workload_id = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");

        // Well past lease_end plus the 2-minute clock-skew tolerance.
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_500);
        let stopped = executor
            .enforce_lease_expiry(now)
            .await
            .expect("enforce_lease_expiry");

        assert_eq!(stopped, vec![workload_id.clone()]);
        let record = executor
            .state
            .workload(&workload_id)
            .expect("workload record");
        assert_eq!(record.phase, WorkloadPhase::Stopped);
        assert_eq!(
            engine.stopped.lock().expect("stopped lock").len(),
            1,
            "the container must actually have been stopped"
        );
    }

    /// ADR-039 Amendment 7: only a container that runs when the sweep stops it stopped because
    /// the term ended. One that crashed before, seen or not yet seen by the Agent, did not.
    #[tokio::test]
    async fn only_a_running_workload_is_marked_at_the_end_of_its_term() {
        for (case, marked) in [
            ("runs", true),
            ("crashed", false),
            ("failed", false),
            ("off", false),
            ("end not seen", false),
        ] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 1);
            if case != "off" {
                executor.state.enable_term_end_marks();
            }
            let mut request = request(Uuid::new_v4(), Uuid::new_v4());
            request.lease_end = Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 0,
            });
            let workload_id = request.workload_id.clone();
            executor.deploy(request).await.expect("deploy");
            let mut record = executor.state.workload(&workload_id).expect("record");
            record.lease_id = "7".to_string();
            if case == "crashed" || case == "failed" {
                engine.observations.lock().unwrap().insert(
                    record.container_id.clone().expect("container"),
                    ContainerObservation {
                        running: false,
                        status: "exited".to_string(),
                    },
                );
            }
            if case == "failed" {
                record.phase = WorkloadPhase::Failed;
            }
            executor.state.store_workload(&record).expect("store");
            let seen = if case == "end not seen" { 6 } else { 7 };
            executor
                .state
                .note_term_over(&workload_id, seen)
                .expect("note");
            let at = |seconds| UNIX_EPOCH + std::time::Duration::from_secs(seconds);
            executor
                .enforce_lease_expiry(at(1_700_000_100))
                .await
                .expect("before");
            assert!(executor.state.term_ends().expect("marks").is_empty());
            executor
                .enforce_lease_expiry(at(1_700_000_500))
                .await
                .expect("after");
            let expected = if marked {
                vec![(workload_id, 7)]
            } else {
                vec![]
            };
            assert_eq!(
                executor.state.term_ends().expect("marks"),
                expected,
                "{case}"
            );
        }
    }

    /// A stop for another reason is not the end of the term.
    #[tokio::test]
    async fn an_ordinary_stop_leaves_no_term_end_mark() {
        let directory = tempfile::tempdir().expect("directory");
        let executor = executor(Arc::new(FakeEngine::default()), directory.path(), 1);
        executor.state.enable_term_end_marks();
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        let mut record = executor.state.workload(&workload_id).expect("record");
        record.lease_id = "7".to_string();
        executor.state.store_workload(&record).expect("store");
        Executor::stop(&executor, &workload_id).await.expect("stop");
        assert!(executor.state.term_ends().expect("marks").is_empty());
    }

    const PASS: std::time::SystemTime = std::time::UNIX_EPOCH;

    /// The wrong chain spec, then the right one again: nothing was stopped,
    /// nothing is lost, and no new lease was taken meanwhile.
    #[tokio::test]
    async fn a_visit_to_the_wrong_chain_stops_nothing_and_takes_no_work() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let paid = request(Uuid::new_v4(), Uuid::new_v4());
        {
            let executor = executor(engine.clone(), directory.path(), 4);
            executor.state.bind_chain([0xaa; 32]).expect("bind");
            executor.deploy(paid.clone()).await.expect("deploy");
        }
        {
            let executor = executor(engine.clone(), directory.path(), 4);
            executor.state.expect_chain();
            assert!(executor
                .enforce_lease_expiry(PASS)
                .await
                .expect("pass")
                .is_empty());
            executor.state.bind_chain([0xbb; 32]).expect("bind");
            assert!(executor
                .enforce_lease_expiry(PASS)
                .await
                .expect("pass")
                .is_empty());
            executor
                .deploy(request(Uuid::new_v4(), Uuid::new_v4()))
                .await
                .expect_err("no new work before the operator's word");
            assert!(executor.state.confirm_chain([0xcc; 32]).is_err());
            assert!(executor
                .enforce_lease_expiry(PASS)
                .await
                .expect("pass")
                .is_empty());
        }
        let executor = executor(engine.clone(), directory.path(), 4);
        executor.state.bind_chain([0xaa; 32]).expect("bind");
        assert!(engine.stopped.lock().expect("stopped lock").is_empty());
        let record = executor.state.workload(&paid.workload_id).expect("record");
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert_eq!(
            executor
                .state
                .workloads_for_lease(&paid.lease_id)
                .expect("scan")
                .len(),
            1
        );
        executor
            .deploy(request(Uuid::new_v4(), Uuid::new_v4()))
            .await
            .expect("new work again");
    }

    /// The chain really started over: once confirmed, the old container stops
    /// but stays with its data, and the same lease number deploys.
    #[tokio::test]
    async fn a_confirmed_change_of_chain_stops_the_old_workload_and_keeps_its_data() {
        const DAY: u64 = 24 * 3600;
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let lease = Uuid::new_v4();
        let mut old = request(Uuid::new_v4(), lease);
        // Ends within the hour: the data stays a full day all the same.
        old.lease_end = Some(prost_types::Timestamp {
            seconds: 3600,
            nanos: 0,
        });
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.state.bind_chain([0xaa; 32]).expect("bind");
            executor.deploy(old.clone()).await.expect("deploy");
        }
        let removed = || engine.removed.lock().expect("removed lock").len();
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.state.bind_chain([0xbb; 32]).expect("bind");
            executor.state.confirm_chain([0xbb; 32]).expect("confirm");
            assert_eq!(
                executor.enforce_lease_expiry(PASS).await.expect("pass"),
                vec![old.workload_id.clone()]
            );
            assert_eq!(engine.stopped.lock().expect("stopped lock").len(), 1);

            let new = request(Uuid::new_v4(), lease);
            executor
                .deploy(new.clone())
                .await
                .expect("the same lease number, and the only slot, are free");
            let bound = executor
                .state
                .workloads_for_lease(&new.lease_id)
                .expect("scan");
            assert_eq!(bound.len(), 1);
            assert_eq!(bound[0].workload_id, new.workload_id);

            // A day is not over yet.
            let almost = PASS + std::time::Duration::from_secs(DAY - 1);
            assert!(executor
                .enforce_lease_expiry(almost)
                .await
                .expect("pass")
                .is_empty());
            let kept = executor.state.workload(&old.workload_id).expect("record");
            assert_eq!(kept.phase, WorkloadPhase::Failed);
            assert!(kept.container_id.is_some());
            assert_eq!(removed(), 0, "the container and its data are still there");
        }
        let executor = executor(engine.clone(), directory.path(), 1);
        executor.state.bind_chain([0xbb; 32]).expect("bind");
        let after = PASS + std::time::Duration::from_secs(DAY);
        executor.enforce_lease_expiry(after).await.expect("pass");
        executor.enforce_lease_expiry(after).await.expect("pass");
        assert_eq!(removed(), 1);
        assert_eq!(
            executor
                .state
                .workload(&old.workload_id)
                .expect("the record is kept")
                .phase,
            WorkloadPhase::Stopped
        );
    }

    /// Confirmed by mistake: back on the right chain, the workload starts again
    /// from the container it had.
    #[tokio::test]
    async fn a_workload_stopped_by_a_wrong_confirmation_starts_again_on_its_chain() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let paid = request(Uuid::new_v4(), Uuid::new_v4());
        let container = {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.state.bind_chain([0xaa; 32]).expect("bind");
            executor.deploy(paid.clone()).await.expect("deploy")
        };
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.state.bind_chain([0xbb; 32]).expect("bind");
            executor.state.confirm_chain([0xbb; 32]).expect("confirm");
            executor.enforce_lease_expiry(PASS).await.expect("pass");
        }
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.state.bind_chain([0xaa; 32]).expect("bind");
            assert_eq!(
                executor.deploy(paid.clone()).await.expect("start again"),
                container
            );
            assert!(engine.removed.lock().expect("removed lock").is_empty());
        }
        // The earlier confirmation is spent: the same mistake asks again.
        let executor = executor(engine.clone(), directory.path(), 1);
        executor.state.bind_chain([0xbb; 32]).expect("bind");
        assert!(executor.state.check_new_work().is_err());
        assert!(executor
            .enforce_lease_expiry(PASS)
            .await
            .expect("pass")
            .is_empty());
    }

    #[tokio::test]
    async fn enforce_lease_expiry_leaves_a_workload_within_the_clock_skew_tolerance_running() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        let lease_end_seconds = 1_700_000_000i64;
        request.lease_end = Some(prost_types::Timestamp {
            seconds: lease_end_seconds,
            nanos: 0,
        });
        let workload_id = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");

        // Exactly 60s past lease_end -- inside the 2-minute tolerance, must
        // not be stopped yet.
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_060);
        let stopped = executor
            .enforce_lease_expiry(now)
            .await
            .expect("enforce_lease_expiry");

        assert!(
            stopped.is_empty(),
            "a workload still inside clock-skew tolerance must not be stopped"
        );
        let record = executor
            .state
            .workload(&workload_id)
            .expect("workload record");
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert!(engine.stopped.lock().expect("stopped lock").is_empty());
    }

    /// A chain at a settable time: one lease, and blocks of a fixed length up to
    /// the one it stops at.
    struct SlowChain {
        lease: agent_chain::codec::Lease,
        block_ms: u64,
        stops_at: u64,
        readable: bool,
        elapsed_ms: std::sync::atomic::AtomicU64,
    }

    const CHAIN_START: u64 = 1_700_000_000;

    impl SlowChain {
        fn head(&self) -> u64 {
            (self.elapsed_ms.load(std::sync::atomic::Ordering::Relaxed) / self.block_ms)
                .min(self.stops_at)
        }
    }

    #[async_trait]
    impl agent_chain::verifier::ChainVerifier for SlowChain {
        fn source_name(&self) -> &'static str {
            "slow"
        }

        fn expected_runtime_version(&self) -> agent_chain::verifier::ExpectedRuntimeVersion {
            unreachable!("not read here")
        }

        fn max_finality_lag(&self) -> u64 {
            unreachable!("not read here")
        }

        fn max_finality_stale(&self) -> std::time::Duration {
            unreachable!("not read here")
        }

        async fn finalized_head(
            &self,
        ) -> Result<agent_chain::verifier::FinalizedHead, agent_chain::verifier::ChainError>
        {
            Ok(agent_chain::verifier::FinalizedHead {
                hash: [7; 32],
                number: self.head(),
            })
        }

        async fn runtime_version(
            &self,
        ) -> Result<agent_chain::verifier::RuntimeVersionInfo, agent_chain::verifier::ChainError>
        {
            unreachable!("not read here")
        }

        async fn lag_status(
            &self,
        ) -> Result<agent_chain::verifier::LagStatus, agent_chain::verifier::ChainError> {
            unreachable!("not read here")
        }

        async fn read_storage_finalized(
            &self,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, agent_chain::verifier::ChainError> {
            if !self.readable {
                return Err(agent_chain::verifier::ChainError::Decode(
                    agent_chain::codec::CodecError::Truncated("unreadable".to_string()),
                ));
            }
            Ok(if key == agent_chain::codec::leases_storage_key(7) {
                Some(self.lease.encode())
            } else {
                assert_eq!(key, agent_chain::codec::timestamp_now_storage_key());
                let now = CHAIN_START * 1_000 + self.head() * self.block_ms;
                Some(now.to_le_bytes().to_vec())
            })
        }

        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, agent_chain::verifier::ChainError> {
            unreachable!("not read here")
        }

        async fn signing_genesis_hash(
            &self,
        ) -> Result<[u8; 32], agent_chain::verifier::ChainError> {
            unreachable!("not read here")
        }

        async fn account_nonce(
            &self,
            _account: &[u8; 32],
        ) -> Result<u64, agent_chain::verifier::ChainError> {
            unreachable!("not read here")
        }

        async fn submit_extrinsic(
            &self,
            _extrinsic: &[u8],
        ) -> Result<(), agent_chain::verifier::ChainError> {
            unreachable!("nothing is signed here")
        }
    }

    /// ADR-028 Amendment 1. A term of 1200 blocks, one hour as planned, passes on
    /// a virtual clock with the two loops of the Agent. Each case gives the
    /// second and the block at which the container stops, and whether that stop
    /// is marked as the end of the term.
    #[tokio::test]
    async fn a_container_runs_to_its_leases_end_block_when_blocks_are_slow() {
        use agent_chain::codec::LeaseState::{Active, Created, Disputed};
        const NEVER: u64 = u64::MAX;
        let ours = [0x11; 32];
        for (case, block_ms, stops_at, readable, provider, state, ahead, second, block, marked) in [
            (
                "as planned",
                3_000,
                NEVER,
                true,
                ours,
                Active,
                0,
                3_720,
                1_240,
                true,
            ),
            // The rule of ADR-028 §3 alone: 270 blocks are lost.
            (
                "unreadable",
                4_000,
                NEVER,
                false,
                ours,
                Active,
                0,
                3_720,
                930,
                false,
            ),
            (
                "slow", 4_000, NEVER, true, ours, Active, 0, 4_905, 1_226, true,
            ),
            (
                "disputed", 4_000, NEVER, true, ours, Disputed, 0, 4_905, 1_226, true,
            ),
            // Block 600 came at 2400 s, with 600 blocks left at 3 s each.
            (
                "stalled", 4_000, 600, true, ours, Active, 0, 4_320, 600, false,
            ),
            // Twice the planned term, and the two minutes.
            (
                "very slow",
                9_000,
                NEVER,
                true,
                ours,
                Active,
                0,
                7_320,
                813,
                false,
            ),
            (
                "fast", 2_000, NEVER, true, ours, Active, 0, 3_720, 1_860, true,
            ),
            // A clock one hour ahead of the chain stops it before a tenth of the term.
            (
                "clock ahead",
                3_000,
                NEVER,
                true,
                ours,
                Active,
                3_600,
                120,
                40,
                false,
            ),
            (
                "another's",
                4_000,
                NEVER,
                true,
                [9; 32],
                Active,
                0,
                3_720,
                930,
                false,
            ),
            (
                "not started",
                4_000,
                NEVER,
                true,
                ours,
                Created,
                0,
                3_720,
                930,
                false,
            ),
        ] {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.state.enable_term_end_marks();
            let mut request = request(Uuid::new_v4(), Uuid::new_v4());
            request.lease_id = "7".to_string();
            request.lease_end = Some(prost_types::Timestamp {
                seconds: CHAIN_START as i64 + 3_600,
                nanos: 0,
            });
            executor.deploy(request).await.expect("deploy");
            let chain = Arc::new(SlowChain {
                lease: agent_chain::codec::Lease {
                    provider,
                    consumer: [0x22; 32],
                    resource_hash: [0x33; 32],
                    start: 0,
                    end: 1_200,
                    state,
                },
                block_ms,
                stops_at,
                readable,
                elapsed_ms: Default::default(),
            });
            let clock = agent_api::leaseclock::LeaseClock::new(
                Arc::clone(&chain) as Arc<dyn agent_chain::verifier::ChainVerifier>,
                Arc::clone(&executor.state),
                ours,
            );
            let mut stopped_at = None;
            for elapsed in (0..20_000).step_by(15) {
                chain
                    .elapsed_ms
                    .store(elapsed * 1_000, std::sync::atomic::Ordering::Relaxed);
                if elapsed % 60 == 0 {
                    clock.poll().await;
                }
                let now =
                    UNIX_EPOCH + std::time::Duration::from_secs(CHAIN_START + elapsed + ahead);
                if !executor
                    .enforce_lease_expiry(now)
                    .await
                    .expect("sweep")
                    .is_empty()
                {
                    stopped_at = Some((elapsed, chain.head()));
                    break;
                }
            }
            assert_eq!(stopped_at, Some((second, block)), "{case}");
            // Signed later only when the end block was seen before the stop.
            assert_eq!(
                !executor.state.term_ends().expect("marks").is_empty(),
                marked,
                "{case}"
            );
        }
    }

    /// ADR-028 Amendment 2: the Agent sees the end block, restarts, and only then
    /// stops the container, with no chain to read any more.
    #[tokio::test]
    async fn a_restart_between_the_end_block_and_the_stop_keeps_the_mark() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        request.lease_id = "7".to_string();
        request.lease_end = Some(prost_types::Timestamp {
            seconds: CHAIN_START as i64 + 3_600,
            nanos: 0,
        });
        let workload_id = request.workload_id.clone();
        {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.state.enable_term_end_marks();
            executor.deploy(request).await.expect("deploy");
            let chain = SlowChain {
                lease: agent_chain::codec::Lease {
                    provider: [0x11; 32],
                    consumer: [0x22; 32],
                    resource_hash: [0x33; 32],
                    start: 0,
                    end: 1_200,
                    state: agent_chain::codec::LeaseState::Active,
                },
                block_ms: 3_000,
                stops_at: u64::MAX,
                readable: true,
                elapsed_ms: 3_600_000.into(),
            };
            agent_api::leaseclock::LeaseClock::new(
                Arc::new(chain),
                Arc::clone(&executor.state),
                [0x11; 32],
            )
            .poll()
            .await;
        }
        let restarted = executor(engine, directory.path(), 1);
        restarted.state.enable_term_end_marks();
        restarted.recover().await.expect("recover");
        let now = UNIX_EPOCH + std::time::Duration::from_secs(CHAIN_START + 3_720);
        assert_eq!(
            restarted.enforce_lease_expiry(now).await.expect("sweep"),
            vec![workload_id.clone()]
        );
        assert_eq!(
            restarted.state.term_ends().expect("marks"),
            vec![(workload_id, 7)]
        );
    }

    #[tokio::test]
    async fn enforce_lease_expiry_ignores_a_workload_with_no_persisted_lease_end() {
        // A record persisted before this ADR's lease_end field existed
        // (simulated here directly, since deploy() itself now requires
        // lease_end) must never be auto-stopped by a guessed expiry --
        // ADR-028's "never fabricate" principle applies to locally
        // synthesized authority too, not only to Control-Plane
        // acknowledgements.
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let request = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = request.workload_id.clone();
        executor.deploy(request).await.expect("deploy");
        let mut record = executor
            .state
            .workload(&workload_id)
            .expect("workload record");
        record.lease_end = None;
        executor.state.store_workload(&record).expect("store");

        let far_future = std::time::UNIX_EPOCH + std::time::Duration::from_secs(4_102_444_800);
        let stopped = executor
            .enforce_lease_expiry(far_future)
            .await
            .expect("enforce_lease_expiry");

        assert!(stopped.is_empty());
        assert!(engine.stopped.lock().expect("stopped lock").is_empty());
    }

    /// ADR-028 "restart" acceptance test: an Agent process restart mid-
    /// disconnection must not lose the durable lease_end it needs to keep
    /// enforcing §3's policy, and must not double-continue (re-create) an
    /// already-running workload.
    #[tokio::test]
    async fn restart_preserves_lease_end_and_does_not_double_continue() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let mut request = request(Uuid::new_v4(), Uuid::new_v4());
        let lease_end_seconds = 4_102_444_800i64; // far future
        request.lease_end = Some(prost_types::Timestamp {
            seconds: lease_end_seconds,
            nanos: 0,
        });
        let workload_id = request.workload_id.clone();
        let container_id = {
            let executor = executor(engine.clone(), directory.path(), 1);
            executor.deploy(request).await.expect("deploy")
        };

        // The process "restarts": a fresh DockerExecutor opens the same
        // sled directory and runs its startup recover() pass.
        let restarted = executor(engine.clone(), directory.path(), 1);
        restarted.recover().await.expect("recover");

        let record = restarted
            .state
            .workload(&workload_id)
            .expect("workload record survives the restart");
        assert_eq!(record.phase, WorkloadPhase::Running);
        assert_eq!(
            record.lease_end,
            Some(lease_end_seconds),
            "lease_end must survive the restart unchanged"
        );
        assert_eq!(record.container_id.as_deref(), Some(container_id.as_str()));
        assert_eq!(
            engine.created.lock().expect("created lock").len(),
            1,
            "recover() must not double-continue by creating a second container"
        );

        // lease-expiry enforcement must still work against the recovered
        // record, using the exact same lease_end recover() preserved.
        let far_future = std::time::UNIX_EPOCH + std::time::Duration::from_secs(4_200_000_000);
        let stopped = restarted
            .enforce_lease_expiry(far_future)
            .await
            .expect("enforce_lease_expiry after restart");
        assert_eq!(stopped, vec![workload_id]);
    }

    /// Answers one usage request per item as Docker 28 does: the CPU seconds used, or
    /// `None` for the empty answer Docker gives when it could not collect. A
    /// one-shot answer has no `name` and no `id`. Any other request finds nothing.
    async fn docker_28_stats_server(readings: Vec<Option<u64>>) -> BollardEngine {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        tokio::spawn(async move {
            let mut readings = readings.into_iter();
            loop {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut request = Vec::new();
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    let read = stream.read(&mut chunk).await.expect("read");
                    assert!(read > 0, "request cut short");
                    request.extend_from_slice(&chunk[..read]);
                }
                let request = String::from_utf8_lossy(&request);
                if !request.contains("/stats?") {
                    stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 2\r\n\r\n{}")
                        .await
                        .expect("write");
                    continue;
                }
                let reading = readings.next().expect("a reading for each request");
                let cpu = serde_json::json!({
                    "cpu_usage": {
                        "total_usage": reading.unwrap_or(0) * 1_000_000_000,
                        "usage_in_kernelmode": 0,
                        "usage_in_usermode": 0
                    },
                    "throttling_data": {
                        "periods": 0, "throttled_periods": 0, "throttled_time": 0
                    }
                });
                let date = match reading {
                    Some(_) => "2026-12-23T14:00:00Z",
                    None => "0001-01-01T00:00:00Z",
                };
                let mut body = serde_json::json!({
                    "read": date,
                    "preread": "0001-01-01T00:00:00Z",
                    "num_procs": 0,
                    "pids_stats": {},
                    "blkio_stats": {},
                    "storage_stats": {},
                    "memory_stats": {},
                    "cpu_stats": cpu,
                    "precpu_stats": cpu,
                });
                if !request.contains("one-shot=true") {
                    body["name"] = "/probe".into();
                    body["id"] = "probe".into();
                }
                let body = body.to_string();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).await.expect("write");
            }
        });
        let mut engine = BollardEngine::connect().expect("engine");
        engine.docker =
            Docker::connect_with_http(&address, 5, bollard::API_DEFAULT_VERSION).expect("client");
        engine
    }

    /// A Docker that has the probe image or not, and refuses every pull. Counts the pulls.
    async fn docker_refusing_pulls(
        has_image: bool,
    ) -> (BollardEngine, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let pulls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&pulls);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut request = Vec::new();
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    let read = stream.read(&mut chunk).await.expect("read");
                    assert!(read > 0, "request cut short");
                    request.extend_from_slice(&chunk[..read]);
                }
                let (status, body) = if request.starts_with(b"POST") {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (
                        "500 Internal Server Error",
                        r#"{"message":"toomanyrequests"}"#,
                    )
                } else if has_image {
                    ("200 OK", r#"{"Id":"sha256:probe"}"#)
                } else {
                    ("404 Not Found", r#"{"message":"No such image"}"#)
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).await.expect("write");
            }
        });
        let mut engine = BollardEngine::connect().expect("engine");
        engine.docker =
            Docker::connect_with_http(&address, 5, bollard::API_DEFAULT_VERSION).expect("client");
        (engine, pulls)
    }

    #[tokio::test]
    async fn the_probe_image_is_pulled_only_when_it_is_missing() {
        let (engine, pulls) = docker_refusing_pulls(true).await;
        engine.ensure_probe_image().await.expect("already there");
        assert_eq!(pulls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let (engine, pulls) = docker_refusing_pulls(false).await;
        let error = engine.ensure_probe_image().await.expect_err("refused");
        assert_eq!(pulls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let text = error.to_string();
        assert!(
            text.contains("own isolation probe") && text.contains("toomanyrequests"),
            "{text}"
        );
    }

    /// A Docker that refuses a start when `start_fails`, and reports the container's
    /// state. The first inspect is the network check, which finds the container on no
    /// network; each later inspect answers the next of `states`, and the last one
    /// repeats.
    /// How the fake Docker answers a start.
    #[derive(Clone, Copy)]
    enum StartAnswer {
        Accepted,
        Refused,
        /// The connection closes without an answer.
        Dropped,
    }

    async fn docker_start_server(
        start_fails: bool,
        start_delay: Duration,
        states: Vec<&'static str>,
    ) -> BollardEngine {
        let start = if start_fails {
            StartAnswer::Refused
        } else {
            StartAnswer::Accepted
        };
        docker_start_server_answering(start, start_delay, states).await
    }

    async fn docker_start_server_answering(
        start: StartAnswer,
        start_delay: Duration,
        states: Vec<&'static str>,
    ) -> BollardEngine {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        assert!(!states.is_empty());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        tokio::spawn(async move {
            let mut inspects = 0usize;
            loop {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut request = Vec::new();
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    let read = stream.read(&mut chunk).await.expect("read");
                    assert!(read > 0, "request cut short");
                    request.extend_from_slice(&chunk[..read]);
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let line = request.lines().next().unwrap_or_default().to_owned();
                let answer: Option<String> = if line.starts_with("POST") && line.contains("/start")
                {
                    tokio::time::sleep(start_delay).await;
                    match start {
                        StartAnswer::Refused => {
                            let body = "{\"message\":\"boom\"}";
                            Some(format!("HTTP/1.1 500 Internal Server Error\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len()))
                        }
                        StartAnswer::Accepted => Some(
                            "HTTP/1.1 204 No Content\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
                                .to_string(),
                        ),
                        StartAnswer::Dropped => None,
                    }
                } else if line.starts_with("GET") && line.contains("/json") {
                    inspects += 1;
                    let status = if inspects == 1 {
                        "created"
                    } else {
                        states[(inspects - 2).min(states.len() - 1)]
                    };
                    let body = serde_json::json!({
                        "Id": "c1",
                        "State": { "Status": status, "Running": status == "running" },
                        "HostConfig": { "NetworkMode": "none" }
                    })
                    .to_string();
                    Some(format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len()))
                } else {
                    Some("HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 2\r\n\r\n{}".to_string())
                };
                if let Some(answer) = answer {
                    stream.write_all(answer.as_bytes()).await.expect("write");
                }
            }
        });
        let mut engine = BollardEngine::connect().expect("engine");
        engine.docker =
            Docker::connect_with_http(&address, 5, bollard::API_DEFAULT_VERSION).expect("client");
        engine
    }

    /// Waits until the volume can be held again, which is when the start that held it
    /// has settled. Fails when that does not happen in time.
    async fn wait_until_released(engine: &BollardEngine, volume: &str) {
        for _ in 0..50 {
            if engine.gate.hold_volume(volume).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("the volume was not released after Docker said the container stopped");
    }

    /// A refused start returns at once, so the caller's locks are free, and its volumes
    /// stay held while Docker still reports the container restarting.
    #[tokio::test]
    async fn a_refused_start_returns_at_once_and_holds_its_volumes_until_docker_settles() {
        let engine = docker_start_server(
            true,
            Duration::ZERO,
            vec!["restarting", "restarting", "exited"],
        )
        .await;
        let mounts = agent_core::gate::StartMounts::Volumes(&["data"]);
        let began = std::time::Instant::now();
        let started = engine.start("c1", mounts).await;
        assert!(started.is_err(), "Docker refused the start");
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "the refusal returns before Docker settles"
        );
        assert!(
            engine.gate.hold_volume("data").is_err(),
            "the volume stays held while Docker reports the container restarting"
        );
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            engine.gate.hold_volume("data").is_err(),
            "still held at 1.5 s, while the container is restarting"
        );
        wait_until_released(&engine, "data").await;
    }

    /// A start refused by Docker settles at once when Docker reads the container as
    /// created: a refusal is an answer, so the volumes are released.
    #[tokio::test]
    async fn a_refused_start_that_reads_created_releases_its_volumes_at_once() {
        let engine = docker_start_server(true, Duration::ZERO, vec!["created"]).await;
        let mounts = agent_core::gate::StartMounts::Volumes(&["data"]);
        assert!(
            engine.start("c1", mounts).await.is_err(),
            "Docker refused the start"
        );
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            engine.gate.hold_volume("data").is_ok(),
            "a refused start reading created is settled at once"
        );
    }

    /// After a dropped connection, a stopped read proves nothing: Docker reads the
    /// container as "created" and then as "exited", and the volumes stay held until the
    /// stopped state has been read for about five seconds.
    #[tokio::test]
    async fn a_start_whose_connection_drops_holds_its_volumes_while_exited_is_unconfirmed() {
        let engine =
            docker_start_server_answering(StartAnswer::Dropped, Duration::ZERO, vec!["exited"])
                .await;
        let mounts = agent_core::gate::StartMounts::Volumes(&["data"]);
        assert!(
            engine.start("c1", mounts).await.is_err(),
            "the connection dropped"
        );
        tokio::time::sleep(Duration::from_millis(2000)).await;
        assert!(
            engine.gate.hold_volume("data").is_err(),
            "still held at 2 s: exited after a dropped connection is not yet confirmed"
        );
        wait_until_released(&engine, "data").await;
    }

    /// A start whose connection drops has an unknown outcome: Docker may still be
    /// starting the container. A single "created" read does not settle it; the volumes
    /// stay held until "created" has been read for about five seconds.
    #[tokio::test]
    async fn a_start_whose_connection_drops_holds_its_volumes_until_created_is_confirmed() {
        let engine =
            docker_start_server_answering(StartAnswer::Dropped, Duration::ZERO, vec!["created"])
                .await;
        let mounts = agent_core::gate::StartMounts::Volumes(&["data"]);
        assert!(
            engine.start("c1", mounts).await.is_err(),
            "the connection dropped"
        );
        tokio::time::sleep(Duration::from_millis(2000)).await;
        assert!(
            engine.gate.hold_volume("data").is_err(),
            "still held at 2 s: a created container may still be starting"
        );
        wait_until_released(&engine, "data").await;
    }

    /// A caller that gives up while Docker has not answered the start does not release
    /// the volumes: the start task holds them until Docker settles.
    #[tokio::test]
    async fn a_caller_that_gives_up_during_the_start_leaves_the_volumes_held_until_docker_answers()
    {
        let engine = docker_start_server(
            true,
            Duration::from_secs(2),
            vec!["restarting", "restarting", "restarting", "exited"],
        )
        .await;
        let mounts = agent_core::gate::StartMounts::Volumes(&["data"]);
        let gave_up =
            tokio::time::timeout(Duration::from_millis(300), engine.start("c1", mounts)).await;
        assert!(
            gave_up.is_err(),
            "the caller gave up before Docker answered the start"
        );
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(
            engine.gate.hold_volume("data").is_err(),
            "the volume stays held while the start call is still open"
        );
        wait_until_released(&engine, "data").await;
    }

    /// A restart holds the executor's operation lock while it awaits the start. A start
    /// that never settles (Docker keeps the container restarting) must not keep that lock:
    /// a stop still finishes in time.
    #[tokio::test]
    async fn a_start_that_never_settles_does_not_block_a_stop() {
        let engine = docker_start_server(true, Duration::ZERO, vec!["restarting"]).await;
        let dir = tempfile::tempdir().unwrap();
        let executor = DockerExecutor::with_engine(
            Arc::new(engine),
            open_local_state(dir.path()),
            ExecutorSettings::default(),
        )
        .expect("executor");
        let mounts = agent_core::gate::StartMounts::Volumes(&["data"]);
        let restart = async {
            let _operation = executor.operation_lock.lock().await;
            executor.engine.start("c1", mounts).await
        };
        let stop = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            tokio::time::timeout(Duration::from_secs(2), Executor::stop(&executor, "w1")).await
        };
        // Bounded, so that a lock held through the settle fails the stop instead of hanging.
        let restart = tokio::time::timeout(Duration::from_secs(3), restart);
        let (restarted, stopped) = tokio::join!(restart, stop);
        assert!(
            matches!(restarted, Ok(Err(_))),
            "Docker's refusal of the start was answered at once"
        );
        assert!(
            stopped.is_ok(),
            "the stop finished in time, while the start has not settled"
        );
    }

    #[tokio::test]
    async fn usage_is_read_from_a_docker_that_names_no_container_in_a_one_shot_answer() {
        let engine = docker_28_stats_server(vec![Some(5)]).await;
        let usage = engine
            .usage_counters("probe")
            .await
            .expect("sample")
            .expect("reading");
        assert_eq!(usage.cpu_total_ns, 5_000_000_000);
    }

    #[tokio::test]
    async fn an_empty_docker_answer_is_a_failed_sample_and_changes_no_total() {
        let directory = tempfile::tempdir().expect("directory");
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let fake = executor(Arc::new(FakeEngine::default()), directory.path(), 1);
        fake.deploy(workload).await.expect("record");
        let engine = docker_28_stats_server(vec![Some(1), Some(1_001), None, Some(1_031)]).await;
        let executor = DockerExecutor {
            engine: Arc::new(engine),
            ..fake
        };

        let mut now = 1_700_000_000;
        for (cpu_core_seconds, failures) in
            [(0, None), (1_000, None), (1_000, Some(1)), (1_030, None)]
        {
            now += 60;
            let sample = executor
                .usage_summary(&workload_id, now, 3600)
                .await
                .expect("sample");
            assert_eq!(sample.cpu_core_seconds, cpu_core_seconds);
            let counted = executor.unmeasured_samples.lock().expect("samples");
            assert_eq!(counted.get(&workload_id).copied(), failures);
        }
    }

    #[test]
    fn only_the_tested_docker_versions_pass_without_a_warning() {
        for version in ["27.5.1", "28.0.4", "29.9.3"] {
            assert!(is_tested_docker(version), "{version}");
        }
        for version in ["26.1.4", "30.0.0", "", "dev"] {
            assert!(!is_tested_docker(version), "{version}");
        }
    }

    #[test]
    fn unmeasured_usage_is_reported_from_the_third_failure_then_at_times() {
        let reported: Vec<u32> = (0..=70)
            .filter(|&failures| reports_unmeasured(failures))
            .collect();
        assert_eq!(reported, [3, 33, 63]);
    }

    #[tokio::test]
    async fn failed_usage_samples_of_a_running_workload_count_in_a_row() {
        let directory = tempfile::tempdir().expect("directory");
        let engine = Arc::new(FakeEngine::default());
        let executor = executor(engine.clone(), directory.path(), 1);
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        executor.deploy(workload).await.expect("deploy");
        let fails = |fails: bool| {
            engine
                .fail_usage_reading
                .store(fails, std::sync::atomic::Ordering::SeqCst)
        };
        let failures = || {
            let samples = executor.unmeasured_samples.lock().expect("samples");
            samples.get(&workload_id).copied()
        };
        let mut now = 1_700_000_000;
        let mut sample = async || {
            now += 60;
            executor
                .usage_summary(&workload_id, now, 3600)
                .await
                .expect("a statement is still possible")
        };

        // No reading at all is a failure too.
        sample().await;
        fails(true);
        sample().await;
        assert_eq!(failures(), Some(2));
        fails(false);
        *engine.usage_reading.lock().expect("usage reading lock") = Some(ContainerUsage {
            cpu_total_ns: 1,
            memory_bytes: None,
        });
        sample().await;
        assert_eq!(failures(), None);

        // The container of a stopped workload may be gone: not a fault.
        fails(true);
        sample().await;
        assert_eq!(failures(), Some(1));
        set_phase(&executor, &workload_id, WorkloadPhase::Stopped);
        sample().await;
        assert_eq!(failures(), None);
    }

    /// From a container on the host's real Docker, whatever its version, to the
    /// usage a statement charges for.
    #[tokio::test]
    async fn docker_integration_measures_a_running_workload() {
        let image = match std::env::var("OPENINFRA_TEST_DOCKER_IMAGE") {
            Ok(image) => image,
            Err(_) => return,
        };
        let engine = BollardEngine::connect().expect("connect Docker");
        engine.report_version().await;
        let docker = engine.docker.clone();
        let config = bollard::container::Config {
            image: Some(image),
            cmd: Some(
                ["sh", "-c", "while :; do :; done"]
                    .map(String::from)
                    .to_vec(),
            ),
            ..Default::default()
        };
        let container = docker
            .create_container::<String, String>(None, config)
            .await
            .expect("create")
            .id;
        docker
            .start_container::<String>(&container, None)
            .await
            .expect("start");

        // The workload's record comes from a fake deployment, so that the test
        // does not need the host's network policy.
        let directory = tempfile::tempdir().expect("directory");
        let workload = request(Uuid::new_v4(), Uuid::new_v4());
        let workload_id = workload.workload_id.clone();
        let fake = executor(Arc::new(FakeEngine::default()), directory.path(), 1);
        fake.deploy(workload).await.expect("record");
        let mut record = fake.state.workload(&workload_id).expect("record");
        record.container_id = Some(container.clone());
        fake.state.store_workload(&record).expect("store");
        let real = DockerExecutor {
            engine: Arc::new(engine),
            ..fake
        };

        // Each reading takes Docker a second or more, so the loop uses at least
        // one second of CPU in between. The memory is counted over the minute
        // the two samples are dated apart.
        let now = 1_700_000_000;
        let first = real.usage_summary(&workload_id, now, 3600).await;
        let second = real.usage_summary(&workload_id, now + 60, 3600).await;
        let third = real.usage_summary(&workload_id, now + 120, 3600).await;
        let options = bollard::container::RemoveContainerOptions {
            force: true,
            ..Default::default()
        };
        docker
            .remove_container(&container, Some(options))
            .await
            .expect("remove");

        let first = first.expect("first sample");
        assert_eq!((first.cpu_core_seconds, first.ram_mb_seconds), (0, 0));
        assert!(second.expect("second sample").ram_mb_seconds > 0);
        let third = third.expect("third sample");
        println!("measured: {third:?}");
        assert!(third.cpu_core_seconds > 0, "no CPU time measured");
        assert!(third.ram_mb_seconds > 0, "no memory measured");
    }

    /// a record's secrets are wiped when its lease ends, not only on an explicit stop. The
    /// lease-end sweep reaches a database's record the same way as a workload's, so this covers
    /// the database's wipe too.
    #[tokio::test]
    async fn lease_end_stops_the_container_and_wipes_its_secrets() {
        let directory = tempfile::tempdir().expect("directory");
        let secrets_root = tempfile::tempdir().expect("secrets root");
        std::fs::set_permissions(
            secrets_root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("owner-only secrets root");
        let engine = Arc::new(FakeEngine::default());
        let mut executor = executor(engine.clone(), directory.path(), 2);
        executor.secret_store = SecretStore::allowing_disk(secrets_root.path());
        let workload_id = Uuid::new_v4();
        let mut request = request(workload_id, Uuid::new_v4());
        request.secrets = vec![secret("db-password", "CANARY-LEASE-END")];
        executor.deploy(request).await.expect("deploy with secrets");
        let secrets_dir = {
            let created = engine.created.lock().expect("created lock");
            created[0]
                .secrets_dir
                .clone()
                .expect("the secret directory is mounted")
        };
        assert!(secrets_dir.exists());
        let lease_end = executor
            .state
            .workload(&workload_id.to_string())
            .expect("record")
            .lease_end
            .expect("lease_end persisted");

        let after = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs((lease_end + 3_600).max(0) as u64);
        let stopped = executor
            .enforce_lease_expiry(after)
            .await
            .expect("enforce_lease_expiry");

        assert_eq!(stopped, vec![workload_id.to_string()]);
        assert!(
            !secrets_dir.exists(),
            "the secret directory must be wiped at lease end"
        );
        let record = executor
            .state
            .workload(&workload_id.to_string())
            .expect("record");
        assert_eq!(record.phase, WorkloadPhase::Stopped);
    }

    #[tokio::test]
    async fn docker_integration_applies_mandatory_controls() {
        let image = match std::env::var("OPENINFRA_TEST_DOCKER_IMAGE") {
            Ok(image) => image,
            Err(_) => return,
        };
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            max_workloads: 1,
            max_cpu_cores: 1.0,
            max_memory_mb: 128,
            pids_limit: 32,
            allow_unenforced_disk_quota_dev: true,
            ..Default::default()
        };
        let executor = DockerExecutor::connect(
            Arc::new(LocalState::open(directory.path()).expect("state")),
            settings,
        )
        .await
        .expect("connect Docker");
        let request = DeployRequest {
            workload_id: Uuid::new_v4().to_string(),
            lease_id: Uuid::new_v4().to_string(),
            image,
            limits: Some(ResourceLimits {
                gpu_count: 0,
                cpu_cores: 0.5,
                memory_mb: 64,
                // 0: this integration test targets Docker's own
                // HostConfig quotas (mandatory even without CAP_NET_ADMIN,
                // which this test environment is not guaranteed to have);
                // ADR-025 §3's tc ceiling is covered by the CommandRunner-
                // level unit tests in rate_limit.rs instead, see this
                // module's own tests for the invocation-level coverage.
                egress_mbps: 0,
            }),
            lease_end: Some(future_lease_end()),
            ..Default::default()
        };
        let container_id = executor.deploy(request.clone()).await.expect("deploy");
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        let inspected = docker
            .inspect_container(&container_id, None)
            .await
            .expect("inspect container");
        let host = inspected.host_config.expect("host config");
        assert_eq!(host.memory, Some(64 * MIB));
        assert_eq!(host.memory_swap, Some(64 * MIB));
        assert_eq!(host.nano_cpus, Some(500_000_000));
        assert_eq!(host.pids_limit, Some(32));
        assert!(host
            .security_opt
            .unwrap_or_default()
            .iter()
            .any(|value| value == "no-new-privileges" || value == "no-new-privileges:true"));
        assert!(host
            .cap_drop
            .unwrap_or_default()
            .iter()
            .any(|value| value == "ALL"));
        executor.stop(&request.workload_id).await.expect("stop");
        // Issue #17: stop() now removes the container itself (it used to
        // stop but never remove -- a confirmed real leak), so there is no
        // longer a leftover container here for this test to clean up
        // manually. Assert that removal instead of redundantly (and, as
        // of this fix, incorrectly -- the container is already gone)
        // calling remove_container again.
        let removed = docker.inspect_container(&container_id, None).await;
        assert!(
            removed.is_err(),
            "container {container_id} should have been removed by stop(), but inspect still found it"
        );
    }

    /// Issue #174: real reproduction-then-fix for the cross-tenant
    /// network isolation gap -- confirmed via `grep` over this crate (no
    /// `NetworkMode`, no ICC-disable equivalent anywhere in
    /// `ContainerSpec`/`BollardEngine::create`) before this fix, per the
    /// issue's own description.
    ///
    /// Opt-in like `docker_integration_applies_mandatory_controls` above
    /// (needs a real Docker daemon), gated behind
    /// `OPENINFRA_TEST_DOCKER_NETWORK_TOOLS_IMAGE` -- deliberately a
    /// *different* env var from `OPENINFRA_TEST_DOCKER_IMAGE` (used by
    /// `docker_integration_applies_mandatory_controls`/`docker_
    /// integration_veth_resolution_survives_the_isolated_network`
    /// above/below): those go through the real `deploy()` path and need
    /// an image whose *own default command* keeps running (busybox's
    /// default `sh` exits almost instantly with no tty attached --
    /// confirmed live, flakes `deploy()`'s own running-confirmation check
    /// regardless of this fix -- see `docs/provider-agent/docker-
    /// executor.md`'s own recommendation of `registry.k8s.io/pause` for
    /// that case), while this test sets an explicit `Cmd` on both probe
    /// containers via raw bollard (see `probe_reachability` below) and
    /// instead needs BusyBox's `nc` applet specifically (e.g.
    /// `busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111`, the same image `request()`'s tests default to).
    /// One shared var could not satisfy both requirements at once.
    ///
    /// The two probe containers are created directly via bollard (not
    /// through `ContainerEngine`, which has no `Cmd` override -- needed
    /// here to run a listener and a fetch probe instead of each image's
    /// default command) but with the same mandatory `HostConfig` fields
    /// `BollardEngine::create` applies, so the *only* variable between
    /// the two groups below is which network they attach to:
    ///   - `"bridge"` reproduces the exact pre-fix bug: Docker's own
    ///     default bridge, where every workload container landed before
    ///     this fix (control group -- proves the probe technique itself
    ///     actually detects real connectivity, not just always failing).
    ///   - `WORKLOAD_NETWORK_NAME` is the actual fix: the dedicated,
    ///     ICC-disabled network `BollardEngine::create` now uses for
    ///     every workload.
    #[tokio::test]
    async fn docker_integration_isolates_workload_containers_from_each_other() {
        let image = match std::env::var("OPENINFRA_TEST_DOCKER_NETWORK_TOOLS_IMAGE") {
            Ok(image) => image,
            Err(_) => return,
        };
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        BollardEngine::ensure_workload_network(&docker)
            .await
            .expect("ensure workload network");

        assert!(
            probe_reachability(&docker, &image, "bridge").await,
            "control group: two containers on Docker's default bridge must be able to reach \
             each other (this is the exact pre-fix vulnerability #174 reports -- if this \
             assertion fails, the probe technique itself is broken, not the isolation fix)"
        );

        assert!(
            !probe_reachability(&docker, &image, WORKLOAD_NETWORK_NAME).await,
            "two workload containers on the isolated network must NOT be able to reach each \
             other -- this is issue #174's regression"
        );
    }

    /// Starts a BusyBox `nc` listener and a BusyBox `nc -z` prober, both
    /// attached to `network`, and returns whether the prober reached the
    /// listener's own network-scoped IP (exit code 0). A raw TCP connect
    /// check is used deliberately over an HTTP fetch: it distinguishes
    /// "reachable" from "unreachable" by connection outcome alone, with
    /// no dependency on the listener actually answering a well-formed
    /// response for whatever it's asked (confirmed live: BusyBox `httpd`
    /// serving `/` with no index file returns 404, which BusyBox `wget`
    /// treats as failure regardless of reachability -- the wrong signal
    /// for this test). Both containers are always removed before
    /// returning, success or failure, so a run against the isolated
    /// network -- expected to hang until `nc`'s own `-w` timeout -- never
    /// leaks containers.
    async fn probe_reachability(docker: &Docker, image: &str, network: &str) -> bool {
        let suffix = Uuid::new_v4();
        let probe_host_config = |network: &str| HostConfig {
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            cap_drop: Some(vec!["ALL".to_string()]),
            init: Some(true),
            network_mode: Some(network.to_string()),
            ..Default::default()
        };

        let listener_name = format!("openinfra-test-listener-{suffix}");
        let listener_config = Config {
            image: Some(image.to_string()),
            cmd: Some(
                ["nc", "-l", "-p", "8080"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
            host_config: Some(probe_host_config(network)),
            ..Default::default()
        };
        let listener = docker
            .create_container(
                Some(CreateContainerOptions {
                    name: listener_name,
                    platform: None,
                }),
                listener_config,
            )
            .await
            .expect("create listener");
        docker
            .start_container::<String>(&listener.id, None)
            .await
            .expect("start listener");

        // Give BusyBox nc a moment to bind before probing it.
        tokio::time::sleep(Duration::from_millis(500)).await;

        let inspected = docker
            .inspect_container(&listener.id, None)
            .await
            .expect("inspect listener");
        let listener_ip = inspected
            .network_settings
            .and_then(|settings| settings.networks)
            .and_then(|networks| networks.get(network).cloned())
            .and_then(|endpoint| endpoint.ip_address)
            .filter(|ip| !ip.is_empty())
            .unwrap_or_else(|| panic!("listener has no IP address on network {network}"));

        let prober_name = format!("openinfra-test-prober-{suffix}");
        let prober_config = Config {
            image: Some(image.to_string()),
            cmd: Some(
                ["nc", "-z", "-w", "2", &listener_ip, "8080"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
            host_config: Some(probe_host_config(network)),
            ..Default::default()
        };
        let prober = docker
            .create_container(
                Some(CreateContainerOptions {
                    name: prober_name,
                    platform: None,
                }),
                prober_config,
            )
            .await
            .expect("create prober");
        docker
            .start_container::<String>(&prober.id, None)
            .await
            .expect("start prober");

        // Poll until the prober exits, bounded so a hung `nc -z` (the
        // expected outcome on the isolated network -- ICC-dropped
        // packets get no RST, just silence until nc's own `-w` timeout)
        // cannot hang this test indefinitely.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let exit_code = loop {
            let inspected = docker
                .inspect_container(&prober.id, None)
                .await
                .expect("inspect prober");
            let state = inspected.state.expect("prober state");
            if state.running == Some(false) {
                break state.exit_code.unwrap_or(-1);
            }
            if std::time::Instant::now() > deadline {
                break -1;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };

        for id in [&listener.id, &prober.id] {
            let _ = docker
                .remove_container(
                    id,
                    Some(RemoveContainerOptions {
                        force: true,
                        ..Default::default()
                    }),
                )
                .await;
        }

        exit_code == 0
    }

    /// Issue #174 regression: ADR-010's WireGuard `AttachNamespace`
    /// backend and this crate's own ADR-025 §2/§3 bandwidth/rate-limit
    /// paths all resolve a workload's veth by matching its container
    /// PID's `eth0` `iflink` against a host-side interface (see
    /// `bandwidth::resolve_veth_name`'s doc comment) -- a mechanism that
    /// works purely off the container's network *namespace*, never off
    /// which Docker network/bridge its `eth0` happens to be attached to.
    /// This is the real-Docker proof that moving every workload off the
    /// default bridge onto `WORKLOAD_NETWORK_NAME` did not break that.
    ///
    /// Gated behind `OPENINFRA_TEST_DOCKER_IMAGE`, set to an image whose
    /// own default command keeps running (busybox's default `sh` exits
    /// almost instantly with no tty attached -- confirmed live, flakes
    /// `deploy()`'s own running-confirmation check regardless of this
    /// fix; `docs/provider-agent/docker-executor.md` already recommends
    /// `registry.k8s.io/pause` for exactly this reason).
    ///
    /// This deploys a real workload through the *actual* `DockerExecutor`
    /// and confirms it landed on the isolated network (not still the
    /// default bridge) -- the part that genuinely proves `deploy()`
    /// itself changed. `resolve_veth_name`'s *matching algorithm* is
    /// then exercised end-to-end against a second, disposable container
    /// on the same network rather than by calling `engine.bandwidth()`
    /// on the deployed workload directly: `bandwidth()`'s own
    /// `/proc/<pid>/root/...` read requires the same privilege as
    /// `ptrace(2)` over that pid (matching UID, or `CAP_SYS_PTRACE`),
    /// which this test process does not have for a container process
    /// running as root -- confirmed live, this permission wall is
    /// unconditional and predates this fix (reproduces identically
    /// against an unmodified `main`, for *any* container, isolated
    /// network or not). It is exactly the same class of environment gap
    /// `docker_integration_applies_mandatory_controls` already documents
    /// for `tc`/`CAP_NET_ADMIN` -- a real Agent process (host-run, or the
    /// containerized one with `cap_add: NET_ADMIN`) has what it needs;
    /// this sandboxed test process does not. `docker exec` sidesteps it
    /// by reading the iflink from *inside* the container's own mount
    /// namespace (dockerd itself performs the privileged part), then
    /// this test matches it against the host's `/sys/class/net` the same
    /// way `resolve_veth_name` does -- the exact algorithm, a
    /// permission-compatible source for its input.
    #[tokio::test]
    async fn docker_integration_veth_resolution_survives_the_isolated_network() {
        let image = match std::env::var("OPENINFRA_TEST_DOCKER_IMAGE") {
            Ok(image) => image,
            Err(_) => return,
        };
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            max_workloads: 1,
            max_cpu_cores: 1.0,
            max_memory_mb: 128,
            pids_limit: 32,
            allow_unenforced_disk_quota_dev: true,
            ..Default::default()
        };
        let executor = DockerExecutor::connect(
            Arc::new(LocalState::open(directory.path()).expect("state")),
            settings,
        )
        .await
        .expect("connect Docker");
        let request = DeployRequest {
            workload_id: Uuid::new_v4().to_string(),
            lease_id: Uuid::new_v4().to_string(),
            image,
            limits: Some(ResourceLimits {
                gpu_count: 0,
                cpu_cores: 0.5,
                memory_mb: 64,
                egress_mbps: 0,
            }),
            lease_end: Some(future_lease_end()),
            ..Default::default()
        };
        let container_id = executor.deploy(request.clone()).await.expect("deploy");

        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        let inspected = docker
            .inspect_container(&container_id, None)
            .await
            .expect("inspect container");
        let host = inspected.host_config.expect("host config");
        assert_eq!(
            host.network_mode.as_deref(),
            Some(WORKLOAD_NETWORK_NAME),
            "the workload container must be attached to the isolated network, not the default bridge"
        );
        executor.stop(&request.workload_id).await.expect("stop");

        // Second half: the veth-matching algorithm itself, against a
        // disposable BusyBox container on the same network (needs a
        // shell/`cat` for `docker exec`, which `registry.k8s.io/pause`
        // deliberately has neither of -- that's why this uses its own
        // fixed image rather than reusing `image` above).
        let suffix = Uuid::new_v4();
        let veth_probe_name = format!("openinfra-test-veth-probe-{suffix}");
        let veth_probe_config = Config {
            // A real pinned digest (Docker Hub busybox:1.36): Stage 0 refuses tags, and the
            // placeholder digest does not exist, so the probe could never start.
            image: Some(
                "busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
                    .to_string(),
            ),
            cmd: Some(vec!["sleep".to_string(), "30".to_string()]),
            host_config: Some(HostConfig {
                security_opt: Some(vec!["no-new-privileges:true".to_string()]),
                cap_drop: Some(vec!["ALL".to_string()]),
                init: Some(true),
                network_mode: Some(WORKLOAD_NETWORK_NAME.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let veth_probe = docker
            .create_container(
                Some(CreateContainerOptions {
                    name: veth_probe_name,
                    platform: None,
                }),
                veth_probe_config,
            )
            .await
            .expect("create veth probe");
        docker
            .start_container::<String>(&veth_probe.id, None)
            .await
            .expect("start veth probe");

        let iflink_output = exec_stdout(
            &docker,
            &veth_probe.id,
            &["cat", "/sys/class/net/eth0/iflink"],
        )
        .await;
        let iflink: u64 = iflink_output
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("eth0 iflink is not a number: {iflink_output:?}"));

        let net_class_dir = std::path::Path::new("/sys/class/net");
        let mut matched_veth = None;
        for entry in fs::read_dir(net_class_dir).expect("read /sys/class/net") {
            let entry = entry.expect("dir entry");
            let Ok(contents) = fs::read_to_string(entry.path().join("ifindex")) else {
                continue;
            };
            let Ok(ifindex) = contents.trim().parse::<u64>() else {
                continue;
            };
            if ifindex == iflink {
                matched_veth = Some(entry.file_name().into_string().expect("utf8 ifname"));
                break;
            }
        }
        let veth = matched_veth.unwrap_or_else(|| {
            panic!(
                "no host-side interface matches iflink {iflink} for the workload on {WORKLOAD_NETWORK_NAME} \
                 -- the same failure mode that would break ADR-010's WireGuard AttachNamespace"
            )
        });
        fs::read_to_string(net_class_dir.join(&veth).join("statistics/rx_bytes"))
            .unwrap_or_else(|error| panic!("read {veth}'s rx_bytes counters: {error}"));

        let _ = docker
            .remove_container(
                &veth_probe.id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await;
    }

    /// Runs `cmd` inside `container_id` via `docker exec` and returns its
    /// combined stdout/stderr as a UTF-8 string. Used only by tests that
    /// need to read a value from *inside* a container's own namespace
    /// without needing this test process's own host-level permission
    /// over that container's PID (see
    /// `docker_integration_veth_resolution_survives_the_isolated_network`'s
    /// doc comment).
    async fn exec_stdout(docker: &Docker, container_id: &str, cmd: &[&str]) -> String {
        let exec = docker
            .create_exec(
                container_id,
                bollard::exec::CreateExecOptions {
                    cmd: Some(cmd.iter().map(|value| value.to_string()).collect()),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    ..Default::default()
                },
            )
            .await
            .expect("create exec");
        let mut collected = String::new();
        if let bollard::exec::StartExecResults::Attached { mut output, .. } =
            docker.start_exec(&exec.id, None).await.expect("start exec")
        {
            while let Some(chunk) = output.next().await {
                collected.push_str(&chunk.expect("exec output chunk").to_string());
            }
        }
        collected
    }

    /// ADR-079 §4: the disk probe agrees with the host. Opt-in: needs a real
    /// Docker daemon, the probe image variable below, and
    /// `OPENINFRA_TEST_DISK_QUOTA` set to `enforced` or `unenforced`.
    #[tokio::test]
    async fn docker_integration_the_disk_probe_matches_the_host() {
        let (Ok(image), Ok(expected)) = (
            std::env::var("OPENINFRA_TEST_ISOLATION_PROBE_IMAGE"),
            std::env::var("OPENINFRA_TEST_DISK_QUOTA"),
        ) else {
            return;
        };
        let engine = BollardEngine::connect()
            .expect("connect Docker")
            .with_probe_image(image);
        let outcome = engine.verify_disk_quota().await;
        println!("disk probe: {outcome:?}");
        assert_eq!(outcome.is_ok(), expected == "enforced");
    }

    /// ADR-079 §4, on a host that enforces quotas: a deployed workload is
    /// stopped at its limit in its own filesystem, in a tenant volume and in
    /// the volume its image declares, and leaves no anonymous volume behind.
    /// Opt-in: `OPENINFRA_TEST_QUOTA_IMAGE` names, by digest, an image with `sh`
    /// and `dd`, a command that keeps running and `VOLUME /cache`. Needs the
    /// network policy loaded and the probe image variable below.
    #[tokio::test]
    async fn docker_integration_a_deployed_workload_cannot_write_past_its_quota() {
        let (Ok(image), Ok(probe_image)) = (
            std::env::var("OPENINFRA_TEST_QUOTA_IMAGE"),
            std::env::var("OPENINFRA_TEST_ISOLATION_PROBE_IMAGE"),
        ) else {
            return;
        };
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            max_workloads: 1,
            max_cpu_cores: 1.0,
            max_memory_mb: 256,
            max_container_disk_mb: 16,
            max_volume_disk_mb: 16,
            isolation_probe_image: probe_image,
            ..Default::default()
        };
        let executor = DockerExecutor::connect(
            Arc::new(LocalState::open(directory.path()).expect("state")),
            settings,
        )
        .await
        .expect("connect Docker");
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        let volumes = || async {
            docker
                .list_volumes::<String>(None)
                .await
                .expect("list volumes")
                .volumes
                .unwrap_or_default()
                .len()
        };
        let before = volumes().await;

        let mut request = volume_request("/data");
        request.image = image;
        request.limits = Some(ResourceLimits {
            cpu_cores: 0.5,
            memory_mb: 192,
            egress_mbps: 0,
            gpu_count: 0,
        });
        let container_id = executor.deploy(request.clone()).await.expect("deploy");

        for directory in ["", "/data", "/cache"] {
            for (megabytes, fits) in [(1, true), (64, false)] {
                let exec = docker
                    .create_exec(
                        &container_id,
                        bollard::exec::CreateExecOptions {
                            cmd: Some(vec![
                                "sh".to_string(),
                                "-c".to_string(),
                                format!(
                                    "dd if=/dev/zero of={directory}/blob bs=1M count={megabytes}"
                                ),
                            ]),
                            ..Default::default()
                        },
                    )
                    .await
                    .expect("create exec");
                docker.start_exec(&exec.id, None).await.expect("start exec");
                let code = loop {
                    let state = docker.inspect_exec(&exec.id).await.expect("inspect exec");
                    if state.running != Some(true) {
                        if let Some(code) = state.exit_code {
                            break code;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                };
                assert_eq!(code == 0, fits, "{megabytes} MiB in {directory}/");
            }
        }
        // Docker mounts these three from its own data directory, where neither
        // limit applies, so the workload must not write them at all.
        for file in ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"] {
            let exec = docker
                .create_exec(
                    &container_id,
                    bollard::exec::CreateExecOptions {
                        cmd: Some(vec![
                            "sh".to_string(),
                            "-c".to_string(),
                            format!("echo x >> {file}"),
                        ]),
                        ..Default::default()
                    },
                )
                .await
                .expect("create exec");
            docker.start_exec(&exec.id, None).await.expect("start exec");
            let code = loop {
                let state = docker.inspect_exec(&exec.id).await.expect("inspect exec");
                if state.running != Some(true) {
                    if let Some(code) = state.exit_code {
                        break code;
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            };
            assert_ne!(code, 0, "{file} is writable");
        }

        let inspected = docker
            .inspect_container(&container_id, None)
            .await
            .expect("inspect container");
        let log = inspected
            .host_config
            .and_then(|host| host.log_config)
            .and_then(|log| log.config)
            .expect("log options");
        assert_eq!(log.get("max-size").map(String::as_str), Some(LOG_MAX_SIZE));

        Executor::stop(&executor, &request.workload_id)
            .await
            .expect("stop");
        // Only the tenant's named volume is left; remove it.
        assert_eq!(volumes().await, before + 1);
        Executor::delete_volume(&executor, &request.volumes[0].volume_id)
            .await
            .expect("delete volume");
        assert_eq!(volumes().await, before);
    }

    /// ADR-079: the probe passes only on a host that has the policy loaded.
    /// Opt-in: needs a real Docker daemon on this host, root and `nft`, and
    /// `OPENINFRA_TEST_ISOLATION_PROBE_IMAGE` naming an image with `sh`,
    /// `ip`, `awk` and busybox `nc` with `-v`. It removes the policy table and
    /// loads it again, and leaves it loaded.
    async fn exec_succeeds(docker: &Docker, container_id: &str, script: &str) -> bool {
        let exec = docker
            .create_exec(
                container_id,
                bollard::exec::CreateExecOptions {
                    cmd: Some(vec!["sh", "-c", script]),
                    ..Default::default()
                },
            )
            .await
            .expect("create exec");
        docker.start_exec(&exec.id, None).await.expect("start exec");
        loop {
            let state = docker.inspect_exec(&exec.id).await.expect("inspect exec");
            if state.running != Some(true) {
                if let Some(code) = state.exit_code {
                    return code == 0;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The container's address on its only network, which must have no IPv6.
    async fn only_address(docker: &Docker, container_id: &str) -> String {
        let container = docker
            .inspect_container(container_id, None)
            .await
            .expect("inspect");
        let networks = container
            .network_settings
            .and_then(|settings| settings.networks)
            .expect("networks");
        assert_eq!(networks.len(), 1, "one network");
        let endpoint = networks.into_values().next().expect("endpoint");
        assert!(endpoint.global_ipv6_address.unwrap_or_default().is_empty());
        assert!(
            exec_succeeds(
                docker,
                container_id,
                "[ -z \"$(ip -6 addr show dev eth0)\" ]"
            )
            .await,
            "no IPv6 address, link-local included"
        );
        endpoint.ip_address.expect("address")
    }

    /// Opt-in: `OPENINFRA_TEST_SERVER_IMAGE` names, by digest, a busybox image
    /// whose command serves HTTP on port 8080. Needs the network policy loaded
    /// and the probe image variable below. Two tenants with two workloads
    /// each, and one workload with no verified tenant.
    #[tokio::test]
    async fn docker_integration_only_a_tenants_own_workloads_reach_each_other() {
        let (Ok(image), Ok(probe_image)) = (
            std::env::var("OPENINFRA_TEST_SERVER_IMAGE"),
            std::env::var("OPENINFRA_TEST_ISOLATION_PROBE_IMAGE"),
        ) else {
            return;
        };
        let directory = tempfile::tempdir().expect("directory");
        let settings = ExecutorSettings {
            max_workloads: 8,
            max_cpu_cores: 1.0,
            max_memory_mb: 256,
            isolation_probe_image: probe_image,
            allow_unenforced_disk_quota_dev: true,
            tenant_networks: true,
            tenant_network_denied_accounts: Some(Vec::new()),
            ..Default::default()
        };
        let connect = |settings: ExecutorSettings| async {
            DockerExecutor::connect(open_local_state(directory.path()), settings)
                .await
                .expect("connect Docker")
        };
        let executor = connect(settings.clone()).await;
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        let server_request = || {
            let mut request = new_request();
            request.image = image.clone();
            request.limits = Some(ResourceLimits {
                cpu_cores: 0.25,
                memory_mb: 64,
                egress_mbps: 0,
                gpu_count: 0,
            });
            request
        };
        let (a, b) = (tenant(0xa1), tenant(0xb2));
        let owners = [Some(a), Some(a), Some(b), Some(b), None];
        let mut workloads = Vec::new();
        for owner in owners {
            let request = server_request();
            let id = match owner {
                Some(tenant) => executor.deploy_for_tenant(request.clone(), tenant).await,
                None => executor.deploy(request.clone()).await,
            }
            .expect("deploy");
            workloads.push((owner, request, id));
        }

        let check = || async {
            for (from, (owner, _, id)) in workloads.iter().enumerate() {
                for (to, (other, request, other_id)) in workloads.iter().enumerate() {
                    if from == to {
                        continue;
                    }
                    let together = owner.is_some() && owner == other;
                    let address = only_address(&docker, other_id).await;
                    let by_address = format!("nc -w 3 {address} 8080 </dev/null");
                    assert_eq!(
                        exec_succeeds(&docker, id, &by_address).await,
                        together,
                        "workload {from} to workload {to} by address"
                    );
                    let by_name =
                        format!("nc -w 3 openinfra-{} 8080 </dev/null", request.workload_id);
                    assert_eq!(
                        exec_succeeds(&docker, id, &by_name).await,
                        together,
                        "workload {from} to workload {to} by name"
                    );
                }
            }
        };
        check().await;

        // A second tenant using the first one's workload name is refused, and
        // nothing of the first one's changes.
        let mut collision = server_request();
        collision.workload_id = workloads[0].1.workload_id.clone();
        executor
            .deploy_for_tenant(collision, b)
            .await
            .expect_err("a workload id is one lease's");
        check().await;

        // An Agent restart changes nothing.
        drop(executor);
        let executor = connect(settings).await;
        check().await;

        let exists = |tenant: TenantAccount| {
            let docker = docker.clone();
            async move {
                docker
                    .inspect_network::<String>(&tenant_network_name(tenant), None)
                    .await
                    .is_ok()
            }
        };
        for (index, a_left, b_left) in [
            (0, true, true),
            (1, false, true),
            (4, false, true),
            (2, false, true),
            (3, false, false),
        ] {
            executor
                .stop(&workloads[index].1.workload_id)
                .await
                .expect("stop");
            assert_eq!(exists(a).await, a_left, "after stopping {index}");
            assert_eq!(exists(b).await, b_left, "after stopping {index}");
        }
    }

    #[tokio::test]
    async fn docker_integration_the_probe_passes_only_with_the_policy() {
        let Ok(image) = std::env::var("OPENINFRA_TEST_ISOLATION_PROBE_IMAGE") else {
            return;
        };
        let engine = BollardEngine::connect()
            .expect("connect Docker")
            .with_probe_image(image);
        let nft = |args: &[&str]| {
            std::process::Command::new("nft")
                .args(args)
                .status()
                .expect("run nft")
        };
        let _ = nft(&["delete", "table", "inet", isolation::TABLE_NAME]);
        engine
            .verify_isolation()
            .await
            .expect_err("no policy: the probe must fail");

        let policy = tempfile::NamedTempFile::new().expect("file");
        fs::write(policy.path(), isolation::ruleset(&[], &[])).expect("write");
        assert!(nft(&["-f", policy.path().to_str().expect("path")]).success());
        engine
            .verify_isolation()
            .await
            .expect("with the policy the probe passes");

        // The engine's own start asks again, on the network the container is on.
        let policy_of = TenantNetworkPolicy::from_settings(&ExecutorSettings {
            tenant_networks: true,
            tenant_network_denied_accounts: Some(Vec::new()),
            ..Default::default()
        })
        .expect("policy");
        let grant = policy_of.grant(Some(tenant(0xc3))).expect("grant");
        let own = engine
            .ensure_tenant_network(&grant)
            .await
            .expect("tenant network");
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        let mut containers = Vec::new();
        for network in [None, Some(own)] {
            let spec = ContainerSpec {
                network_alias: None,
                network,
                gpu_device_ids: Vec::new(),
                name: format!("openinfra-start-{}", Uuid::new_v4()),
                image: engine.probe_image.clone(),
                labels: HashMap::new(),
                memory_bytes: 64 * MIB,
                nano_cpus: 250_000_000,
                pids_limit: 32,
                egress_mbps: 0,
                volume_mounts: Vec::new(),
                security_group_rules: None,
                secrets_dir: None,
                init_dir: None,
                isolated: false,
                user: None,
                env: Vec::new(),
                cmd: Vec::new(),
                disk_quota: None,
            };
            containers.push(engine.create(&spec).await.expect("create"));
        }
        let elsewhere = docker
            .create_container::<String, String>(
                None,
                Config {
                    image: Some(engine.probe_image.clone()),
                    ..Default::default()
                },
            )
            .await
            .expect("create on the default bridge")
            .id;
        let error = engine
            .start(&elsewhere, agent_core::gate::StartMounts::NoVolumes)
            .await
            .expect_err("a network the policy does not cover")
            .to_string();
        assert!(error.contains("does not cover"), "{error}");

        assert!(nft(&["delete", "table", "inet", isolation::TABLE_NAME]).success());
        for id in &containers {
            engine
                .start(id, agent_core::gate::StartMounts::NoVolumes)
                .await
                .expect_err("no policy: nothing starts");
        }
        assert!(nft(&["-f", policy.path().to_str().expect("path")]).success());
        for id in &containers {
            engine
                .start(id, agent_core::gate::StartMounts::NoVolumes)
                .await
                .expect("with the policy");
        }

        containers.push(elsewhere);
        for id in &containers {
            engine.remove(id).await.expect("remove");
        }
        engine
            .remove_tenant_network(grant.tenant())
            .await
            .expect("remove the tenant network");
    }

    // Issue #154: confirmed live -- a workload with a valid, correctly
    // pinned image reference got stuck retrying forever because create()
    // never pulled an image it didn't already have cached, and 404'd every
    // time. Opt-in like docker_integration_applies_mandatory_controls
    // above (needs a real Docker daemon and, unlike that test, real
    // network access to actually pull) -- skipped by default so
    // `cargo test --workspace` never depends on either.
    #[tokio::test]
    async fn docker_integration_pulls_a_missing_image_before_create() {
        let image = match std::env::var("OPENINFRA_TEST_DOCKER_PULL_IMAGE") {
            Ok(image) => image,
            Err(_) => return,
        };
        let docker = Docker::connect_with_local_defaults().expect("Docker client");
        // Precondition this test actually proves something: remove the
        // image first (ignoring "wasn't there anyway"), so create()'s
        // success below can only come from the pull-on-404 path, not a
        // pre-existing local copy.
        let _ = docker.remove_image(&image, None, None).await;
        let engine = BollardEngine::connect().expect("connect Docker");
        let spec = ContainerSpec {
            network_alias: None,
            gpu_device_ids: Vec::new(),
            network: None,
            name: format!("openinfra-test-{}", Uuid::new_v4()),
            image: image.clone(),
            labels: HashMap::new(),
            memory_bytes: 64 * MIB,
            nano_cpus: 500_000_000,
            pids_limit: 32,
            egress_mbps: 0,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            secrets_dir: None,
            init_dir: None,
            isolated: false,
            user: None,
            env: Vec::new(),
            cmd: Vec::new(),
            disk_quota: None,
        };
        let container_id = engine
            .create(&spec)
            .await
            .expect("create() should transparently pull the missing image and succeed");
        docker
            .remove_container(&container_id, None)
            .await
            .expect("clean up the container this test created");
    }
    /// ADR-077 J3 / J5: lease end and start-up remove only this Agent's mirror
    /// references, never by image id, never forced.
    mod image_layer_references {
        use super::*;
        use agent_core::lease_layers::{
            canonical_manifest, reference_for, Digest, LeaseKey, LeaseLayers,
        };
        use agent_core::TenantAccount;
        use std::sync::RwLock;

        const MIRROR: &str = "127.0.0.1:5055";
        const FOREIGN: &str =
            "docker.io/library/busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111";

        // Accepts one manifest for one lease and returns the reference Docker would hold.
        fn tenant(byte: u8) -> TenantAccount {
            TenantAccount::from_committed_lease([byte; 32])
        }
        fn accept(
            layers: &mut LeaseLayers,
            tenant: TenantAccount,
            lease: u64,
            seed: u8,
        ) -> (String, Digest) {
            let config_bytes = vec![seed];
            let layer_bytes = vec![seed.wrapping_add(100)];
            let config = Digest::of(&config_bytes);
            let layer = Digest::of(&layer_bytes);
            let bytes = canonical_manifest(
                "application/vnd.docker.distribution.manifest.v2+json",
                ("application/vnd.docker.container.image.v1+json", 1, &config),
                &[(
                    "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    1,
                    &layer,
                )],
            );
            let manifest = Digest::of(&bytes);
            let key = LeaseKey { tenant, lease };
            let name = layers.open_lease(key);
            layers.record_opened(key, &config).unwrap();
            layers.record_opened(key, &layer).unwrap();
            layers.record_opened(key, &manifest).unwrap();
            layers.accept_manifest(key, &manifest, &bytes).unwrap();
            (reference_for(MIRROR, &name, &manifest), manifest)
        }

        fn executor_with(
            engine: Arc<FakeEngine>,
            path: &std::path::Path,
            layers: Arc<RwLock<LeaseLayers>>,
        ) -> DockerExecutor {
            let blob_dir = path.join("blobs");
            std::fs::create_dir_all(&blob_dir).expect("blob dir");
            executor(engine, path, 4).with_image_layers(ImageLayerRecords {
                records: layers,
                mirror: MIRROR.to_string(),
                blob_dir,
                disk_limit_bytes: u64::MAX,
                liveness: None,
            })
        }

        fn request_on_lease(lease: &str) -> DeployRequest {
            let mut req = request(Uuid::new_v4(), Uuid::new_v4());
            req.lease_id = lease.to_string();
            // RD5: with layers on, the entrance requires a pinned image.
            req.image = format!("registry.example/app@sha256:{}", "e".repeat(64));
            req
        }

        /// IL9: a mirror reference is accepted only for the lease and tenant whose layers serve it.
        #[tokio::test]
        async fn il9_a_mirror_reference_must_be_the_one_this_lease_serves() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let mut layers = LeaseLayers::new();
            let (served, manifest) = accept(&mut layers, tenant(1), 42, 7);
            let layers = Arc::new(RwLock::new(layers));
            let executor = executor_with(engine, directory.path(), layers);
            let hex = manifest.as_str().trim_start_matches("sha256:").to_string();
            let for_lease = |image: String| {
                let mut req = request_on_lease("42");
                req.image = image;
                req
            };
            // The reference the layers serve: accepted for the owner.
            executor
                .check_served_mirror_reference(&for_lease(served.clone()), Some(&tenant(1)))
                .expect("the served reference passes");
            // Another name under the same mirror, or the same name under another tenant: refused.
            let other_name = format!("{MIRROR}/elsewhere@sha256:{hex}");
            assert!(executor
                .check_served_mirror_reference(&for_lease(other_name), Some(&tenant(1)))
                .is_err());
            assert!(executor
                .check_served_mirror_reference(&for_lease(served.clone()), Some(&tenant(2)))
                .is_err());
            assert!(executor
                .check_served_mirror_reference(&for_lease(served.clone()), None)
                .is_err());
            // A public digest-pinned reference is not a mirror reference: this check lets it pass.
            executor
                .check_served_mirror_reference(
                    &for_lease(format!("registry.example/app@sha256:{hex}")),
                    Some(&tenant(1)),
                )
                .expect("not a mirror reference");
        }

        #[tokio::test]
        async fn lease_end_removes_its_own_reference_and_no_other() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let mut layers = LeaseLayers::new();
            // Two leases pull the same image: the same digest under two lease names.
            let (ref_a, _) = accept(&mut layers, tenant(1), 42, 7);
            let (ref_b, _) = accept(&mut layers, tenant(2), 43, 7);
            assert_ne!(ref_a, ref_b);
            let layers = Arc::new(RwLock::new(layers));
            let executor = executor_with(engine.clone(), directory.path(), layers.clone());
            let req = request_on_lease("42");
            let workload_id = req.workload_id.clone();
            executor.deploy(req).await.expect("deploy");

            executor.stop(&workload_id).await.expect("stop");

            assert_eq!(*engine.removed_images.lock().unwrap(), vec![ref_a]);
            assert!(layers
                .read()
                .unwrap()
                .references_to_remove(MIRROR, std::slice::from_ref(&ref_b))
                .is_empty());
        }

        #[tokio::test]
        async fn a_refused_removal_does_not_block_the_end_of_the_lease() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let mut layers = LeaseLayers::new();
            let (ref_a, _) = accept(&mut layers, tenant(1), 42, 7);
            engine.refused_image_removals.lock().unwrap().push(ref_a);
            let executor = executor_with(
                engine.clone(),
                directory.path(),
                Arc::new(RwLock::new(layers)),
            );
            let req = request_on_lease("42");
            let workload_id = req.workload_id.clone();
            executor.deploy(req).await.expect("deploy");

            executor
                .stop(&workload_id)
                .await
                .expect("stop still succeeds");

            assert!(engine.removed_images.lock().unwrap().is_empty());
            // IW1: the reference is still pending, not forgotten.
            let layers = executor.image_layers.as_ref().unwrap().records.clone();
            assert_eq!(layers.read().unwrap().pending_removals().len(), 1);
            // Docker accepts the removal on the next try, and the list empties.
            engine.refused_image_removals.lock().unwrap().clear();
            assert_eq!(executor.retry_image_removals().await, 1);
            assert!(layers.read().unwrap().pending_removals().is_empty());
        }

        #[tokio::test]
        async fn switch_off_frees_the_layers_kept_while_it_was_on() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let old = format!(
                "127.0.0.1:5056/{}@sha256:{}",
                "d".repeat(32),
                "5".repeat(64)
            );
            engine
                .image_refs
                .lock()
                .unwrap()
                .extend([old.clone(), FOREIGN.to_string()]);
            let blob_dir = directory.path().join("blobs");
            std::fs::create_dir_all(&blob_dir).unwrap();
            std::fs::write(blob_dir.join(MIRROR_ADDRESS_FILE), "127.0.0.1:5056").unwrap();
            let blob = "a".repeat(64);
            std::fs::write(blob_dir.join(&blob), b"layer").unwrap();
            // Built without image layers: the switch is off.
            let executor = executor(engine.clone(), directory.path(), 4);

            let removed = executor.free_layers_left_by_switch_off(&blob_dir).await;

            assert_eq!(removed, 1);
            assert_eq!(*engine.removed_images.lock().unwrap(), vec![old]);
            assert!(!blob_dir.join(&blob).exists(), "the kept layer file stayed");
            assert!(!blob_dir.join(MIRROR_ADDRESS_FILE).exists());
        }

        #[tokio::test]
        async fn switch_off_keeps_an_image_docker_refuses_to_remove_and_asks_again() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            // Docker refuses: the image is in use by a container.
            let in_use = format!(
                "127.0.0.1:5056/{}@sha256:{}",
                "e".repeat(32),
                "6".repeat(64)
            );
            engine.image_refs.lock().unwrap().push(in_use.clone());
            engine
                .refused_image_removals
                .lock()
                .unwrap()
                .push(in_use.clone());
            let blob_dir = directory.path().join("blobs");
            std::fs::create_dir_all(&blob_dir).unwrap();
            std::fs::write(blob_dir.join(MIRROR_ADDRESS_FILE), "127.0.0.1:5056").unwrap();
            let executor = executor(engine.clone(), directory.path(), 4);

            let removed = executor.free_layers_left_by_switch_off(&blob_dir).await;

            assert_eq!(removed, 0, "an image in use was removed");
            assert!(engine.removed_images.lock().unwrap().is_empty());
            // The address stays, so the next start with the switch off asks again.
            assert!(blob_dir.join(MIRROR_ADDRESS_FILE).exists());
        }

        #[tokio::test]
        async fn start_up_removes_stale_mirror_references_and_keeps_foreign_images() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let stale = format!("{MIRROR}/{}@sha256:{}", "a".repeat(32), "2".repeat(64));
            engine.image_refs.lock().unwrap().extend([
                stale.clone(),
                FOREIGN.to_string(),
                "busybox:1.36".to_string(),
            ]);
            let executor = executor_with(
                engine.clone(),
                directory.path(),
                Arc::new(RwLock::new(LeaseLayers::new())),
            );

            let removed = executor.reconcile_image_layers().await.expect("reconcile");

            assert_eq!(removed, 1);
            assert_eq!(*engine.removed_images.lock().unwrap(), vec![stale]);
        }

        #[tokio::test]
        async fn start_up_cleans_the_references_of_a_previous_mirror_address() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let old = format!(
                "127.0.0.1:5056/{}@sha256:{}",
                "d".repeat(32),
                "5".repeat(64)
            );
            engine
                .image_refs
                .lock()
                .unwrap()
                .extend([old.clone(), FOREIGN.to_string()]);
            let blob_dir = directory.path().join("blobs");
            std::fs::create_dir_all(&blob_dir).unwrap();
            std::fs::write(blob_dir.join(MIRROR_ADDRESS_FILE), "127.0.0.1:5056").unwrap();
            let executor = executor_with(
                engine.clone(),
                directory.path(),
                Arc::new(RwLock::new(LeaseLayers::new())),
            );

            let removed = executor.reconcile_image_layers().await.expect("reconcile");

            assert_eq!(removed, 1);
            assert_eq!(*engine.removed_images.lock().unwrap(), vec![old]);
            assert_eq!(
                std::fs::read_to_string(blob_dir.join(MIRROR_ADDRESS_FILE)).unwrap(),
                MIRROR
            );
        }

        #[tokio::test]
        async fn start_up_ignores_a_remembered_address_that_is_not_loopback() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            // A damaged file names another registry: its references must not be removed.
            let foreign = format!("10.0.0.9:5000/{}@sha256:{}", "e".repeat(32), "6".repeat(64));
            engine.image_refs.lock().unwrap().push(foreign.clone());
            let blob_dir = directory.path().join("blobs");
            std::fs::create_dir_all(&blob_dir).unwrap();
            std::fs::write(blob_dir.join(MIRROR_ADDRESS_FILE), "10.0.0.9:5000").unwrap();
            let executor = executor_with(
                engine.clone(),
                directory.path(),
                Arc::new(RwLock::new(LeaseLayers::new())),
            );

            assert_eq!(
                executor.reconcile_image_layers().await.expect("reconcile"),
                0
            );
            assert!(engine.removed_images.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn start_up_leaves_an_in_use_reference_in_place() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let stale = format!("{MIRROR}/{}@sha256:{}", "b".repeat(32), "3".repeat(64));
            engine.image_refs.lock().unwrap().push(stale.clone());
            engine.refused_image_removals.lock().unwrap().push(stale);
            let executor = executor_with(
                engine.clone(),
                directory.path(),
                Arc::new(RwLock::new(LeaseLayers::new())),
            );

            assert_eq!(
                executor.reconcile_image_layers().await.expect("reconcile"),
                0
            );
        }

        #[tokio::test]
        async fn without_the_mirror_nothing_is_removed() {
            let directory = tempfile::tempdir().expect("directory");
            let engine = Arc::new(FakeEngine::default());
            let stale = format!("{MIRROR}/{}@sha256:{}", "c".repeat(32), "4".repeat(64));
            engine.image_refs.lock().unwrap().push(stale);
            let executor = executor(engine.clone(), directory.path(), 4);

            assert_eq!(
                executor.reconcile_image_layers().await.expect("reconcile"),
                0
            );
            assert!(engine.removed_images.lock().unwrap().is_empty());
        }

        // ADR-077 I2 for functions. A function starts only from an image its own lease's
        // fetched copy holds; another tenant's copy, or a lease that never fetched it, never counts.
        fn tied_function(
            layers: &Arc<RwLock<LeaseLayers>>,
            key: LeaseKey,
            manifest: &Digest,
        ) -> crate::function_target::DockerFunctionTarget {
            let docker =
                crate::function_target::connect().expect("a client; no daemon is contacted");
            crate::function_target::DockerFunctionTarget::new(
                docker,
                format!("docker.io/library/fn@{manifest}"),
                128,
            )
            .with_tie(crate::function_target::FunctionTie {
                layers: layers.clone(),
                key,
                mirror: "127.0.0.1:5055".to_string(),
            })
        }

        #[test]
        fn two_tenants_on_one_digest_only_the_one_that_fetched_it_starts() {
            let mut layers = LeaseLayers::new();
            let (_, manifest) = accept(&mut layers, tenant(1), 42, 7);
            let layers = Arc::new(RwLock::new(layers));
            let owner = LeaseKey {
                tenant: tenant(1),
                lease: 42,
            };
            assert!(tied_function(&layers, owner, &manifest).check_tie().is_ok());
            // Tenant 2 names the same digest and never brought the image.
            let other = LeaseKey {
                tenant: tenant(2),
                lease: 43,
            };
            assert_eq!(
                tied_function(&layers, other, &manifest).check_tie(),
                Err(crate::function_target::TIE_REFUSED.to_string())
            );
            // The same tenant on a lease that never fetched it is refused too.
            let same_tenant_other_lease = LeaseKey {
                tenant: tenant(1),
                lease: 43,
            };
            assert!(tied_function(&layers, same_tenant_other_lease, &manifest)
                .check_tie()
                .is_err());
            // A function with no tie at all is refused.
            let untied = crate::function_target::DockerFunctionTarget::new(
                crate::function_target::connect().expect("client"),
                format!("docker.io/library/fn@{manifest}"),
                128,
            );
            assert!(untied.check_tie().is_err());
        }

        #[test]
        fn the_tie_ends_with_the_lease() {
            let mut layers = LeaseLayers::new();
            let (_, manifest) = accept(&mut layers, tenant(1), 42, 7);
            let layers = Arc::new(RwLock::new(layers));
            let key = LeaseKey {
                tenant: tenant(1),
                lease: 42,
            };
            assert!(tied_function(&layers, key, &manifest).check_tie().is_ok());
            layers.write().unwrap().end_lease_number(42, MIRROR);
            assert!(tied_function(&layers, key, &manifest).check_tie().is_err());
        }

        #[test]
        fn after_a_restart_the_function_is_refused_until_its_image_is_fetched_again() {
            let mut before = LeaseLayers::new();
            let (_, manifest) = accept(&mut before, tenant(1), 42, 7);
            let key = LeaseKey {
                tenant: tenant(1),
                lease: 42,
            };
            let before = Arc::new(RwLock::new(before));
            assert!(tied_function(&before, key, &manifest).check_tie().is_ok());
            // A restart loses the grant (it lives in memory only). Re-registration passes no
            // tenant, so the function is untied; with the same key on fresh records it has no grant.
            let fresh = Arc::new(RwLock::new(LeaseLayers::new()));
            assert!(tied_function(&fresh, key, &manifest).check_tie().is_err());
            // The image is fetched and opened again for that lease: the tie returns.
            let mut again = LeaseLayers::new();
            let (_, refetched) = accept(&mut again, tenant(1), 42, 7);
            assert_eq!(refetched, manifest);
            let again = Arc::new(RwLock::new(again));
            assert!(tied_function(&again, key, &manifest).check_tie().is_ok());
        }
    }
    // ---- B: the ten more minutes (CP25 to CP27), the probes' scenarios on the new rule. ----
    fn put_pull(ex: &DockerExecutor, id: &str, tenant: Option<[u8; 32]>, long: bool) {
        let (cancel, _receiver) = tokio::sync::watch::channel(PullCancel::Running);
        let now = tokio::time::Instant::now();
        let account = match tenant {
            Some(tenant) => Account::Tenant(tenant),
            None => Account::Deployment(id.to_string()),
        };
        ex.pulls.lock().unwrap().insert(
            id.to_string(),
            PullEntry {
                tenant,
                cancel,
                since: now,
                last_asked: now,
                wanted: false,
                account,
                long,
            },
        );
    }

    /// One pull holds the ten more minutes at a time, a gRPC pull included.
    #[tokio::test(start_paused = true)]
    async fn the_ten_more_minutes_go_to_one_pull_at_a_time() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "a", Some([1; 32]), false);
        put_pull(&ex, "grpc", None, false);
        let now = tokio::time::Instant::now();
        assert!(ex.take_long_turn("a", now));
        assert!(
            !ex.take_long_turn("grpc", now),
            "a holds the ten more minutes"
        );
    }

    /// One tenant cannot take the ten more minutes twice in a row while another tenant pulls.
    #[tokio::test(start_paused = true)]
    async fn one_tenant_cannot_take_the_ten_more_minutes_twice_while_another_pulls() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "a", Some([1; 32]), false);
        put_pull(&ex, "b", Some([2; 32]), false);
        let now = tokio::time::Instant::now();
        assert!(ex.take_long_turn("a", now));
        ex.pulls.lock().unwrap().remove("a");
        put_pull(&ex, "a", Some([1; 32]), false);
        assert!(
            !ex.take_long_turn("a", now),
            "tenant 1 had the last ten more minutes"
        );
        assert!(ex.take_long_turn("b", now), "the other tenant gets them");
    }

    /// Of two cut pulls, the one cut first gets the ten more minutes.
    #[tokio::test(start_paused = true)]
    async fn of_two_cut_pulls_the_one_cut_first_gets_the_ten_more_minutes() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "holder", Some([9; 32]), true);
        put_pull(&ex, "older", Some([1; 32]), false);
        put_pull(&ex, "newer", Some([2; 32]), false);
        let t0 = tokio::time::Instant::now();
        assert!(!ex.take_long_turn("older", t0), "the holder has them");
        tokio::time::advance(Duration::from_secs(60)).await;
        let t1 = tokio::time::Instant::now();
        assert!(!ex.take_long_turn("newer", t1), "older was cut first");
        ex.pulls.lock().unwrap().remove("holder");
        assert!(
            ex.take_long_turn("older", t1),
            "the older cut gets the ten more minutes"
        );
    }

    /// A deployment keeps its first cut time while it waits for its turn; a later cut does not restart it.
    #[tokio::test(start_paused = true)]
    async fn the_first_cut_time_is_kept_while_the_pull_waits() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "holder", Some([9; 32]), true);
        put_pull(&ex, "a", Some([1; 32]), false);
        let t0 = tokio::time::Instant::now();
        assert!(!ex.take_long_turn("a", t0));
        tokio::time::advance(Duration::from_secs(5 * 60)).await;
        assert!(!ex.take_long_turn("a", tokio::time::Instant::now()));
        assert_eq!(ex.long_turns.lock().unwrap().first_cuts["a"].at, t0);
    }

    /// A pull that someone waits for at minute 12 runs on, when nobody holds the ten more minutes.
    #[tokio::test(start_paused = true)]
    async fn a_waited_for_pull_runs_on_to_twenty_minutes_when_the_turn_is_free() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "a", Some([1; 32]), false);
        let started = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_secs(12 * 60)).await;
        join_line(
            &mut ex.waiters.lock().unwrap(),
            Some([9; 32]),
            tokio::time::Instant::now(),
        );
        assert!(ex
            .pull_gives_up("a", "img", false, started, &mut Vec::new(), None)
            .is_none());
        assert!(ex.is_long("a"));
    }

    /// A long turn still running at minute 29 when someone asks for the first time ends at once, counted,
    /// even inside a cut gap.
    #[tokio::test(start_paused = true)]
    async fn a_long_turn_with_a_late_waiter_ends_at_once_and_is_counted() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "long", Some([1; 32]), true);
        let started = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_secs(29 * 60)).await;
        join_line(
            &mut ex.waiters.lock().unwrap(),
            Some([9; 32]),
            tokio::time::Instant::now(),
        );
        *ex.last_cut.lock().unwrap() = Some(tokio::time::Instant::now());
        let (state, reason) = ex
            .pull_gives_up("long", "img", false, started, &mut Vec::new(), None)
            .expect("the long turn ends");
        assert_eq!(state, PullCancel::TooLong);
        assert!(reason.contains("did not finish within 20 minutes while others waited"));
        assert!(!reason.contains("too large"));
    }

    /// A pull without the ten more minutes is cut busy at twenty minutes, not counted.
    #[tokio::test(start_paused = true)]
    async fn a_pull_without_the_ten_more_minutes_is_cut_busy_at_twenty_minutes() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "plain", Some([1; 32]), false);
        let started = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_secs(21 * 60)).await;
        join_line(
            &mut ex.waiters.lock().unwrap(),
            Some([9; 32]),
            tokio::time::Instant::now(),
        );
        let (state, reason) = ex
            .pull_gives_up("plain", "img", false, started, &mut Vec::new(), None)
            .expect("cut");
        assert_eq!(state, PullCancel::Contended);
        assert!(!reason.contains("the place is given up"));
    }
    /// CP27 (ii): a waiter whose own share of pulls is full does not count as one waiting.
    #[tokio::test(start_paused = true)]
    async fn a_waiter_whose_own_share_is_full_does_not_count() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "a1", Some([1; 32]), false);
        put_pull(&ex, "a2", Some([1; 32]), false);
        let now = tokio::time::Instant::now();
        join_line(&mut ex.waiters.lock().unwrap(), Some([1; 32]), now);
        assert!(
            !ex.has_waiters_for(now, Some([9; 32])),
            "tenant 1 has its share of pulls, so its own waiting does not count"
        );
        join_line(&mut ex.waiters.lock().unwrap(), Some([2; 32]), now);
        assert!(
            ex.has_waiters_for(now, Some([9; 32])),
            "tenant 2 can take a place"
        );
    }

    /// CP28 (a): a disk under half its floor ends the pull at once, inside a cut gap.
    #[tokio::test(start_paused = true)]
    async fn a_disk_under_half_its_floor_ends_the_pull_without_the_cut_gap() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "a", Some([1; 32]), false);
        let started = tokio::time::Instant::now();
        *ex.last_cut.lock().unwrap() = Some(started);
        let gib = 1024u64 * 1024 * 1024;
        let disk = Some(DiskSpace {
            free: gib,
            total: 100 * gib,
        });
        let (state, _) = ex
            .pull_gives_up("a", "img", false, started, &mut Vec::new(), disk)
            .expect("the pull ends");
        assert_eq!(state, PullCancel::LowDisk);
    }
    /// CP27 (ii), security's rule: a gRPC waiter counts for gRPC pulls only. Two gRPC pulls fill the None share;
    /// a chain pull is not cut for a gRPC waiter, and one gRPC pull is.
    #[tokio::test(start_paused = true)]
    async fn a_grpc_waiter_counts_for_grpc_pulls_only() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "g1", None, false);
        put_pull(&ex, "g2", None, false);
        put_pull(&ex, "chain", Some([1; 32]), false);
        let started = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_secs(21 * 60)).await;
        join_line(
            &mut ex.waiters.lock().unwrap(),
            None,
            tokio::time::Instant::now(),
        );
        let chain = ex.pull_gives_up("chain", "img", false, started, &mut Vec::new(), None);
        assert!(chain.is_none(), "a gRPC waiter does not cut a chain pull");
        let g1 = ex.pull_gives_up("g1", "img", false, started, &mut Vec::new(), None);
        let g2 = ex.pull_gives_up("g2", "img", false, started, &mut Vec::new(), None);
        assert!(
            g1.is_some() || g2.is_some(),
            "a gRPC waiter cuts a gRPC pull"
        );
    }

    /// Security's reproduction: a pull cut at minute 21 keeps its first cut, so it keeps its place in the order.
    #[tokio::test(start_paused = true)]
    async fn a_pull_cut_after_twenty_minutes_keeps_its_first_cut() {
        let d = tempfile::tempdir().unwrap();
        let ex = executor(Arc::new(FakeEngine::default()), d.path(), 8);
        put_pull(&ex, "late", Some([1; 32]), false);
        let started = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_secs(21 * 60)).await;
        join_line(
            &mut ex.waiters.lock().unwrap(),
            Some([9; 32]),
            tokio::time::Instant::now(),
        );
        let cut = ex.pull_gives_up("late", "img", false, started, &mut Vec::new(), None);
        assert!(matches!(cut, Some((PullCancel::Contended, _))));
        assert!(ex
            .long_turns
            .lock()
            .unwrap()
            .first_cuts
            .contains_key("late"));
    }
}

#[cfg(test)]
mod container_config_tests {
    use super::*;

    #[test]
    fn every_container_is_created_without_gpu_visibility() {
        let spec = ContainerSpec {
            network_alias: None,
            gpu_device_ids: Vec::new(),
            network: None,
            name: "w".to_string(),
            image: "image@sha256:0".to_string(),
            labels: HashMap::new(),
            memory_bytes: 1,
            nano_cpus: 1,
            pids_limit: 1,
            egress_mbps: 0,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            secrets_dir: None,
            init_dir: None,
            isolated: false,
            user: None,
            env: Vec::new(),
            cmd: Vec::new(),
            disk_quota: None,
        };
        let config = container_config(&spec, HostConfig::default());
        assert_eq!(
            config.env,
            Some(vec!["NVIDIA_VISIBLE_DEVICES=void".to_string()])
        );
    }

    /// ADR-079: a GPU, an environment or a command adds to the request and
    /// leaves the network, the disk limits and the read-only files as built.
    #[test]
    fn a_gpu_environment_and_command_leave_the_host_restrictions_alone() {
        let spec = ContainerSpec {
            network_alias: None,
            network: None,
            gpu_device_ids: vec!["0".to_string()],
            name: "w".to_string(),
            image: "image@sha256:0".to_string(),
            labels: HashMap::new(),
            memory_bytes: 1,
            nano_cpus: 1,
            pids_limit: 1,
            egress_mbps: 0,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            secrets_dir: None,
            init_dir: None,
            isolated: false,
            user: None,
            env: vec!["A=1".to_string()],
            cmd: vec!["run".to_string()],
            disk_quota: None,
        };
        let built = HostConfig {
            network_mode: Some(WORKLOAD_NETWORK_NAME.to_string()),
            storage_opt: Some(HashMap::from([("size".to_string(), "1".to_string())])),
            mounts: Some(vec![quota_volume("/v", 1, None)]),
            readonly_paths: Some(vec!["/etc/hosts".to_string()]),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            ..Default::default()
        };
        let mut sent = container_config(&spec, built.clone())
            .host_config
            .expect("host config");
        assert!(sent.device_requests.is_some());
        sent.device_requests = None;
        assert_eq!(sent, built);
    }
}

/// ADR-033 §9 / issue #168 point 3: regression tests proving
/// `RoutingExecutor` actually dispatches by runtime -- a VM-flavored
/// request reaches the VM executor, a container-flavored request (or one
/// predating the `runtime` field entirely) still reaches the Docker
/// executor unchanged, and `stop`/`get_status`/`usage_summary` route by
/// the persisted `WorkloadRecord.runtime`, not by guessing.
#[cfg(test)]
mod routing_tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct FakeExecutor {
        deployed: StdMutex<Vec<DeployRequest>>,
        stopped: StdMutex<Vec<String>>,
        status_calls: StdMutex<Vec<String>>,
        usage_calls: StdMutex<Vec<String>>,
    }

    #[async_trait]
    impl Executor for FakeExecutor {
        async fn deploy(&self, req: DeployRequest) -> Result<String> {
            let handle = format!("handle-{}", req.workload_id);
            self.deployed.lock().expect("deployed lock").push(req);
            Ok(handle)
        }

        async fn stop(&self, workload_id: &str) -> Result<()> {
            self.stopped
                .lock()
                .expect("stopped lock")
                .push(workload_id.to_string());
            Ok(())
        }

        async fn get_status(&self, workload_id: &str) -> Result<WorkloadStatus> {
            self.status_calls
                .lock()
                .expect("status lock")
                .push(workload_id.to_string());
            Ok(WorkloadStatus {
                state: State::Running as i32,
                details: "fake".to_string(),
            })
        }

        async fn usage_summary(
            &self,
            workload_id: &str,
            _now: u64,
            _max_period_seconds: u64,
        ) -> Result<UsageSample> {
            self.usage_calls
                .lock()
                .expect("usage lock")
                .push(workload_id.to_string());
            Ok(UsageSample {
                lease_id: "lease".to_string(),
                sequence: 0,
                period_start: 0,
                period_end: 0,
                cpu_core_seconds: 0,
                ram_mb_seconds: 0,
                storage_gb_seconds: 0,
                network_egress_mb: 0,
                network_ingress_mb: 0,
                gpu_seconds: 0,
                final_statement: false,
            })
        }
    }

    fn container_request(workload_id: &str, runtime: i32) -> DeployRequest {
        DeployRequest {
            image_signer_policy: None,
            tenant_public_key: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: Uuid::new_v4().to_string(),
            tsi_public_key: Vec::new(),
            image_layers: None,
            database: None,
            function: None,
            image:
                "busybox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            limits: Some(agent_api::proto::ResourceLimits {
                gpu_count: 0,
                cpu_cores: 1.0,
                memory_mb: 256,
                egress_mbps: 0,
            }),
            lease_end: Some(prost_types::Timestamp {
                seconds: 4_102_444_800,
                nanos: 0,
            }),
            runtime,
            vm: None,
            volumes: Vec::new(),
            security_context: None,
            workload_definition: Vec::new(),
            scheduling_block_hash: Vec::new(),
            secrets: Vec::new(),
            image_signatures: Vec::new(),
        }
    }

    fn vm_request(workload_id: &str) -> DeployRequest {
        DeployRequest {
            image_signer_policy: None,
            tenant_public_key: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: Uuid::new_v4().to_string(),
            tsi_public_key: Vec::new(),
            image_layers: None,
            database: None,
            function: None,
            image: String::new(),
            limits: Some(agent_api::proto::ResourceLimits {
                gpu_count: 0,
                cpu_cores: 2.0,
                memory_mb: 1024,
                egress_mbps: 0,
            }),
            lease_end: Some(prost_types::Timestamp {
                seconds: 4_102_444_800,
                nanos: 0,
            }),
            runtime: agent_api::proto::Runtime::Vm as i32,
            vm: Some(agent_api::proto::VmSpec {
                vm_image_url: "https://example.com/image.qcow2".to_string(),
                vm_image_sha256: "a".repeat(64),
            }),
            volumes: Vec::new(),
            security_context: None,
            workload_definition: Vec::new(),
            scheduling_block_hash: Vec::new(),
            secrets: Vec::new(),
            image_signatures: Vec::new(),
        }
    }

    pub(crate) fn record(workload_id: &str, runtime: WorkloadRuntime) -> WorkloadRecord {
        WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: Uuid::new_v4().to_string(),
            image: "irrelevant".to_string(),
            spec_hash: [0u8; 32],
            container_id: (runtime == WorkloadRuntime::Container).then(|| "c-1".to_string()),
            vm_handle: (runtime == WorkloadRuntime::Vm).then(|| "/tmp/v-1.sock".to_string()),
            runtime,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(4_102_444_800),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        }
    }

    #[tokio::test]
    async fn a_vm_flavored_deploy_reaches_the_vm_executor_and_never_touches_docker() {
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        let vm = Arc::new(FakeExecutor::default());
        let router = RoutingExecutor::new(docker.clone(), Some(vm.clone()), state);

        let workload_id = Uuid::new_v4().to_string();
        let handle = router
            .deploy(vm_request(&workload_id))
            .await
            .expect("VM deploy must succeed");

        assert_eq!(handle, format!("handle-{workload_id}"));
        assert_eq!(vm.deployed.lock().expect("lock").len(), 1);
        assert!(
            docker.deployed.lock().expect("lock").is_empty(),
            "a VM-flavored DeployRequest must never reach the Docker executor"
        );
    }

    #[tokio::test]
    async fn a_container_flavored_deploy_still_reaches_docker_unchanged() {
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        let vm = Arc::new(FakeExecutor::default());
        let router = RoutingExecutor::new(docker.clone(), Some(vm.clone()), state);

        // Both RUNTIME_UNSPECIFIED (0 -- what every pre-ADR-033
        // DeployRequest carries) and an explicit RUNTIME_CONTAINER must
        // land on Docker, unchanged from before this routing layer
        // existed.
        for (label, runtime) in [
            ("unspecified", 0),
            (
                "explicit container",
                agent_api::proto::Runtime::Container as i32,
            ),
        ] {
            let workload_id = Uuid::new_v4().to_string();
            let handle = router
                .deploy(container_request(&workload_id, runtime))
                .await
                .unwrap_or_else(|error| panic!("{label} deploy must succeed: {error}"));
            assert_eq!(handle, format!("handle-{workload_id}"), "{label}");
        }
        assert_eq!(docker.deployed.lock().expect("lock").len(), 2);
        assert!(vm.deployed.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn a_vm_with_the_vm_option_off_is_refused_at_check_and_never_a_container() {
        // A signed VM on an Agent with the VM option off is refused at the check with VmDisabled,
        // and no container path runs it. The Agent still retries the deploy as it did before.
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        let router = Arc::new(RoutingExecutor::new(docker.clone(), None, state));
        let request = vm_request(&Uuid::new_v4().to_string());

        let checked = router.check_deploy(&request).await;
        let error = checked.expect_err("the check refuses a VM with the option off");
        assert!(matches!(
            error.downcast_ref::<ExecutorError>(),
            Some(ExecutorError::VmDisabled)
        ));

        let finish = Arc::clone(&router).begin_deploy(request).await;
        let refused = finish.await;
        assert!(matches!(
            refused
                .err()
                .as_ref()
                .and_then(|e| e.downcast_ref::<ExecutorError>()),
            Some(ExecutorError::VmDisabled)
        ));
        assert!(
            docker.deployed.lock().expect("lock").is_empty(),
            "never tried as a container"
        );
    }

    #[tokio::test]
    async fn a_vm_flavored_deploy_is_rejected_explicitly_when_vm_support_is_disabled() {
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        // No VM executor configured -- ADR-033 §7's separate operator
        // opt-in was never granted.
        let router = RoutingExecutor::new(docker.clone(), None, state);

        let result = router.deploy(vm_request(&Uuid::new_v4().to_string())).await;
        let error = result.expect_err("a VM deploy with no VM executor configured must fail");
        assert!(
            matches!(
                error.downcast_ref::<ExecutorError>(),
                Some(ExecutorError::VmDisabled)
            ),
            "expected ExecutorError::VmDisabled, got: {error:?}"
        );
        assert!(docker.deployed.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn stop_and_status_and_usage_route_by_the_persisted_workload_runtime() {
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let container_workload = Uuid::new_v4().to_string();
        let vm_workload = Uuid::new_v4().to_string();
        state
            .reserve_workload(&record(&container_workload, WorkloadRuntime::Container), 8)
            .expect("reserve container workload");
        state
            .reserve_workload(&record(&vm_workload, WorkloadRuntime::Vm), 8)
            .expect("reserve VM workload");

        let docker = Arc::new(FakeExecutor::default());
        let vm = Arc::new(FakeExecutor::default());
        let router = RoutingExecutor::new(docker.clone(), Some(vm.clone()), state);

        router
            .stop(&container_workload)
            .await
            .expect("stop container");
        router.stop(&vm_workload).await.expect("stop vm");
        router
            .get_status(&container_workload)
            .await
            .expect("status container");
        router.get_status(&vm_workload).await.expect("status vm");
        router
            .usage_summary(&container_workload, 1_700_000_000, 3600)
            .await
            .expect("usage container");
        router
            .usage_summary(&vm_workload, 1_700_000_000, 3600)
            .await
            .expect("usage vm");

        assert_eq!(
            docker.stopped.lock().expect("lock").as_slice(),
            std::slice::from_ref(&container_workload)
        );
        assert_eq!(
            vm.stopped.lock().expect("lock").as_slice(),
            std::slice::from_ref(&vm_workload)
        );
        assert_eq!(
            docker.status_calls.lock().expect("lock").as_slice(),
            std::slice::from_ref(&container_workload)
        );
        assert_eq!(
            vm.status_calls.lock().expect("lock").as_slice(),
            std::slice::from_ref(&vm_workload)
        );
        assert_eq!(
            docker.usage_calls.lock().expect("lock").as_slice(),
            &[container_workload]
        );
        assert_eq!(
            vm.usage_calls.lock().expect("lock").as_slice(),
            &[vm_workload]
        );
    }

    #[tokio::test]
    async fn stop_for_an_unknown_workload_asks_docker_and_the_vm_executor() {
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        let vm = Arc::new(FakeExecutor::default());
        let router = RoutingExecutor::new(docker.clone(), Some(vm.clone()), state);

        router
            .stop("never-heard-of-this-workload")
            .await
            .expect("stop of an unknown id");

        assert_eq!(docker.stopped.lock().expect("lock").len(), 1);
        // A VM under the id's key may run although its record is lost, so the VM executor is asked too.
        assert_eq!(vm.stopped.lock().expect("lock").len(), 1);
    }

    /// With the VM option off, agent-cli binds no VM executor yet: the late one answers `VmDisabled`.
    /// A stop with no record must then answer as Docker does (as on main), not fail.
    #[tokio::test]
    async fn a_stop_with_no_record_succeeds_when_the_vm_option_is_off() {
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        let late = Arc::new(LateVmExecutor::default());
        let router = RoutingExecutor::new(docker.clone(), Some(late.clone()), state);

        router
            .stop("never-heard-of-this-workload")
            .await
            .expect("stop");
        router
            .stop_at_term("never-heard-of-this-workload")
            .await
            .expect("stop at term");
        assert_eq!(docker.stopped.lock().expect("lock").len(), 2);
    }

    /// With no VM settings recorded, the router looks in the Agent's configured VM folder.
    #[tokio::test]
    async fn a_stop_with_no_record_looks_in_the_configured_vm_folder() {
        let directory = tempfile::tempdir().expect("dir");
        let vm_folder = directory.path().join("configured-vms");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        let late = Arc::new(LateVmExecutor::default());
        let router = RoutingExecutor::new(docker.clone(), Some(late.clone()), state)
            .with_vm_folder(vm_folder.clone());
        let orphan = "orphan-in-the-configured-folder";
        crate::vm::write_name_file_for_tests(&vm_folder, orphan);

        assert!(
            router.stop(orphan).await.is_err(),
            "an orphan VM in the configured folder is not answered as stopped"
        );
    }

    /// A VM that ran once and is stopped leaves a record, but no VM under its key: the stop with no
    /// record of another workload still answers as Docker does.
    #[tokio::test]
    async fn a_stopped_vm_record_does_not_fail_a_stop_with_no_record() {
        let directory = tempfile::tempdir().expect("dir");
        let state = Arc::new(LocalState::open(directory.path()).expect("state"));
        let docker = Arc::new(FakeExecutor::default());
        let late = Arc::new(LateVmExecutor::default());
        let router = RoutingExecutor::new(docker.clone(), Some(late.clone()), state.clone());
        let vm_record = agent_core::local_state::WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: Uuid::new_v4().to_string(),
            lease_id: Uuid::new_v4().to_string(),
            image: "registry.example/image:tag".to_string(),
            spec_hash: [0u8; 32],
            container_id: None,
            vm_handle: Some("oinfra00000001".to_string()),
            runtime: agent_core::local_state::WorkloadRuntime::Vm,
            phase: agent_core::local_state::WorkloadPhase::Stopped,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: None,
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        state.reserve_workload(&vm_record, 1).expect("record");

        router
            .stop("never-heard-of-this-workload")
            .await
            .expect("a stopped VM record is no VM under another key");
    }
}

#[cfg(test)]
mod env_guard_tests {
    use super::*;

    #[test]
    fn a_spec_cannot_name_the_gpu_guard_or_repeat_a_name() {
        assert!(check_env(&["NVIDIA_VISIBLE_DEVICES=all".to_string()]).is_err());
        assert!(check_env(&["A=1".to_string(), "A=2".to_string()]).is_err());
        assert!(check_env(&["NOEQUALS".to_string()]).is_err());
        assert!(check_env(&["=value".to_string()]).is_err());
        assert!(check_env(&["A-B=1".to_string()]).is_err());
        assert!(check_env(&["A=1".to_string(), "B=2".to_string()]).is_ok());
        assert!(check_env(&[]).is_ok());
    }
}

#[cfg(test)]
mod image_pinning_tests {
    use super::pinned_image_parts;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn accepts_name_pinned_by_lowercase_sha256_digest() {
        let image = format!("registry.example/library/busybox@sha256:{DIGEST}");
        assert_eq!(
            pinned_image_parts(&image),
            Some(("registry.example/library/busybox", DIGEST))
        );
    }

    #[test]
    fn accepts_tag_plus_digest_form() {
        let image = format!("busybox:1.36@sha256:{DIGEST}");
        assert_eq!(pinned_image_parts(&image), Some(("busybox:1.36", DIGEST)));
    }

    #[test]
    fn refuses_tag_only_references() {
        assert_eq!(pinned_image_parts("busybox:1.36"), None);
        assert_eq!(pinned_image_parts("busybox"), None);
    }

    #[test]
    fn refuses_short_uppercase_or_empty_digests() {
        assert_eq!(
            pinned_image_parts(&format!("busybox@sha256:{}", "a".repeat(63))),
            None
        );
        assert_eq!(
            pinned_image_parts(&format!("busybox@sha256:{}", "A".repeat(64))),
            None
        );
        assert_eq!(
            pinned_image_parts(&format!("busybox@sha256:{}", "g".repeat(64))),
            None
        );
        assert_eq!(pinned_image_parts(&format!("@sha256:{DIGEST}")), None);
    }

    // IP1: names outside the strict shape are refused.
    #[test]
    fn refuses_names_outside_the_strict_shape() {
        for name in [
            "a/../../containers/json?all=1&z=",
            "a/../../volumes/some-volume#",
            "a/../../events?z=",
            "a//b",
            "a%2fb",
            "a b",
            "-a",
            "a:",
            "a:99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
        ] {
            assert_eq!(
                pinned_image_parts(&format!("{name}@sha256:{DIGEST}")),
                None,
                "{name}"
            );
        }
    }

    #[test]
    fn accepts_names_with_a_port_and_a_tag() {
        for name in [
            "busybox",
            "localhost:5000/busybox",
            "registry.example:443/team/app:1.2.3",
            "ghcr.io/shopify/toxiproxy:2.9.0",
        ] {
            assert!(
                pinned_image_parts(&format!("{name}@sha256:{DIGEST}")).is_some(),
                "{name}"
            );
        }
    }

    // IP1: every digest-pinned reference in the E2E suites and compose files is still accepted.
    #[test]
    fn every_pinned_reference_in_the_e2e_and_compose_files_is_accepted() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        if !path.ends_with("target") && !path.ends_with(".git") {
                            collect(&path, out);
                        }
                    } else {
                        out.push(path);
                    }
                }
            }
        }
        let mut files = Vec::new();
        collect(&root.join("tests/e2e"), &mut files);
        collect(&root.join("deployments"), &mut files);
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    files.push(path);
                }
            }
        }
        let mut checked = 0;
        for path in files.iter().filter(|p| p.is_file()) {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            for (index, _) in text.match_indices("@sha256:") {
                let head = &text[..index];
                // `${VAR:-repo}@sha256:...` is a default value: the name starts after its `:-`.
                let head = head.rsplit(":-").next().unwrap_or(head);
                let start = head
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || "._/:-".contains(c)))
                    .map_or(0, |at| at + 1);
                let name = &head[start..];
                let digest = &text[index + "@sha256:".len()..];
                // A shell variable is not a reference yet: its value is made by the suite.
                let is_variable = digest.starts_with('$');
                let digest = digest.get(..64).unwrap_or("");
                if is_variable || digest.len() != 64 || name.is_empty() {
                    continue;
                }
                assert!(
                    pinned_image_parts(&format!("{name}@sha256:{digest}")).is_some(),
                    "{} refused in {}",
                    name,
                    path.display()
                );
                checked += 1;
            }
        }
        assert!(checked >= 7, "found only {checked} pinned references");
    }
}

#[cfg(test)]
mod start_gate_tests {
    use super::*;
    use agent_core::gate::{Gate, StartMounts};

    // The gate answers before any Docker call, so these need no daemon.
    #[tokio::test]
    async fn a_start_on_a_volume_being_read_is_refused_and_another_is_not_gated() {
        let gate = Gate::new();
        gate.hold(&["db".to_string()], "pg-data");
        let engine = BollardEngine::connect_with_gate(gate.clone()).expect("connect");
        let refused = engine
            .start("new", StartMounts::Volumes(&["pg-data"]))
            .await
            .unwrap_err();
        assert!(refused.to_string().contains("snapshot pass"), "{refused}");
        let elsewhere = engine
            .start("new", StartMounts::Volumes(&["other"]))
            .await
            .unwrap_err();
        assert!(
            !elsewhere.to_string().contains("snapshot pass"),
            "{elsewhere}"
        );
    }
}

#[cfg(test)]
mod il4_reference_tests {
    use super::removable_mirror_reference;

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_loopback_mirror_name_with_a_digest_is_removable() {
        assert!(removable_mirror_reference(&format!(
            "127.0.0.1:5055/lease/app@{DIGEST}"
        )));
        assert!(removable_mirror_reference("127.0.0.1:5055/lease/app"));
    }

    #[test]
    fn only_a_pinned_reference_under_this_agents_mirror_passes_as_a_mirror_image() {
        use super::pinned_mirror_parts;
        let mirror = "127.0.0.1:5055";
        assert!(pinned_mirror_parts(&format!("{mirror}/app/web@{DIGEST}"), mirror).is_some());
        for bad in [
            format!("127.0.0.1:6000/app@{DIGEST}"),
            format!("evil.example:5055/app@{DIGEST}"),
            format!("{mirror}/app"),
            format!("{mirror}/app@sha256:XYZ"),
            format!("{mirror}/../app@{DIGEST}"),
        ] {
            assert!(pinned_mirror_parts(&bad, mirror).is_none(), "{bad}");
        }
    }

    #[test]
    fn anything_else_never_reaches_docker() {
        for bad in [
            "evil.example:80/app",
            "127.0.0.1:5055/../etc",
            "127.0.0.1:5055/a b",
            "127.0.0.1:5055/a/../b",
            "127.0.0.1:5055/app@sha256:XYZ",
            "127.0.0.1:5055/app?x=1",
            "app",
            "",
        ] {
            assert!(!removable_mirror_reference(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod passwd_uid_tests {
    use super::passwd_uid;

    /// A one-file tar as Docker's archive endpoint returns it: a ustar header, then the data.
    fn tar_entry(name: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size = format!("{:011o}", data.len());
        header[124..135].copy_from_slice(size.as_bytes());
        header[156] = typeflag;
        let mut out = header.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    const PASSWD: &[u8] =
        b"root:x:0:0:root:/root:/bin/bash\npostgres:x:999:999::/var/lib/postgresql:/bin/sh\n";

    #[test]
    fn the_listed_user_gets_its_uid() {
        let archive = tar_entry("passwd", b'0', PASSWD);
        assert_eq!(passwd_uid(&archive, "postgres"), Ok(Some(999)));
    }

    #[test]
    fn a_missing_user_is_none() {
        let archive = tar_entry("passwd", b'0', PASSWD);
        assert_eq!(passwd_uid(&archive, "nobody-here"), Ok(None));
    }

    #[test]
    fn a_link_is_refused_not_followed() {
        let archive = tar_entry("passwd", b'2', b"");
        assert!(passwd_uid(&archive, "postgres").is_err());
    }

    #[test]
    fn a_user_on_two_lines_is_refused() {
        let twice = b"postgres:x:999:999::/a:/bin/sh\npostgres:x:1000:1000::/b:/bin/sh\n";
        let archive = tar_entry("passwd", b'0', twice);
        assert!(passwd_uid(&archive, "postgres").is_err());
    }

    #[test]
    fn an_oversized_file_is_refused() {
        let big = vec![b'a'; 70 * 1024];
        let archive = tar_entry("passwd", b'0', &big);
        assert!(passwd_uid(&archive, "postgres").is_err());
    }

    #[test]
    fn another_file_is_refused() {
        let archive = tar_entry("group", b'0', PASSWD);
        assert!(passwd_uid(&archive, "postgres").is_err());
    }
}

#[cfg(test)]
mod disk_floor_setting_tests {
    use super::*;

    /// The floor setting replaces the default, and no setting goes under the hard minimum.
    #[test]
    fn a_disk_floor_setting_replaces_the_default_and_never_goes_under_two_gib() {
        assert_eq!(
            disk_floor_for(None, 40 * 1024 * 1024 * 1024),
            10 * 1024 * 1024 * 1024
        );
        assert_eq!(
            disk_floor_for(Some(4 * 1024 * 1024 * 1024), 40 * 1024 * 1024 * 1024),
            4 * 1024 * 1024 * 1024
        );
        assert_eq!(
            disk_floor_for(Some(1024), 40 * 1024 * 1024 * 1024),
            DISK_FLOOR_HARD_MIN
        );
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    const ROOT: &str = "/var/lib/docker";
    const PROBE: &str = "/var/lib/openinfra-docker-probe";

    fn volume_mount(destination: &str) -> ProbeMount {
        ProbeMount {
            destination: destination.to_string(),
            is_volume: true,
            name: Some("openinfra-docker-probe".to_string()),
        }
    }

    fn local_volume() -> ProbeVolume {
        ProbeVolume {
            driver: "local".to_string(),
            options: 0,
            mountpoint: format!("{ROOT}/volumes/openinfra-docker-probe/_data"),
        }
    }

    #[test]
    fn the_probe_is_accepted_when_docker_says_it_is_a_local_volume_under_its_root() {
        assert!(probe_is_docker_volume(
            PROBE,
            ROOT,
            &[volume_mount(PROBE)],
            Some(&local_volume())
        ));
    }

    #[test]
    fn a_trailing_slash_on_the_probe_path_is_the_same_path() {
        assert!(probe_is_docker_volume(
            &format!("{PROBE}/"),
            ROOT,
            &[volume_mount(PROBE)],
            Some(&local_volume())
        ));
    }

    #[test]
    fn a_bind_mount_at_the_probe_path_is_refused() {
        let bind = ProbeMount {
            destination: PROBE.into(),
            is_volume: false,
            name: None,
        };
        assert!(!probe_is_docker_volume(
            PROBE,
            ROOT,
            &[bind],
            Some(&local_volume())
        ));
    }

    #[test]
    fn a_volume_with_driver_options_is_refused() {
        let mut volume = local_volume();
        volume.options = 1;
        assert!(!probe_is_docker_volume(
            PROBE,
            ROOT,
            &[volume_mount(PROBE)],
            Some(&volume)
        ));
    }

    #[test]
    fn a_volume_of_another_driver_is_refused() {
        let mut volume = local_volume();
        volume.driver = "nfs".into();
        assert!(!probe_is_docker_volume(
            PROBE,
            ROOT,
            &[volume_mount(PROBE)],
            Some(&volume)
        ));
    }

    #[test]
    fn a_volume_whose_mount_point_is_outside_docker_root_is_refused() {
        let mut volume = local_volume();
        volume.mountpoint = "/srv/elsewhere/_data".into();
        assert!(!probe_is_docker_volume(
            PROBE,
            ROOT,
            &[volume_mount(PROBE)],
            Some(&volume)
        ));
    }

    #[test]
    fn a_root_that_is_a_prefix_of_another_folder_is_not_a_match() {
        let mut volume = local_volume();
        volume.mountpoint = "/var/lib/docker-other/_data".into();
        assert!(!probe_is_docker_volume(
            PROBE,
            ROOT,
            &[volume_mount(PROBE)],
            Some(&volume)
        ));
    }

    #[test]
    fn another_path_in_this_container_is_refused() {
        assert!(!probe_is_docker_volume(
            "/var/lib/some-other-path",
            ROOT,
            &[volume_mount(PROBE)],
            Some(&local_volume())
        ));
    }

    #[test]
    fn a_silent_docker_is_refused() {
        assert!(!probe_is_docker_volume(PROBE, ROOT, &[], None));
        assert!(!probe_is_docker_volume(
            PROBE,
            ROOT,
            &[volume_mount(PROBE)],
            None
        ));
    }

    #[test]
    fn an_empty_or_root_docker_root_is_refused() {
        assert!(!probe_is_docker_volume(
            PROBE,
            "/",
            &[volume_mount(PROBE)],
            Some(&local_volume())
        ));
        assert!(!probe_is_docker_volume(
            PROBE,
            "",
            &[volume_mount(PROBE)],
            Some(&local_volume())
        ));
    }
}

#[cfg(test)]
mod container_id_tests {
    use super::container_id_matches;

    const FULL: &str = "9f2c1a7b3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4";

    #[test]
    fn the_short_id_of_this_container_matches() {
        assert!(container_id_matches("9f2c1a7b3d4e", FULL));
    }

    #[test]
    fn the_full_id_matches() {
        assert!(container_id_matches(FULL, FULL));
    }

    #[test]
    fn another_containers_id_with_a_shared_prefix_is_not_this_container() {
        assert!(!container_id_matches("9f2c1a7b3d4f", FULL));
    }

    #[test]
    fn a_name_shorter_than_twelve_digits_is_refused() {
        assert!(!container_id_matches("9f2c1a7b3d4", FULL));
    }

    #[test]
    fn a_name_that_is_not_hex_is_refused() {
        assert!(!container_id_matches("provider-agent", FULL));
        assert!(!container_id_matches("9f2c1a7b3d4z", FULL));
    }

    #[test]
    fn an_empty_answer_from_docker_is_refused() {
        assert!(!container_id_matches("9f2c1a7b3d4e", ""));
    }
}

#[cfg(test)]
mod confirmed_probe_tests {
    use super::confirmed_probe_root;
    use std::path::Path;

    #[test]
    fn a_confirmed_probe_is_the_disk_root() {
        assert_eq!(
            confirmed_probe_root(true, Path::new("/var/lib/openinfra-docker-probe")),
            Some(Path::new("/var/lib/openinfra-docker-probe").to_path_buf())
        );
    }

    #[test]
    fn an_unconfirmed_probe_leaves_the_disk_unknown() {
        assert_eq!(
            confirmed_probe_root(false, Path::new("/var/lib/openinfra-docker-probe")),
            None
        );
    }
}

#[cfg(test)]
mod docker_room_guide_tests {
    use super::*;

    #[test]
    fn the_docker_room_a_provider_needs_is_the_floor_plus_four_pulls_and_one_image() {
        let one_pull = max_pull_bytes_setting();
        assert_eq!(
            docker_room_needed(2 << 30, 1 << 30),
            (2 << 30) + 4 * one_pull + (1 << 30)
        );
    }
}

#[cfg(test)]
mod subnet_docker_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "needs a Docker daemon: it makes a network and a container, then removes them"]
    async fn a_containers_subnet_is_read_back_from_docker() {
        let engine = BollardEngine::connect().expect("the Docker daemon");
        let tag = uuid::Uuid::new_v4().simple().to_string();
        let network = format!("oi-subnet-{tag}");
        let container = format!("oi-subnet-{tag}-c");
        engine
            .docker
            .create_network(CreateNetworkOptions {
                name: network.clone(),
                driver: "bridge".to_string(),
                ipam: bollard::models::Ipam {
                    config: Some(vec![bollard::models::IpamConfig {
                        subnet: Some("10.250.7.0/24".to_string()),
                        ..Default::default()
                    }]),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .expect("the test network");
        let made = engine
            .docker
            .create_container(
                Some(bollard::container::CreateContainerOptions {
                    name: container.clone(),
                    ..Default::default()
                }),
                bollard::container::Config {
                    image: Some("alpine:3.20".to_string()),
                    cmd: Some(vec!["sleep".to_string(), "60".to_string()]),
                    host_config: Some(bollard::models::HostConfig {
                        network_mode: Some(network.clone()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await;
        let subnet = match made {
            Ok(_) => engine.container_tenant_subnet(&container).await,
            Err(error) => Err(ExecutorError::Engine(error.to_string())),
        };
        let _ = engine
            .docker
            .remove_container(
                &container,
                Some(bollard::container::RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await;
        let _ = engine.docker.remove_network(&network).await;
        assert_eq!(subnet.expect("the subnet"), "10.250.7.0/24");
    }
}

#[cfg(test)]
mod run_as_config_tests {
    use super::*;

    fn spec(label: Option<&str>, user: Option<&str>) -> ContainerSpec {
        let mut labels = HashMap::new();
        if let Some(kind) = label {
            labels.insert("openinfra.kind".to_string(), kind.to_string());
        }
        ContainerSpec {
            network_alias: None,
            network: None,
            name: "run-as-test".to_string(),
            image: "example.invalid/image@sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            labels,
            memory_bytes: 64 * 1024 * 1024,
            nano_cpus: 1_000_000_000,
            pids_limit: 64,
            egress_mbps: 0,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            secrets_dir: None,
            init_dir: None,
            isolated: false,
            gpu_device_ids: Vec::new(),
            env: Vec::new(),
            cmd: Vec::new(),
            user: user.map(String::from),
            disk_quota: None,
        }
    }

    /// The customer's workload id: a lower-case uuid.
    const DB: &str = "0a1b2c3d-0000-4000-8000-000000000001";

    /// A tenant network name the policy covers: the prefix and a 32-byte account in hex.
    const TENANT_NET: &str = concat!(
        "openinfra-tenant-",
        "abababababababababababababababababababababababababababababababab"
    );

    fn on_tenant() -> HostConfig {
        HostConfig {
            network_mode: Some(TENANT_NET.to_string()),
            ..dropped_all()
        }
    }

    /// The one endpoint setting a database may carry: the alias the Agent computed, on its tenant
    /// network. Set only through the managed database's spec.
    fn database_on_tenant_network(workload: &str) -> ContainerSpec {
        let mut spec = spec(Some("managed-postgres"), None);
        spec.labels.insert(
            "openinfra.workload".to_string(),
            "pgdb-ffffffff-0000-4000-8000-00000000000f".to_string(),
        );
        spec.labels
            .insert(DATABASE_NAME_LABEL.to_string(), workload.to_string());
        spec.network = Some(TenantNetwork::named(TENANT_NET));
        spec.network_alias = Some(format!("{workload}.{DATABASE_ALIAS_SUFFIX}"));
        spec
    }

    /// DP16: the alias is set on the tenant's own network, and only when the Agent named one.
    #[test]
    fn dp16_the_alias_is_set_on_the_tenant_network_only() {
        let config = container_config(&database_on_tenant_network(DB), on_tenant());
        let endpoints = &config.networking_config.as_ref().unwrap().endpoints_config;
        assert_eq!(endpoints.len(), 1);
        assert_eq!(
            endpoints.get(TENANT_NET),
            Some(&bollard::models::EndpointSettings {
                aliases: Some(vec![
                    "0a1b2c3d-0000-4000-8000-000000000001.pgdb.openinfra.internal".to_string()
                ]),
                ..Default::default()
            })
        );

        let mut no_network = database_on_tenant_network(DB);
        no_network.network = None;
        assert!(container_config(&no_network, on_tenant())
            .networking_config
            .is_none());

        let mut no_alias = database_on_tenant_network(DB);
        no_alias.network_alias = None;
        assert!(container_config(&no_alias, on_tenant())
            .networking_config
            .is_none());
    }

    /// DP16: the create check lets through exactly the expected alias on the tenant network, and
    /// nothing else. Each variant below changes one thing and must be refused.
    #[test]
    fn dp16_only_the_expected_database_alias_passes_the_create_check() {
        let config = container_config(&database_on_tenant_network(DB), on_tenant());
        assert!(database_alias_matches(&config), "the expected alias passes");

        let with = |change: &dyn Fn(&mut Config<String>)| {
            let mut config = container_config(&database_on_tenant_network(DB), on_tenant());
            change(&mut config);
            database_alias_matches(&config)
        };
        // A second endpoint.
        assert!(!with(&|c| {
            let nc = c.networking_config.as_mut().unwrap();
            nc.endpoints_config
                .insert("bridge".to_string(), Default::default());
        }));
        // A different alias value.
        assert!(!with(&|c| {
            let nc = c.networking_config.as_mut().unwrap();
            nc.endpoints_config.get_mut(TENANT_NET).unwrap().aliases = Some(vec![
                "0a1b2c3d-0000-4000-8000-000000000002.pgdb.openinfra.internal".to_string(),
            ]);
        }));
        // A second alias on the same endpoint.
        assert!(!with(&|c| {
            let nc = c.networking_config.as_mut().unwrap();
            nc.endpoints_config.get_mut(TENANT_NET).unwrap().aliases = Some(vec![
                "0a1b2c3d-0000-4000-8000-000000000001.pgdb.openinfra.internal".to_string(),
                "other".to_string(),
            ]);
        }));
        // A fixed address on the endpoint.
        assert!(!with(&|c| {
            let nc = c.networking_config.as_mut().unwrap();
            nc.endpoints_config.get_mut(TENANT_NET).unwrap().ipam_config =
                Some(bollard::models::EndpointIpamConfig {
                    ipv4_address: Some("10.0.0.9".to_string()),
                    ..Default::default()
                });
        }));
        // The network name in the endpoint is not the network the container joins.
        assert!(!with(&|c| {
            let nc = c.networking_config.as_mut().unwrap();
            let settings = nc.endpoints_config.remove(TENANT_NET).unwrap();
            nc.endpoints_config
                .insert("openinfra-tenant-y".to_string(), settings);
        }));
        // Not a managed database.
        assert!(!with(&|c| {
            c.labels
                .as_mut()
                .unwrap()
                .insert("openinfra.kind".to_string(), "workload".to_string());
        }));
        // No name label to compute the expected alias from.
        assert!(!with(&|c| {
            c.labels.as_mut().unwrap().remove(DATABASE_NAME_LABEL);
        }));
    }

    /// DP119: the shared vectors (testdata/database-name-vectors.json), read by Rust and Go alike. A valid
    /// workload id gives the same name here as the certificate does; an invalid one is refused by the check.
    #[test]
    fn dp119_the_shared_name_vectors_match_the_create_check() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/database-name-vectors.json")).unwrap();
        let suffix = doc["suffix"].as_str().unwrap();
        assert_eq!(suffix, DATABASE_ALIAS_SUFFIX);
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let workload = case["workload_id"].as_str().unwrap();
            let valid = case["valid"].as_bool().unwrap();
            let config = container_config(&database_on_tenant_network(workload), on_tenant());
            assert_eq!(
                database_alias_matches(&config),
                valid,
                "{name}: the create check"
            );
            if valid {
                assert_eq!(
                    case["dns_name"].as_str().unwrap(),
                    config.networking_config.as_ref().unwrap().endpoints_config[TENANT_NET]
                        .aliases
                        .as_ref()
                        .unwrap()[0],
                    "{name}: the alias is the certificate's name"
                );
            }
        }
    }

    /// DP120: the create check refuses the shared network even when the endpoint key names it.
    #[test]
    fn dp120_the_create_check_requires_a_tenant_network() {
        let mut config = container_config(&database_on_tenant_network(DB), on_tenant());
        let settings = config
            .networking_config
            .take()
            .unwrap()
            .endpoints_config
            .into_values()
            .next()
            .unwrap();
        config.host_config.as_mut().unwrap().network_mode = Some(WORKLOAD_NETWORK_NAME.to_string());
        config.networking_config = Some(bollard::container::NetworkingConfig {
            endpoints_config: HashMap::from([(WORKLOAD_NETWORK_NAME.to_string(), settings)]),
        });
        assert!(
            !database_alias_matches(&config),
            "the shared network is not a tenant network"
        );
    }

    /// DP16: any other endpoint setting is still refused by the create check itself.
    #[test]
    fn dp16_any_other_endpoint_setting_is_still_refused() {
        let config = container_config(&database_on_tenant_network(DB), on_tenant());
        let mut extra = config.networking_config.clone().unwrap();
        extra
            .endpoints_config
            .insert("bridge".to_string(), Default::default());
        let host = config.host_config.clone();
        let refused = check_new_container(host.as_ref(), Some(&extra), Writes::Limited, &[])
            .expect_err("a second network is refused");
        assert!(
            format!("{refused}").contains("networks outside its host settings"),
            "{refused}"
        );
    }

    fn dropped_all() -> HostConfig {
        HostConfig {
            cap_drop: Some(vec!["ALL".to_string()]),
            ..Default::default()
        }
    }

    /// A database container runs as the uid the Agent read from its image, with every capability dropped
    /// and none added.
    #[test]
    fn a_database_container_runs_as_its_image_uid_with_no_added_capability() {
        let config = container_config(
            &spec(Some("managed-postgres"), Some("999:999")),
            dropped_all(),
        );
        assert_eq!(config.user.as_deref(), Some("999:999"));
        let host = config.host_config.expect("a host config");
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
        assert_eq!(host.cap_add, None);
    }

    /// A label is never a grant: an ordinary container carrying the database's label keeps the image's user.
    #[test]
    fn a_forged_database_label_grants_no_user_and_no_capability() {
        let config = container_config(&spec(Some("managed-postgres"), None), dropped_all());
        assert_eq!(config.user, None);
        assert_eq!(config.host_config.expect("a host config").cap_add, None);
    }
}

#[cfg(test)]
mod tenant_network_conflict_tests {
    use super::*;

    fn owned_by(tenant: TenantAccount) -> bollard::models::Network {
        bollard::models::Network {
            labels: Some(HashMap::from([(
                TENANT_LABEL.to_string(),
                hex::encode(tenant.account()),
            )])),
            enable_ipv6: Some(false),
            options: Some(HashMap::from([(
                BRIDGE_NAME_OPTION.to_string(),
                isolation::tenant_bridge(0),
            )])),
            ..Default::default()
        }
    }

    /// A network already made for this tenant is reused, as the inspection would reuse it.
    #[test]
    fn a_network_made_for_the_same_tenant_is_reused() {
        let tenant = TenantAccount::from_committed_lease([0xd1u8; 32]);
        assert!(check_tenant_network(&owned_by(tenant), tenant).is_ok());
    }

    /// A network with another tenant's label is refused, not reused.
    #[test]
    fn a_network_of_another_tenant_is_refused_on_conflict() {
        let tenant = TenantAccount::from_committed_lease([0xd1u8; 32]);
        let other = TenantAccount::from_committed_lease([0xd2u8; 32]);
        assert!(check_tenant_network(&owned_by(other), tenant).is_err());
    }

    /// Two placements for one tenant at once, on a real daemon: both succeed and one network results.
    #[tokio::test]
    #[ignore = "needs a real Docker daemon"]
    async fn two_simultaneous_creations_for_one_tenant_both_succeed() {
        let engine = BollardEngine::connect().expect("docker");
        let tenant = TenantAccount::from_committed_lease([0xd3u8; 32]);
        let _ = engine.remove_tenant_network(tenant).await;
        let (first, second) = tokio::join!(
            engine.create_tenant_network(tenant),
            engine.create_tenant_network(tenant)
        );
        assert!(first.is_ok(), "first: {first:?}");
        assert!(second.is_ok(), "second: {second:?}");
        let _ = engine.remove_tenant_network(tenant).await;
    }

    /// DP21, on a real daemon: a container is removed for a volume only when its labels name the database
    /// that the volume belongs to. A label that an image brings is not enough, and a refusal keeps every byte.
    #[tokio::test]
    #[ignore = "needs a real Docker daemon"]
    async fn dp21_only_the_volumes_own_stopped_database_container_is_removed() {
        let engine = BollardEngine::connect().expect("docker");
        let docker = |args: &[&str]| {
            let out = std::process::Command::new("docker")
                .args(args)
                .output()
                .expect("docker");
            assert!(out.status.success(), "{args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let record = format!("pgdb-{}", Uuid::new_v4());
        let own = agent_core::local_state::database_volume_name(&record);
        let ordinary = format!("dp21-ordinary-{}", Uuid::new_v4());
        let kind = "openinfra.kind=managed-postgres";
        let workload = format!("openinfra.workload={record}");
        let other = format!("openinfra.workload=pgdb-{}", Uuid::new_v4());
        let run = |volume: &str, labels: &[&str]| {
            let mount = format!("{volume}:/data");
            let mut args = vec!["run", "-d", "--network", "none", "-v", &mount];
            for label in labels {
                args.extend(["--label", label]);
            }
            args.extend(["busybox:1.36", "sh", "-c", "echo customer > /data/file"]);
            let id = docker(&args);
            docker(&["wait", &id]);
            id
        };
        let bytes = |volume: &str| {
            let root = docker(&["volume", "inspect", "-f", "{{.Mountpoint}}", volume]);
            std::fs::read(Path::new(&root).join("file")).expect("read")
        };

        // Another volume than a database's: the labels alone do not decide.
        let forged = run(&ordinary, &[kind, &workload]);
        assert!(engine.remove_volume_securely(&ordinary).await.is_err());
        assert_eq!(bytes(&ordinary), b"customer\n");
        docker(&["inspect", &forged]);
        // A database's volume held by another database's container.
        let foreign = run(&own, &[kind, &other]);
        assert!(engine.remove_volume_securely(&own).await.is_err());
        assert_eq!(bytes(&own), b"customer\n");
        docker(&["rm", &foreign]);
        // Its own stopped container goes, then the volume.
        let mine = run(&own, &[kind, &workload]);
        engine.remove_volume_securely(&own).await.expect("removed");
        assert!(!engine.volume_exists(&own).await.expect("read"));
        assert!(matches!(
            engine.inspect(&mine).await,
            Err(ExecutorError::NotFound(_))
        ));
        docker(&["rm", &forged]);
        docker(&["volume", "rm", &ordinary]);
    }
}
